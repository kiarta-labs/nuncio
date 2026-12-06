"""Context gatherer.

The gatherer decides what to fetch (never the LLM), from a fixed per-category
collector list keyed off structured alert fields. Collectors run concurrently in
DAEMON threads bounded by a shared semaphore (so a hung read-only client can't
leak threads unboundedly or hang `docker stop`); any that are slow/error degrade
to a «context unavailable» marker. Output is the assembled, capped bundle.
"""
import logging
import threading
import time

from nuncio.bundle import assemble_bundle
from nuncio.collectors import UNAVAIL
# categorize()/score_categories() live in nuncio.model so the core
# categorization logic is shared with source adapters and the dashboard
# without importing gatherer.py. Re-exported here for backward compatibility
# (existing importers of nuncio.gatherer.categorize keep working).
from nuncio.model import (  # noqa: F401 — re-exported for back-compat
    CATEGORY_PRIORITY as _PRIORITY,
    SECONDARY_MIN as _SECONDARY_MIN,
    categorize,
    score_categories,
)

# Per-category collector selection. 'correlated' and 'recurrence' are always
# included (recurrence needs only the store's own fingerprint index, so even
# a bare install gets it for free -- same reasoning as 'correlated').
log = logging.getLogger("nuncio.gatherer")

_CATEGORY_COLLECTORS = {
    "container": ["recent_logs", "container_state", "correlated", "recurrence", "changes"],
    "storage": ["recent_logs", "metrics", "correlated", "recurrence", "changes"],
    "hardware": ["kernel", "metrics", "correlated", "recurrence", "changes"],
    "network": ["metrics", "recent_logs", "correlated", "recurrence", "changes"],
    "generic": ["recent_logs", "correlated", "recurrence", "changes"],
}

# Batch 2 item F: best-effort "this collector's query succeeded but found
# nothing" detector, keyed by the fixed phrasing the built-in
# nuncio.collectors functions use for their own empty case (see
# collectors.py). This is deliberately a closed, conservative heuristic: a
# custom/injected collector name absent from this table, or a result that
# doesn't match its marker, is simply never counted as "empty" -- a false
# negative here only means a degraded collector goes unnoticed a little
# longer, whereas a false positive would misreport a collector that's
# actually returning real data. Never touched for a name this dict doesn't
# know about.
_EMPTY_MARKERS = {
    "recent_logs": ("(no matching log lines)",),
    "container_state": ("(container not found)",),
    "metrics": ("\n(none)",),
    "kernel": ("(no matching lines)",),
    # Covers both "(none in the last <n> min)" (no alert context) and
    # "(none related in the last <n> min)" (causal-entity gate excluded
    # every row) -- both start the same way right after the newline.
    "correlated": ("\n(none",),
    "recurrence": ("(no stable signature for this alert)", "(first occurrence in"),
    "history": ("(no related alerts)",),
    "changes": ("(no recent changes)",),
}


_NEUTRAL_MARKER = "(no host or unit to query)"


def _looks_empty(name, text):
    markers = _EMPTY_MARKERS.get(name)
    if not markers or not isinstance(text, str):
        return False
    return any(m in text for m in markers)


class Gatherer:
    def __init__(self, collectors, timeout_s=5.0, max_bytes=16000, max_concurrency=8,
                 full_collectors=None):
        # collectors: {name: callable(alert, alert_key, now) -> section_text}
        self.collectors = collectors
        # full_collectors (Phase B, optional): a DEEPER-profile implementation
        # per name (wider log windows, more correlation candidates, etc --
        # see nuncio.config.build_gatherer). A name absent from this dict
        # degrades per-name to the standard `collectors` closure (see
        # gather()'s docstring) rather than being dropped -- "full" is never
        # worse than "low" just because one collector has no deep variant.
        self.full_collectors = full_collectors or {}
        self.timeout_s = timeout_s
        self.max_bytes = max_bytes
        self._sem = threading.BoundedSemaphore(max_concurrency)
        # Batch 2 item F: name -> consecutive-empty count. A successful
        # query recognized as empty (see _looks_empty) increments; any
        # non-empty result resets to 0. A collector that raised/timed out
        # is a different signal (failure, not "found nothing") and leaves
        # this untouched.
        self._empty_streak = {}
        self._empty_streak_lock = threading.Lock()

    def empty_streaks(self):
        """A snapshot copy of the current per-collector consecutive-empty
        counts -- for /stats.json and the nuncio_collector_empty_streak
        metric. Never the live dict (a caller must not be able to mutate
        gatherer state through the snapshot)."""
        with self._empty_streak_lock:
            return dict(self._empty_streak)

    def _record_empty_streak(self, name, text):
        # A neutral "nothing to query" marker is neither a found-nothing nor
        # a found-something result: leave the streak untouched.
        if isinstance(text, str) and _NEUTRAL_MARKER in text:
            return
        with self._empty_streak_lock:
            if _looks_empty(name, text):
                self._empty_streak[name] = self._empty_streak.get(name, 0) + 1
            else:
                self._empty_streak[name] = 0

    def select(self, alert, profile="low"):
        """Primary category's collectors, plus those of any secondary category
        scoring >= _SECONDARY_MIN (mixed-signal alerts get the union), deduped
        in stable order. Still fully deterministic — never LLM-driven.

        `profile="full"` (Phase B) selects against the union of
        `full_collectors` and `collectors` (a name usable via either pool
        counts as selectable -- the per-name degrade happens in `gather()`,
        not here)."""
        scores = score_categories(alert)
        primary = categorize(alert)
        names = list(_CATEGORY_COLLECTORS.get(primary, _CATEGORY_COLLECTORS["generic"]))
        for cat in _PRIORITY:
            if cat != primary and scores.get(cat, 0) >= _SECONDARY_MIN:
                for n in _CATEGORY_COLLECTORS.get(cat, []):
                    if n not in names:
                        names.append(n)
        if profile == "full":
            return [n for n in names if n in self.full_collectors or n in self.collectors]
        return [n for n in names if n in self.collectors]

    def gather(self, alert, alert_key, now, timeout=None, return_sections=False, profile="low"):
        """Run selected collectors concurrently, bounded by `timeout` (defaults to
        self.timeout_s; the engine clamps it to the remaining deadline).

        `return_sections=True` additionally returns the raw per-collector
        results dict (post-degradation, pre-assembly) as
        `(bundle_str, dict(results))` -- so a caller can redact each section
        individually before re-assembling (see Engine._enrich). Default
        `False` keeps the return byte-identical to every pre-existing caller
        (just the assembled bundle string).

        `profile="full"` (Phase B, default remains "low" -- byte-identical
        to pre-Phase-B behavior) runs each selected collector's
        `full_collectors` implementation when one exists, degrading
        per-collector-name to the standard `collectors` implementation when
        it doesn't -- never a missing/None section just because a deep
        variant wasn't wired for that one name."""
        timeout = self.timeout_s if timeout is None else timeout
        names = self.select(alert, profile=profile)
        if not names:
            return ("", {}) if return_sections else ""
        pool = self.full_collectors if profile == "full" else self.collectors
        results = {}
        threads = {}
        for n in names:
            fn = pool.get(n)
            if fn is None:
                fn = self.collectors.get(n)  # degrade: no deep variant -> standard closure
            if fn is None:
                continue
            if not self._sem.acquire(blocking=False):
                results[n] = UNAVAIL.format(n)  # pool saturated -> degrade (self-throttle)
                continue

            def run(nn=n, ffn=fn):
                try:
                    text = ffn(alert, alert_key, now)
                    results[nn] = text
                    self._record_empty_streak(nn, text)
                except Exception:
                    results[nn] = UNAVAIL.format(nn)
                    # A failure is a different signal (already surfaced via
                    # CollectorHealth) -- it must never masquerade as
                    # "queried successfully, found nothing", so the streak
                    # is left untouched here, not incremented or reset.
                finally:
                    self._sem.release()

            t = threading.Thread(target=run, daemon=True)  # daemon: no atexit-join hang
            try:
                t.start()
            except Exception:
                # The permit was acquired above but run() -- whose `finally`
                # releases it -- never got to execute at all. Without this,
                # a start() failure (e.g. the OS is temporarily out of
                # threads) leaks one permit forever; after max_concurrency
                # such failures the semaphore is permanently exhausted and
                # every future collector call self-throttles to UNAVAIL
                # regardless of actual load.
                self._sem.release()
                results[n] = UNAVAIL.format(n)
                log.warning("failed to start collector thread for %r", n, exc_info=True)
                continue
            threads[n] = t

        end = time.monotonic() + max(0.0, timeout)
        for t in threads.values():
            t.join(max(0.0, end - time.monotonic()))
        for n in names:
            results.setdefault(n, UNAVAIL.format(n))  # slow/still-running -> degrade
        bundle = assemble_bundle(results, self.max_bytes)
        if return_sections:
            return bundle, dict(results)
        return bundle
