"""Enrichment canary: an opt-in liveness probe for the private-plane
enrichment path.

With `NUNCIO_CANARY_INTERVAL_S` > 0 a background thread runs one fixed,
synthetic alert through the same bounded LLM call real alerts use, every
interval. It never delivers, never persists a row, and never touches the
work queue -- it only records the outcome as metrics
(`nuncio_canary_total{outcome}`, `nuncio_canary_last_success_unixtime`,
`nuncio_canary_last_llm_ms`), so a quiet night with no real alerts still
shows whether enrichment would have worked.

It goes through the engine's circuit breaker like any call: an open breaker
fails the probe immediately (counted as `fail`) without touching the
endpoint. It yields to real traffic: a tick is skipped, not counted, while
the work queue is non-empty -- but at most twice in a row, so a sustained
flood cannot starve the probe into a false "stale" alert: the third tick runs
regardless.
"""
import logging
import time

from nuncio.deadline import Deadline

log = logging.getLogger("nuncio.canary")

# Fixed, generic wording -- no real identifiers.
CANARY_KEY = "canary:enrichment"
CANARY_ALERT = {
    "host": "canary-host",
    "service": "enrichment-canary",
    "state": "firing",
    "severity": "warning",
    "output": "Synthetic probe: disk usage on /data is at 91 percent (threshold 90).",
    "source": "canary",
    "synthetic": True,
}

# Delay before the first probe after start, so it never competes with boot.
_FIRST_RUN_DELAY_S = 60.0
# Consecutive busy ticks that may be skipped before the next one runs anyway.
_MAX_CONSECUTIVE_SKIPS = 2


class Canary:
    def __init__(self, engine, metrics, interval_s, busy=None, wall_clock=time.time,
                 sleep=time.sleep):
        self.engine = engine
        self.metrics = metrics
        self.interval_s = float(interval_s)
        self._busy = busy
        self._wall_clock = wall_clock
        self._sleep = sleep
        self._skips = 0
        metrics.canary_enabled = True

    def run_once(self):
        """One probe. Returns "ok", "fail" or "skip". Never raises."""
        try:
            if (self._busy is not None and self._skips < _MAX_CONSECUTIVE_SKIPS
                    and self._busy()):
                self._skips += 1
                return "skip"
        except Exception:
            pass
        self._skips = 0
        try:
            messages = self.engine._build_messages(dict(CANARY_ALERT))
            deadline = Deadline(self.engine.per_attempt_s, clock=self.engine._clock)
            content, _usage, elapsed = self.engine._call_bounded(messages, deadline)
            if not (content or "").strip():
                raise ValueError("empty enrichment")
        except Exception as e:
            log.warning("enrichment canary failed: %s: %s", e.__class__.__name__, str(e)[:160])
            self.metrics.record_canary(False)
            return "fail"
        self.metrics.record_canary(True, llm_ms=elapsed * 1000.0, wall_time=self._wall_clock())
        return "ok"

    def loop(self):
        """Thread body: probe every interval, forever."""
        self._sleep(min(self.interval_s, _FIRST_RUN_DELAY_S))
        while True:
            self.run_once()
            self._sleep(self.interval_s)
