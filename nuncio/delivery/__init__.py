"""Delivery-adapter ring — the output side of Nuncio's narrow waist.

Adapters send an already-rendered plain-markdown message to one notification
channel. The core never imports an adapter module directly; `nuncio/config.py`
(composition root) is the only place adapters are looked up, constructed with
their env-derived config dict, wrapped in bounded retry, and (if more than one
channel is configured) fanned out.

Built-in adapters self-register on import via the explicit list at the bottom
of this file (transparent beats clever — same convention as nuncio/sources/).
"""
import urllib.parse

_REGISTRY = {}  # name -> class (NOT an instance — construction needs per-adapter cfg)


class SendTimeout(Exception):
    """Raised by a delivery adapter when a send attempt failed because the
    transport timed out, as opposed to a connection refusal or an HTTP
    error status. A timeout is NOT safely retryable: the POST is
    non-idempotent, and the far end (e.g. Apprise, which then forwards to
    Bark) may already have accepted and acted on it before the response was
    lost. `Retrying` treats this distinctly from every other failure mode —
    it stops after the one attempt instead of retrying, trading a possible
    missed delivery for never duplicating a push."""


def require_http_url(url):
    """Reject any URL whose scheme isn't http/https -- same allowlist
    clients/http.py already enforces on the ingest/collector side, applied
    here for consistency on the delivery side. Operator-config-only exposure
    (a misconfigured file://, ftp://, etc. adapter URL), but a transport
    helper should still fail closed before ever handing an unexpected scheme
    to urlopen."""
    scheme = urllib.parse.urlsplit(str(url or "")).scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme {scheme!r} (http/https only)")


def register(adapter_cls):
    """Class decorator: register an adapter CLASS by its `.name`. Unlike
    sources (instantiated eagerly with no args), delivery adapters need a
    config dict at construction time, so the registry holds classes and
    `build()` instantiates on demand."""
    _REGISTRY[adapter_cls.name] = adapter_cls
    return adapter_cls


def get(name):
    return _REGISTRY.get(name)


def names():
    return sorted(_REGISTRY)


def build(name, cfg):
    cls = _REGISTRY.get(name)
    if cls is None:
        raise KeyError(f"unknown delivery adapter: {name!r}")
    return cls(cfg)


class DeliveryAdapter:
    """The adapter interface."""
    name = None
    # Durable = a real notification channel whose success means the alert
    # actually reached someone. False marks a diagnostic-only sink (e.g.
    # `stdout`) whose "success" must never, by itself, mark an alert
    # delivered -- see Fanout.send/Dispatch.send's durable-aware success
    # rule below. Default True: every adapter is durable unless it opts out.
    durable = True

    def __init__(self, cfg: dict):
        raise NotImplementedError

    def send(self, title: str, body: str, severity: str = "unknown", **kw) -> bool:
        """True = accepted by the channel. False/raise = failed (the caller —
        Retrying — retries per policy). MUST detect the channel's own
        'accepted but delivered to nobody' modes and return False (the
        Apprise-204 lesson, see delivery/apprise.py). `**kw` carries optional
        richer context (headline/summary/host/service/html) -- every
        built-in adapter accepts and ignores it except where noted in its own
        module."""
        raise NotImplementedError


BRIEF, FULL = "brief", "full"
DEFAULT_VERBOSITY = {
    "ntfy": BRIEF, "telegram": BRIEF, "apprise": BRIEF, "pushover": FULL,
    "email": FULL, "slack": FULL, "webhook": FULL, "stdout": FULL,
}

_BRIEF_BODY_CAP = 120


class Dispatch:
    """Renders one `Envelope` per configured channel, in that channel's
    verbosity (`brief` or `full`), and sends it. Replaces the old
    title/body-only bridge -- this is the ONLY thing the engine calls.

    `channels` is `[(name, adapter, verbosity), ...]` where `adapter` is
    normally a `Retrying`-wrapped `DeliveryAdapter`. `send()` NEVER raises
    (the whole body is wrapped); it returns True if ANY channel accepted the
    message, mirroring `Fanout`'s any-success policy."""

    def __init__(self, channels, on_failure=None, tier_channels=None, on_result=None,
                 on_policy_empty=None):
        self.channels = list(channels)  # [(name, adapter, verbosity), ...]
        self._on_failure = on_failure
        # Routing-tier channel policy: {tier: [channel, ...]}, "*" = default
        # for empty/unknown tiers. None/empty = every channel (legacy).
        self.tier_channels = tier_channels or None
        # on_result(channel, tier, ok) after each per-channel send;
        # on_policy_empty(tier) when a policy matched no configured channel.
        # Both are best-effort telemetry hooks and can never fail a send.
        self._on_result = on_result
        self._on_policy_empty = on_policy_empty

    def _policy_channels(self, tier):
        """The channels `tier`'s policy selects out of ALL configured ones
        (before any verbosity filter). No policy, or no applicable entry =
        every channel; a policy that names no configured channel also falls
        back to every channel (never-lose) and is counted."""
        policy = self.tier_channels
        if not policy:
            return list(self.channels)
        names = policy.get(tier) if tier and tier in policy else policy.get("*")
        if names is None:
            return list(self.channels)
        chosen = [c for c in self.channels if c[0] in set(names)]
        if not chosen:
            if self._on_policy_empty:
                try:
                    self._on_policy_empty(tier)
                except Exception:
                    pass
            return list(self.channels)
        return chosen

    def has_verbosity(self, verbosity) -> bool:
        return any(v == verbosity for _n, _a, v in self.channels)

    def send_full(self, envelope) -> bool:
        return self.send(envelope, only=FULL)

    def send_brief(self, envelope) -> bool:
        return self.send(envelope, only=BRIEF)

    def _render(self, envelope, verbosity, adapter=None):
        if verbosity == BRIEF:
            title = getattr(envelope, "brief_title", "") or envelope.headline
            # A markdown-capable channel gets the structured markdown brief
            # (when one was built); every other brief channel gets the
            # link-free plain-text brief, then the terse capped summary.
            if getattr(adapter, "supports_markdown", False) and getattr(envelope, "brief_md", ""):
                return title, envelope.brief_md
            if getattr(envelope, "brief_text", ""):
                return title, envelope.brief_text
            summary = envelope.summary or ""
            if envelope.marker:
                marker_line, _, rest = envelope.detail.partition("\n")
                truncated = _truncate_brief(rest.strip() or summary)
                body = marker_line + "\n" + truncated
            else:
                body = _truncate_brief(summary)
            return title, body
        # full
        return envelope.headline, envelope.detail

    def send(self, envelope, only=None) -> bool:
        try:
            considered = [(n, a, v) for n, a, v in self._policy_channels(getattr(envelope, "tier", ""))
                          if only is None or v == only]
            # A non-durable diagnostic sink (e.g. stdout) always "succeeding"
            # must never mask a real durable channel's failure. If any
            # considered channel is durable, the overall result is True only
            # when a DURABLE channel actually succeeded; if every considered
            # channel is non-durable (e.g. the stdout-only zero-config
            # default), any success counts -- see DeliveryAdapter.durable.
            any_durable = any(getattr(a, "durable", True) for _n, a, _v in considered)
            ok = False
            durable_ok = False
            for name, adapter, verbosity in considered:
                sent = False
                try:
                    title, body = self._render(envelope, verbosity, adapter)
                    html = envelope.detail_html
                    if name == "email":
                        title = getattr(envelope, "email_subject", "") or title
                        body = getattr(envelope, "email_text", "") or body
                        html = getattr(envelope, "email_html", "") or html
                    sent = bool(adapter.send(
                        title, body, envelope.severity,
                        headline=envelope.headline, summary=envelope.summary,
                        host=envelope.host, service=envelope.service,
                        html=html,
                        tier=envelope.tier, state=envelope.state, source=envelope.source,
                        display_tier=getattr(envelope, "display_tier", "") or envelope.tier,
                        group=envelope.group, link=envelope.link,
                        alert_id=envelope.alert_id,
                        episode=getattr(envelope, "episode", "") or "",
                        subtitle=(envelope.brief_subtitle if verbosity == BRIEF
                                  else envelope.subtitle),
                    ))
                except Exception:
                    sent = False
                if self._on_result:
                    try:
                        self._on_result(name, envelope.tier, sent)
                    except Exception:
                        pass
                if sent:
                    ok = True
                    if getattr(adapter, "durable", True):
                        durable_ok = True
                elif self._on_failure:
                    try:
                        self._on_failure(name)
                    except Exception:
                        pass
            return durable_ok if any_durable else ok
        except Exception:
            return False

    def maintain(self):
        """Periodic per-adapter housekeeping (e.g. Pushover receipt polling).
        Best-effort: one adapter's failure never blocks the others."""
        seen = set()
        for _name, adapter, _verbosity in self.channels:
            target = getattr(adapter, "maintain", None)
            if not callable(target) or id(adapter) in seen:
                continue
            seen.add(id(adapter))
            try:
                target()
            except Exception:
                pass


def _truncate_brief(text, limit=_BRIEF_BODY_CAP):
    text = text or ""
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


class Fanout:
    """Sends via every configured channel; `NUNCIO_DELIVERY=a,b` builds one of
    these. `send()` returns True if ANY channel accepted (never-lose favors
    any-success); per-channel failures are reported via `on_failure(name)` for
    metrics/transparency."""

    def __init__(self, adapters, on_failure=None):
        self.adapters = list(adapters)  # [(name, adapter), ...]
        self._on_failure = on_failure

    @property
    def name(self):
        return "fanout(" + ",".join(n for n, _ in self.adapters) + ")"

    def send(self, title, body, severity="unknown", **kw):
        # See Dispatch.send's durable-aware success rule: a non-durable
        # diagnostic sink (e.g. stdout) succeeding must never mask a real
        # durable channel's failure.
        any_durable = any(getattr(a, "durable", True) for _n, a in self.adapters)
        ok = False
        durable_ok = False
        for chan_name, adapter in self.adapters:
            sent = False
            try:
                sent = adapter.send(title, body, severity, **kw)
            except Exception:
                sent = False
            if sent:
                ok = True
                if getattr(adapter, "durable", True):
                    durable_ok = True
            elif self._on_failure:
                try:
                    self._on_failure(chan_name)
                except Exception:
                    pass
        return durable_ok if any_durable else ok


# Explicit built-in registrations.
from nuncio.delivery import apprise  # noqa: E402,F401
from nuncio.delivery import ntfy  # noqa: E402,F401
from nuncio.delivery import telegram  # noqa: E402,F401
from nuncio.delivery import slack  # noqa: E402,F401
from nuncio.delivery import webhook  # noqa: E402,F401
from nuncio.delivery import stdout  # noqa: E402,F401
from nuncio.delivery import email  # noqa: E402,F401
from nuncio.delivery import pushover  # noqa: E402,F401
from nuncio.delivery.retrying import Retrying  # noqa: E402,F401
