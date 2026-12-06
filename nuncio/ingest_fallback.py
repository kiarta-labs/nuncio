"""Ingest fallback: a body no adapter could shape still becomes an alert.

An authenticated, non-empty, size-bounded body is never refused for being
malformed. `lenient_loads` reads what a strict parse rejects (raw control
characters inside strings, a byte-order mark); whatever still cannot be read as
a JSON object is turned by `malformed_parsed_alert` into a raw `[UNPARSEABLE]`
alert carrying the body verbatim (bounded), with a few identifying fields
salvaged by pattern so the alert still routes sensibly.

Everything here is pure: no I/O, no clock (the caller passes `now`), and
nothing raises into the ingest path.
"""
import hashlib
import json
import re

from nuncio.model import ParsedAlert, is_unexpanded_placeholder, normalize_severity

EXCERPT_MAX = 4000
SALVAGE_WINDOW = 64 * 1024

_SALVAGE_KEYS = {
    "service": ("alert_name", "alertname", "service", "title", "NOTIFY_SERVICEDESC"),
    "host": ("host", "hostname", "instance", "NOTIFY_HOSTNAME"),
    "tier": ("tier",),
    "severity": ("severity",),
    "lifecycle": ("alert_status", "status"),
    "stream": ("stream", "stream_name"),
}
_RESOLVED = frozenset({"resolved", "ok", "recovered"})
_REASON_LABEL = {
    "json": "invalid JSON",
    "not_object": "not a JSON object",
}

# C0 (keeping \n and \t), DEL, C1, and bidirectional / invisible controls.
_EXCERPT_STRIP = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")
_VALUE_STRIP = re.compile("[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")


def lenient_loads(body):
    """Decode a request body. Returns `(payload, lenient)`.

    1. strict JSON (a leading byte-order mark is tolerated);
    2. JSON with raw control characters inside strings allowed -- `lenient`
       is True so the caller can count it;
    3. neither: `(None, False)`. Invalid UTF-8 also ends here.
    Never raises."""
    try:
        text = body.decode("utf-8-sig")
    except Exception:
        return None, False
    try:
        return json.loads(text), False
    except Exception:
        pass
    try:
        return json.loads(text, strict=False), True
    except Exception:
        return None, False


def _excerpt(body_text):
    text = _EXCERPT_STRIP.sub("", body_text)
    if len(text) > EXCERPT_MAX:
        return f"{text[:EXCERPT_MAX]}…[truncated, {len(text)} chars]"
    return text


def _salvage(body_text):
    """First usable value per field group, by key-list order (not body
    position), from the first 64 KB. Placeholders and control characters are
    discarded."""
    window = body_text[:SALVAGE_WINDOW]
    found = {}
    for group, keys in _SALVAGE_KEYS.items():
        for name in keys:
            pattern = r'"(' + re.escape(name) + r')"\s*:\s*"([^"\\\r\n]{1,128})"'
            for m in re.finditer(pattern, window):
                value = _VALUE_STRIP.sub("", m.group(2)).strip()
                if not value or is_unexpanded_placeholder(value):
                    continue
                found[group] = value
                break
            if group in found:
                break
    return found


def malformed_parsed_alert(source_name, body_text, reason, now, body_bytes=None):
    """The `ParsedAlert` for a body that could not be ingested normally.

    The key is content- and hour-addressed, so the same junk repeated within
    an hour is one row. The cooldown identity is empty, except for an
    OpenObserve body whose rule and stream were both salvaged."""
    if not isinstance(body_text, str):
        body_text = str(body_text)
    if body_bytes is None:
        body_bytes = body_text.encode("utf-8", "replace")
    digest = hashlib.sha256(body_bytes).hexdigest()[:16]
    key = f"{source_name}:malformed/{digest}/{int(now // 3600)}"
    found = _salvage(body_text)
    if found.get("lifecycle", "").lower() in _RESOLVED:
        severity = "ok"
    else:
        severity = normalize_severity(found.get("severity")) if found.get("severity") else "unknown"
    excerpt = _excerpt(body_text)
    alert = {
        "host": found.get("host") or "-",
        "service": found.get("service") or "unparseable payload",
        "state": "unknown",
        "severity": severity,
        "output": excerpt,
        "timestamp": "",
        "source": source_name,
    }
    if found.get("tier"):
        alert["tier"] = found["tier"]
    label = _REASON_LABEL.get(reason) or f"rejected by the {source_name} adapter"
    raw_text = f"[UNPARSEABLE] {source_name} payload ({label}) — delivered verbatim\n{excerpt}"
    identity = ""
    if source_name == "openobserve" and found.get("service") and found.get("stream"):
        identity = f"{found['service']}/{found['stream']}"
    return ParsedAlert(key=key, alert=alert, raw_text=raw_text, identity=identity)


def minimal_parsed_alert(source_name, body_text, reason, now):
    """Last-resort builder used only when `malformed_parsed_alert` itself
    failed: no salvage, a bounded excerpt, never raises."""
    try:
        text = body_text if isinstance(body_text, str) else repr(body_text)
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]
        excerpt = text[:EXCERPT_MAX]
    except Exception:
        digest, excerpt = "0" * 16, ""
    key = f"{source_name}:malformed/{digest}/{int(now // 3600)}"
    alert = {"host": "-", "service": "unparseable payload", "state": "unknown",
             "severity": "unknown", "output": excerpt, "timestamp": "",
             "source": source_name}
    return ParsedAlert(key=key, alert=alert,
                       raw_text=f"[UNPARSEABLE] {source_name} payload — delivered verbatim\n{excerpt}")
