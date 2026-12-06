"""OpenObserve alert-destination webhook adapter.

OpenObserve alert destinations POST a user-defined JSON template, so there is
no single fixed schema. Recommended destination template (paste into the
destination's "Body" field) so this adapter's field names line up:

    {"alert_name":"{alert_name}","stream":"{stream_name}","org_name":"{org_name}",
     "status":"{alert_status}","severity":"warning","tier":"",
     "start_time":"{alert_start_time}","end_time":"{alert_end_time}",
     "message":"{alert_description}","condition":"{alert_operator} {alert_threshold}",
     "count":"{alert_count}","agg_value":"{alert_agg_value}",
     "rows":{rows:5},"url":"{alert_url}",
     "unit":"{container_name}","host":"{hostname}"}

Field mapping:

* `status` (alias `alert_status`): `resolved`/`ok`/`recovered` marks a
  recovery -- the alert becomes severity `ok`, state `resolved`, whatever the
  template's `severity` says, and its store key gets a `/resolved` suffix so
  it never collides with the firing it closes. Anything else (or absent) is a
  firing. Enable recovery notifications on the rule to receive resolves.
* `agg_value` / `count` are OBSERVED values and populate `alert["value"]`
  (`value=<x>` / `count=<n>`); `condition` (or `trigger`/`threshold`, or
  `alert_operator` + `alert_threshold`) is the rule's threshold text and
  populates `alert["threshold"]`, never `value`.
* `rows` (or `result`/`records`) become `alert["details"]` and a capped
  `rows:` block in the delivered text; `url` becomes `alert["links"]`
  (http/https only); `end_time` is kept verbatim.
* `unit` / `container` / `container_name` and `host` / `instance` / `hostname`
  accept comma-separated lists: one distinct value is used, several are
  listed in the text and left out of the structured field.
* `service` carries the RULE name, flagged by `alert["service_role"] =
  "rule"`, so downstream code does not treat it as a container or unit.
* An optional top-level `tier` selects the routing tier.
* `query`/`sql`/`vrl` populate `check_command`.

Notes on the template: `{alert_*}` values are substituted without JSON
escaping, so a value containing a quote can make the body invalid JSON (the
server then delivers it verbatim as an unparseable alert). Row/column
truncation such as `{rows:5}` works; `{alert_description:N}` does not. A
rule-specific column that the rule does not select stays as the literal
`{name}`; this adapter treats such an unexpanded placeholder as absent.
Start/end times arrive as ISO strings or epoch microseconds.

Point the destination at `POST /ingest/openobserve`. Field names are read
defensively (several common aliases) so a slightly different template still
parses instead of hard-failing.

Deliberate, narrow exception to "parse() MUST be pure / no clock" (the base
SourceAdapter contract), mirroring nuncio/sources/generic.py: if the
destination template omits the start time, the idempotency key falls back to
an ingest-time minute-bucket rather than a hardcoded constant. A constant
would map every firing of the same alert+stream to ONE key forever -- since
`store.persist` is INSERT OR IGNORE, every firing after the first would be
silently dropped. The minute bucket still dedupes tight retries within the
same minute while letting distinct firings in different minutes through. The
clock is a module attribute so tests can monkeypatch
`nuncio.sources.openobserve._clock`.
"""
import json
import time

from nuncio.model import ParsedAlert, is_unexpanded_placeholder, normalize_severity
from nuncio.sources import SourceAdapter, register

_clock = time.time  # overridable for tests

_RESOLVED = frozenset({"resolved", "ok", "recovered"})
_ROWS_MAX_LINES = 10
_ROWS_MAX_LINE = 300
_ROWS_MAX_BLOCK = 3000


def _first(payload, *keys, default=""):
    for k in keys:
        v = payload.get(k)
        if v and not is_unexpanded_placeholder(v):
            return v
    return default


def _first_scalar(payload, *keys):
    """First alias holding a usable scalar (a number such as 0 counts),
    skipping empty strings and unexpanded placeholders. None if none."""
    for k in keys:
        v = payload.get(k)
        if v is None or isinstance(v, (bool, dict, list, tuple)):
            continue
        if isinstance(v, str) and (not v.strip() or is_unexpanded_placeholder(v)):
            continue
        return v
    return None


def _stringify(value):
    """Render an alias value (rows/condition/query) as `str`, deterministically
    and without ever raising. Strings pass through unchanged; dict/list/other
    JSON-ish values use json.dumps(sort_keys=True) -- same rationale as
    SourceAdapter._coerce_str_fields (double-quoted keys keep the redactor's
    quote-delimited kv_secret/env rules working, unlike Python repr())."""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except Exception:  # pragma: no cover -- defensive, json.dumps essentially never raises with default=str
        return str(value)


def _render_rows(value):
    """`alert["details"]` from the optional `rows`/`result`/`records` alias:
    a string passes through as-is; a list renders one row per line (each row
    stringified via `_stringify` -- a dict row becomes one compact,
    deterministic (sort_keys) JSON line, a string row passes through, any
    other type falls back to `str()`); a single dict (not wrapped in a list)
    renders as one line the same way. Never raises."""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return "\n".join(_stringify(row) for row in value)
    return _stringify(value)


def _strip_controls(text):
    """Drop C0 control characters (and DEL) except tab."""
    return "".join(c for c in text if c == "\t" or (ord(c) >= 32 and ord(c) != 127))


def _rows_block(details):
    """Bounded `rows:` text block for the delivered message: at most
    _ROWS_MAX_LINES non-blank lines of at most _ROWS_MAX_LINE chars, the
    block capped at _ROWS_MAX_BLOCK, plus a "more rows" marker. Control
    characters are stripped. Returns "" when there is nothing to show."""
    lines = [_strip_controls(l).rstrip() for l in str(details).splitlines()]
    lines = [l for l in lines if l.strip()]
    if not lines:
        return ""
    shown = [l if len(l) <= _ROWS_MAX_LINE else l[:_ROWS_MAX_LINE - 1] + "…"
             for l in lines[:_ROWS_MAX_LINES]]
    block = "\n".join(shown)[:_ROWS_MAX_BLOCK]
    extra = len(lines) - _ROWS_MAX_LINES
    if extra > 0:
        block += f"\n…[{extra} more rows]"
    return "rows:\n" + block


def _distinct(payload, *keys):
    """Distinct usable values for a unit/host field: a comma-separated string
    (or a JSON list) is split, stripped, de-duplicated in order, with empties
    and unexpanded placeholders dropped. The first alias that yields any
    value wins."""
    for k in keys:
        v = payload.get(k)
        if v is None or isinstance(v, dict):
            continue
        parts = v if isinstance(v, (list, tuple)) else [v]
        items = []
        for part in parts:
            for piece in _stringify(part).split(","):
                piece = piece.strip()
                if piece and not is_unexpanded_placeholder(piece) and piece not in items:
                    items.append(piece)
        if items:
            return items
    return []


def _links(payload):
    out = []
    for k in ("url", "alert_url", "link"):
        v = payload.get(k)
        if isinstance(v, str) and not is_unexpanded_placeholder(v):
            v = v.strip()
            if v.lower().startswith(("http://", "https://")) and v not in out:
                out.append(v)
    return " · ".join(out)


@register
class OpenObserve(SourceAdapter):
    name = "openobserve"

    def parse(self, payload, headers):
        if not isinstance(payload, dict):
            raise ValueError("openobserve payload must be a JSON object")
        alert_name = _first(payload, "alert_name", "alertName", "alert", default="-")
        stream = _first(payload, "stream", "stream_name", "streamName", default="-")
        start_time = _first(payload, "start_time", "alert_start_time", "startTime", default="")
        status = str(_first(payload, "status", "alert_status", default="")).strip().lower()
        resolved = status in _RESOLVED
        severity = _first(payload, "severity", "alert_severity", default="warning")
        message = _first(payload, "message", "alert_description", "description",
                         "alert_desc", default="")
        units = _distinct(payload, "unit", "container", "container_name")
        hosts = _distinct(payload, "host", "instance", "hostname")
        # No fabricated host (org/stream would give every O2 alert one shared
        # "same host" identity); "-" unless the template supplies a real one.
        host = hosts[0] if len(hosts) == 1 else "-"
        alert = {
            "host": host, "service": alert_name,
            "state": "resolved" if resolved else "firing",
            "severity": "ok" if resolved else normalize_severity(severity),
            "output": message, "timestamp": start_time, "source": self.name,
            # `service` is the RULE name, not a workload.
            "service_role": "rule",
        }
        # O2's destination template is user-defined JSON -- coerce
        # defensively (see SourceAdapter._coerce_str_fields).
        self._coerce_str_fields(alert)
        end_time = _first(payload, "end_time", "alert_end_time", "endTime", default="")
        if end_time:
            alert["end_time"] = _stringify(end_time)
        # Canonical "extra" keys, rendered/capped by nuncio.prompt._alert_block.
        rows = _first(payload, "rows", "result", "records", default=None)
        details = _render_rows(rows) if rows else ""
        if details:
            alert["details"] = details
        # `value` is the OBSERVED value only; the condition is `threshold`.
        value = ""
        agg = _first_scalar(payload, "agg_value", "alert_agg_value")
        if agg is not None:
            value = f"value={_stringify(agg)}"
        else:
            count = _first_scalar(payload, "count", "alert_count")
            if count is not None:
                value = f"count={_stringify(count)}"
        if value:
            alert["value"] = value
        threshold = _first(payload, "condition", "trigger", "threshold", default=None)
        if threshold:
            threshold = _stringify(threshold)
        else:
            op = _first_scalar(payload, "alert_operator")
            thr = _first_scalar(payload, "alert_threshold")
            threshold = " ".join(_stringify(x) for x in (op, thr) if x is not None)
        if threshold:
            alert["threshold"] = threshold
        query = _first(payload, "query", "sql", "vrl", default=None)
        if query:
            alert["check_command"] = _stringify(query)
        if len(units) == 1:
            alert["unit"] = units[0]
        links = _links(payload)
        if links:
            alert["links"] = links
        # Optional routing tier. Validated at ingest.
        tier = _first_scalar(payload, "tier")
        if tier is not None:
            alert["tier"] = _stringify(tier)
        # start_time absent: fall back to an ingest-time minute-bucket, never
        # a hardcoded constant -- see module docstring for why.
        bucket = start_time or str(int(_clock() // 60))
        key = f"{self.name}:{alert_name}/{stream}/{bucket}"
        if resolved:
            key += "/resolved"  # never collides with the firing's store key
            raw = f"[{stream}] {alert_name} resolved — {message or '(no message)'}"
        else:
            raw = f"[{stream}] {alert_name} — {message or '(no message)'}"
        if value:
            raw += f"\nobserved: {value}" + (f" (threshold {threshold})" if threshold else "")
        if len(units) > 1:
            raw += "\nunits: " + ", ".join(units)
        if len(hosts) > 1:
            raw += "\nhosts: " + ", ".join(hosts)
        block = _rows_block(details) if details else ""
        if block:
            raw += "\n" + block
        if links:
            raw += f"\nlink: {links}"
        # `key` keeps the per-evaluation window start (store PK / idempotency /
        # display); `identity` is the bucket-free EPISODE identity the
        # delivery-side repeat cooldown keys on (firing and resolve share it).
        return [ParsedAlert(key=key, alert=alert, raw_text=raw,
                            identity=f"{alert_name}/{stream}")]
