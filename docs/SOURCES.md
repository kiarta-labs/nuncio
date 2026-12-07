# Writing a source adapter

A source adapter maps one native monitoring-tool webhook payload to a list of canonical alert dicts. Everything downstream of ingest — the store, redactor, prompt builder, engine, delivery — only ever sees the canonical shape, so the rest of Nuncio doesn't need to know anything about your tool.

Nuncio ships adapters for CheckMK, Grafana, Prometheus Alertmanager, and OpenObserve, plus a `generic` fallback for anything that doesn't have one.

### The optional `identity` (repeat cooldown)

`ParsedAlert.identity` is an OPTIONAL, bucket-free identity for the alert *episode* — everything but the per-event part. Only the delivery-side repeat cooldown (`NUNCIO_COOLDOWN_S`) reads it, and returning `""` (the default) means your source never participates: nothing about your source's behaviour changes.

Declare one when the same unresolved problem reaches Nuncio more than once under different event keys. OpenObserve is the canonical case: its payload carries the evaluation's query-window start, so the idempotency key `openobserve:<alert_name>/<stream>/<start_time>` changes on every re-evaluation and can never dedupe. Its identity is therefore `<alert_name>/<stream>`. Include a per-event component (a timestamp, a sequence, the raw payload) and the cooldown degenerates to no-op — that is the bug, not the fix. Delimiters in the value are fine: identity is only ever compared verbatim against itself (within the same source), never parsed.

### The optional `episode` (recovery title reuse)

`ParsedAlert.episode` is a second, separate optional identity: the firing and its resolve share it, and Nuncio uses it to give the recovery the problem's title. It does **not** participate in the repeat cooldown. Built-in adapters set it from the source's native identity — OpenObserve falls back to `identity`, Grafana/Alertmanager use the webhook `fingerprint`, CheckMK uses `NOTIFY_SERVICEPROBLEMID`/`NOTIFY_HOSTPROBLEMID` plus host/service. Empty means no recovery-title reuse; the model title/seed is the fallback. Do not put a per-event component in it.

## The interface

```python
from nuncio.sources import SourceAdapter, register

@register
class MySource(SourceAdapter):
    name = "mytool"  # becomes the URL slug: POST /ingest/mytool

    def parse(self, payload: dict, headers: dict) -> list[dict]:
        """Map ONE native POST body to a list of canonical alert dicts.
        May return more than one (Alertmanager and Grafana both batch
        multiple alerts in a single webhook call).

        Raise ValueError on unparseable input -- the server then delivers
        the original body verbatim as an `[UNPARSEABLE]` alert (see below).
        """
        return [{
            "host": payload["host"],
            "service": payload["check_name"],
            "state": payload["status"],       # e.g. "OK" / "WARNING" / "CRITICAL"
            "output": payload["message"],
            "timestamp": payload["time"],
        }]
```

### Malformed input

A body that cannot be turned into alerts is never dropped. When the body is not valid JSON (after one lenient retry that tolerates raw control characters inside strings), is valid JSON but not an object, or `parse()` raises `ValueError`, Nuncio persists it and delivers it verbatim, prefixed `[UNPARSEABLE] <source> payload (<reason>)`. Alert name, host, tier, severity and lifecycle status are salvaged from the text with a conservative pattern match when they are present, so a tier-routed channel still gets it and a resolved status is shown as `ok`. The HTTP status is `200` once the body is stored, so a sender that retries on errors does not double-deliver; a storage failure returns `500`. The body is never sent to the LLM. Authentication, an unknown source (`404`) and an empty or oversized body (`400`) behave as before. Because of this, a test payload that an adapter rejects (an empty Grafana `alerts` list, for example) now produces a visible `[UNPARSEABLE]` alert instead of an error response.

## Canonical alert fields

| Field | Type | Meaning |
|---|---|---|
| `host` | str | The affected host/entity. |
| `service` | str | The check/service/rule name. |
| `state` | str | The tool's own state string (passed through, not normalized). |
| `output` | str | The human-readable alert text/body. |
| `timestamp` | str | The tool's own timestamp for the event. |

An adapter may also set an optional `tier` (a raw string): the routing tier the sender chose. Nuncio validates and normalizes it at ingest, applies the `?tier=` URL value and the configured default when it is absent, and replaces it with the final value (`""` for none). The built-in adapters read it from: generic `tier` field, Grafana and Alertmanager per-alert `labels.tier`, OpenObserve a top-level `tier` field (add it to the destination template), CheckMK nothing (use `?tier=` on the ingest URL; with the bundled notification plugin, put the query on parameter 1, e.g. `http://nuncio:8095?tier=p2`, and it is passed to `/ingest/checkmk` on both the normal path and the spool drain). See "Routing tiers" in [CONFIGURATION.md](CONFIGURATION.md).

An adapter may set `service_role = "rule"` to say that `service` holds a rule or alert name rather than a workload. Nuncio then does not treat the name as a container or unit when choosing evidence collectors, resolving units or querying logs, and it builds the notification title from the unit or host instead. Absent, `service` keeps its usual meaning. Only the OpenObserve adapter sets it.

An adapter that reads a field the sender templated should skip values that are still an unexpanded placeholder such as `{alert_name}` or `{message:200}` (`nuncio.model.is_unexpanded_placeholder` tests for one). The built-in OpenObserve and generic adapters treat such a value as absent.

Non-string values in these fields are coerced to a JSON string representation at parse time — return strings directly where you can, but a stray int/dict won't break anything downstream.

## Severity and lifecycle state (determinism)

An adapter should also set a canonical `severity` — one of `ok`, `info`, `warning`, `critical`, `unknown`. This is the single value that drives the notification glyph AND the enrichment *disposition* (whether the alert is framed as a resolved recovery, a passive informational note, or an active problem), so it must be derived **deterministically from the source's own lifecycle state — never from a rule name, label, or free-text severity string the LLM might echo.**

The rule of thumb every built-in adapter follows:

- A **recovery / resolved** transition (`RECOVERY`, `status="resolved"`, an `OK`/`UP` state) → `severity="ok"`, **regardless of the firing rule's configured severity.** A rule labelled "critical" that just recovered is `ok`, not critical — otherwise a resolved alert would render with the problem glyph and a "likely cause" it no longer has. Grafana's and Alertmanager's adapters force `ok` on resolved for exactly this reason.
- A genuinely **informational** event with no problem/recovery semantics (a scheduled action report, a batch-complete notice) → `severity="info"`.
- Everything else maps the native state to `warning` / `critical`, or `unknown` when the payload is ambiguous.

Downstream, disposition is enforced in code, not left to the model: `ok` → recovery framing, `info` → a passive summary, and both have "likely cause" and "suggested checks" **stripped after inference** so a resolved or informational alert can never carry problem-framing even if the model tries to add it. Getting `severity` right in the adapter is therefore what makes the whole enrichment deterministic.

## Optional extra fields

Beyond the five base fields above, an adapter may also set any of the following canonical keys when the native payload has the data. They're rendered into the `## Alert` block alongside the base fields, each length-capped, and are entirely optional — omit any you don't have, they simply don't appear in the prompt.

| Field | Meaning |
|---|---|
| `details` | Long-form context — log excerpt, matched rows, extended plugin output. |
| `perfdata` | Raw performance/metric data attached to the check. |
| `check_command` | The check, query, or command that produced the alert. |
| `event` | The notification/event type (e.g. `PROBLEM`, `RECOVERY`). |
| `ack` | Acknowledgement author/comment, if the problem is acked. |
| `downtime` | Scheduled-downtime state, if any. |
| `groups` | Host/service group or tag membership. |
| `address` | The host's address/alias. |
| `recurrence` | A note that this is a repeat notification of the same problem. |
| `value` | The OBSERVED value that triggered the alert (for example `count=3`). |
| `threshold` | The condition or threshold text the value is compared with (for example `>= 10`). |
| `links` | Related URLs — runbook, dashboard, panel. |

This is a fixed allowlist (see `nuncio/prompt.py`'s `_EXTRA_FIELD_SPECS`) — it's the boundary that keeps arbitrary adapter- or ingest-supplied keys from reaching the LLM as free-form prompt text. Setting a key outside this list on your alert dict has no effect; it's silently dropped when the prompt is assembled. Each field is length-capped and treated as data, not instructions, exactly like the base fields — see [`CONFIGURATION.md`](CONFIGURATION.md#extra-field-enrichment) for the caps and the built-in CheckMK/Grafana/OpenObserve adapters for worked examples of populating them from a native payload.

`parse()` must be pure: no I/O, no wall clock. Use timestamps from the payload itself. (The `generic` adapter is the one documented, narrow exception, because it has to cope with payloads that provide no timestamp at all — see `nuncio/sources/generic.py`.)

## OpenObserve

OpenObserve destinations post whatever JSON template you write. This body lines up with the adapter's field names:

```
{"alert_name":"{alert_name}","stream":"{stream_name}","org_name":"{org_name}",
 "status":"{alert_status}","severity":"warning","tier":"",
 "start_time":"{alert_start_time}","end_time":"{alert_end_time}",
 "message":"{alert_description}","condition":"{alert_operator} {alert_threshold}",
 "count":"{alert_count}","agg_value":"{alert_agg_value}",
 "rows":"{rows:5}","url":"{alert_url}",
 "unit":"{container_name}","host":"{hostname}"}
```

Things to know:

- **Recoveries.** Enable recovery notifications on the rule. A `status` of `resolved`, `ok` or `recovered` becomes severity `ok` whatever the template's `severity` says. Its store key is the firing's key plus `/resolved`, so the two never collide; both share the same identity `<alert_name>/<stream>`.
- **Observed value vs threshold.** `count` and `agg_value` populate `value`; `condition` populates `threshold`. The notification title shows the observed count (`×3`) and never the threshold.
- **No JSON escaping.** OpenObserve substitutes `{alert_*}` values without escaping them, so a description containing a double quote makes the body invalid JSON. Nuncio delivers such a body as an `[UNPARSEABLE]` alert with the rule name and tier salvaged. Truncation such as `{rows:5}` works; `{alert_description:N}` does not.
- **Rows** (`rows`, `result` or `records`, a JSON list of strings or one newline-separated string) are rendered as at most 10 lines of 300 characters in the delivered text and passed to the analysis.
- **Absent columns.** A rule-specific column the rule does not select stays as the literal `{name}`; it is treated as absent. `unit` and `host` accept comma-separated lists: one distinct value is used, several are listed in the text only.
- **Times** arrive as ISO strings or epoch microseconds.

## Registering it

Adapters registered inside the `nuncio` package register themselves on import. A third-party adapter shipped as its own module registers the same way — just via `@register` in your own code — and gets loaded at startup by pointing `NUNCIO_EXTRA_SOURCES` at it:

```bash
NUNCIO_EXTRA_SOURCES=mypackage.mysource
```

Comma-separate multiple modules if you have more than one. No forking of Nuncio required.

## Testing your adapter

Feed it a real (or representative) payload captured from your tool and assert on the returned canonical dicts — see `tests/test_sources_*.py` for the pattern used by the built-in adapters.
