# Configuration reference

Nuncio is configured entirely through environment variables prefixed `NUNCIO_`, plus an optional JSON/YAML-subset file for settings that don't fit a flat env var (see `NUNCIO_CONFIG` below). There are no config files baked into the image and no hidden defaults tied to any particular deployment.

`NUNCIO_LLM_URL` is the only required setting. An unrecognized `NUNCIO_*` variable is logged as a warning at startup (typo detection) rather than silently ignored.

The effective configuration (with every secret masked by Nuncio's own redactor) is available at `GET /config.json` and logged once at startup.

## LLM (required)

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_LLM_URL` | *(none — required)* | Base URL of any OpenAI-compatible chat-completions endpoint, e.g. `http://your-llm-gateway:11434/v1`. The `/v1` suffix is the documented convention and is accepted either way — with or without a trailing `/v1`, the client appends `/chat/completions` correctly and never doubles it. |
| `NUNCIO_LLM_KEY` | `""` | API key / bearer token for `NUNCIO_LLM_URL`, if required. |
| `NUNCIO_LLM_MODEL` | `default` | Model name/alias requested from `NUNCIO_LLM_URL`. |
| `NUNCIO_LLM_PROVIDER` | `""` (legacy trio) | Provider id from `NUNCIO_PROVIDERS_JSON` for the private plane (settings-screen editable, live). Entry fields win, with the legacy model/timeout as fallback for fields the entry leaves empty. Entry headers do NOT inherit the legacy headers (headers can carry credentials — an entry states its own). |

### Trusted providers

A registry entry with `"trusted": true` receives the full unredacted alert + context on the private plane (no secret-pattern, entropy, or scrub passes). Trust is env-only (restart to change) — there is deliberately no settings-screen toggle, since flipping trust redefines the data boundary. A trusted flag on a non-local endpoint logs a loud startup warning (raw text will leave the network) but still boots: that is an allowed explicit choice, never an accident.

Mechanics: trust is captured per-alert at ingest and rides the work queue (a live selector flip never re-routes an in-flight alert). Prompts, evidence, and delivered detail carry raw content; the store (bundle audit, stats columns), logs, and dashboard reads stay redacted — raw text never rests. Load-shed/expiry/restart paths always use the redacted copy. A trusted alert skips the knowledge garnish and assist deferral unless that plane's own provider is also trusted. Delivered raw content cannot be clawed back — start with one trusted provider and soak.
| `NUNCIO_LLM_TIMEOUT_S` | `10.0` | Per-attempt LLM call timeout, in seconds. |
| `NUNCIO_LLM_MAX_TOKENS` | `400` | Cap on tokens requested from the LLM per enrichment. |
| `NUNCIO_LLM_CB_FAILS` | `3` | Retryable LLM failures (5xx/429/transport) within the window that trip the enrichment circuit breaker. `0` disables the breaker. With a provider registry configured, each provider gets its OWN breaker (same knobs for all) — trips/cooldowns are isolated per endpoint and survive selector flips; the unlabelled `nuncio_llm_breaker_*` series tracks the active provider while `nuncio_llm_breaker_*{provider="…"}` covers each registry entry. |
| `NUNCIO_LLM_CB_WINDOW_S` | `300` | Sliding window (seconds) over which retryable LLM failures are counted. |
| `NUNCIO_LLM_CB_COOLDOWN_S` | `60` | Time (seconds) the circuit stays open — enrichment fails fast to the raw fallback — before one half-open probe call decides recovery. |
| `NUNCIO_LLM_HEADERS` | `{}` | Extra HTTP headers sent with every LLM request, as a JSON object string. |
| `NUNCIO_LLM_EXTRA_BODY` | `""` | Extra request fields merged into every private-plane chat-completion body, as a JSON object string (env-only). The legacy single-provider counterpart of a registry entry's `extra_body` (see below): used only when no `NUNCIO_LLM_PROVIDER` is selected, and — like `NUNCIO_LLM_HEADERS` — never inherited by a registry provider or by the knowledge/assist planes. Same validation as `extra_body`. |
| `NUNCIO_PROVIDERS_JSON` | `{}` | **Provider registry** (env-only, restart to change): a JSON object mapping a short provider id to `{base_url, model, timeout_s, headers, api_key_ref, trusted, extra_body}`. Secrets never live here — `api_key_ref` names an environment variable resolved at boot (absent ref = unauthenticated; present-but-unresolvable ref against a non-local endpoint is a fatal `ConfigError`; warn-only when local). At most 16 providers. Per-plane selectors below choose among registry ids; empty selector = the legacy trio on that row. When no registry is configured the providers pane shows the legacy wiring as read-only inventory. |

### Provider request fields (`extra_body`)

Some OpenAI-compatible gateways and models reason by default, and the reasoning tokens count against `max_tokens`: the visible answer then comes back empty or truncated. Each provider can carry an optional `extra_body` object, merged into every chat-completion request that provider serves (private enrichment, the knowledge plane, the assist plane, the provider test probe and the enrichment canary), so you can pass provider-specific fields such as one that switches reasoning off:

```json
{"fast": {"base_url": "https://gateway.example.com/v1", "model": "my-model",
          "extra_body": {"reasoning": {"enabled": false}}},
 "other": {"base_url": "https://api.example.com/v1",
           "extra_body": {"thinking": {"type": "disabled"}}}}
```

(That is the value of `NUNCIO_PROVIDERS_JSON`.) Without a registry, set `NUNCIO_LLM_EXTRA_BODY='{"reasoning": {"enabled": false}}'` for the private plane.

Rules, checked at startup (a violation is a fatal `ConfigError`): it must be a JSON object with string keys, at most 4 KB serialized, and it may not set `model`, `messages`, `max_tokens`, `response_format`, `stream`, `tools` or `tool_choice` — those belong to the request pipeline. The request is built first and the extra fields are added after it, so they can add or replace other fields but never those. Like `headers`, `extra_body` is never inherited from the legacy env: an entry that needs it states it. Providers without it send exactly the request they always did. The effective-config log and `/providers.json` show each provider's `extra_body` with string values passed through the redactor, but keep credentials out of it anyway.

## Knowledge plane (optional second LLM)

**On by default**, and by default it shares the enrichment (private) plane's endpoint, model, and key — nothing extra to configure for a working knowledge plane out of the box. An optional second, typically-hosted LLM that can add generic, non-sensitive guidance to alerts of specific, operator-chosen classes — the private plane above ALWAYS produces the real enrichment first; the knowledge plane, when it fires, only appends a clearly-labeled "General guidance" footer to that result. It never replaces the private plane, and a knowledge-plane failure (disabled, unreachable, timeout, empty response) never affects delivery — the private-plane result ships either way.

**Inheritance.** `NUNCIO_KNOWLEDGE_URL`/`_MODEL`/`_KEY` are each optional: leave any of them empty and it inherits the corresponding `NUNCIO_LLM_URL`/`_MODEL`/`_KEY` value. `NUNCIO_KNOWLEDGE_URL`/`_KEY` stay env-only (never settable via the settings screen — see the security perimeter note below); `NUNCIO_KNOWLEDGE_MODEL` is settings-screen editable.

**Classification table.** A built-in, identifier-free default table covers all five built-in categories (`hardware`/`storage`/`network`/`container`/`generic`) out of the box — enabling the plane is never a silent no-op. An operator-authored table (`classification_table` in an `NUNCIO_CONFIG` file, see [`config.example.json`](../config.example.json) for a ready-to-copy template) is merged **on top of** the built-in default, per-key — an override for one category leaves the others at their built-in default. **Caveat:** any operator-authored table string MUST itself stay generic and identifier-free — the anonymisation guarantee only holds if every value in the table does.

**Evidence and confidence gating.** The garnish is added only when there is evidence for the alert's class: the alert carries a category, or its text matched the class keywords. It is also skipped when the enrichment reported a confidence of 0.5 or higher, since a confident analysis needs no generic guidance. As a result the garnish fires less often than before, and in particular it is narrower for alerts that arrive with only a service name and no category or matching keyword, such as service-only alerts from CheckMK or Grafana. The footer is separated from the analysis by a `---` line, and short-form messages (push notifications, email previews) stop at that line.

**Redundancy skip (honest default).** At the default combination — full enrichment depth (`NUNCIO_ENRICH_DEPTH=full`) plus the knowledge plane inheriting the private plane's endpoint and model — the garnish call is automatically **skipped**: the full-depth deep RCA call has already run the identical model against the full real context, so a second, generic, context-free call against that same model adds latency and tokens for no new information. The garnish therefore meaningfully fires only in `low` depth, or once you point the knowledge plane at a genuinely distinct endpoint/model.

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_KNOWLEDGE_ENABLED` | `true` | Enable the knowledge plane. Knowledge-plane calls are anonymised: only a generic, identifier-free problem-class description is ever sent — never alert text, hostnames, or any identifier. |
| `NUNCIO_KNOWLEDGE_URL` | `""` (inherits `NUNCIO_LLM_URL`) | Base URL. Same `/v1`-tolerant convention as `NUNCIO_LLM_URL`. Only anonymised problem-class strings are ever sent to this endpoint. |
| `NUNCIO_KNOWLEDGE_KEY` | `""` (inherits `NUNCIO_LLM_KEY`) | API key, if required. Only anonymised problem-class strings are ever sent to this endpoint. |
| `NUNCIO_KNOWLEDGE_MODEL` | `""` (inherits `NUNCIO_LLM_MODEL`) | Model name/alias. |
| `NUNCIO_KNOWLEDGE_PROVIDER` | `""` (inherit private plane) | Provider id from `NUNCIO_PROVIDERS_JSON` for the knowledge plane (settings-screen editable, live). Empty preserves the inheritance + redundancy-skip behavior above. |

**Privacy invariant:** Knowledge-plane calls are anonymised: only a generic, identifier-free problem-class description is ever sent — never alert text, hostnames, or any identifier. The ONLY string the knowledge plane can ever receive is the classification table's VALUE for a matched class — never the alert's own text, host, service, output, or the private plane's enrichment. An alert's "class" is its `category` field (an adapter-supplied hint, or the same built-in heuristic — `hardware`/`storage`/`network`/`container`/`generic` — used elsewhere); the classification table's keys should match one of those. An alert whose class isn't in the table, or with the plane disabled, makes zero knowledge-plane calls — there is no code path that can send it raw alert content.

Example `NUNCIO_CONFIG` (JSON) classification table (same content as [`config.example.json`](../config.example.json)) — overrides just these two categories, `hardware`/`network`/`generic` still fall back to the built-in default:

```json
{
  "classification_table": {
    "storage": "common causes and standard fixes for a filesystem/mount failure on Linux",
    "container": "common causes and standard fixes for a crashed or restarting container"
  }
}
```

## Assist plane (optional, out-of-band)

Off by default. A SINGLE, optional call to a hosted LLM (Gemini, OpenAI, or any OpenAI-compatible endpoint) made STRICTLY AFTER the primary alert has already been delivered — never inside the 30s alert budget (`NUNCIO_BUDGET_S`). It runs on its own dedicated worker thread with its own separate budget (`NUNCIO_ASSIST_TIMEOUT_S`, default 60s), so a hung or slow assist call can never delay, or affect the outcome of, the primary alert — by the time the assist call even starts, the primary alert has already gone out. This is NOT an agentic loop: one scrub, one call, one insight (or none).

**Where it delivers.** The assist plane only ever enriches the FULL/rich delivery leg, never the terse/brief one:
- If you configure at least one BRIEF-verbosity channel (`ntfy`/`telegram`/`apprise`) AND at least one FULL-verbosity channel (`email`/`slack`/`webhook`/`stdout`), an eligible alert is *deferred*: the brief leg ships immediately (this is what discharges the never-lose guarantee — see [`observability.md`](observability.md) or the engine's own docstring), and the full leg waits for the assist call, then ships with a labeled `--- External assist (scrubbed):` block appended, at most `NUNCIO_ASSIST_TIMEOUT_S` later.
- If you only configure FULL-verbosity channels (e.g. `NUNCIO_DELIVERY=email` alone), there's no brief leg to defer past — the alert ships in full immediately, exactly like `NUNCIO_ASSIST_ENABLED=false` would, and the assist result (if any) arrives afterward as a **separate**, clearly-labeled `Assist follow-up: <headline>` message rather than being merged into the alert that already went out.
- If you only configure BRIEF-verbosity channels (e.g. `ntfy` alone), the assist plane never fires — there's no FULL channel to deliver even a follow-up into.
- Any assist failure or timeout never re-sends the primary alert (already delivered) and never blocks it — the rich leg, when applicable, simply ships late with no insight appended instead.

**What may leave the process** is gated by TWO independent settings on purpose — `NUNCIO_ASSIST_DATA_POSTURE` picks *what* may leave, `NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK` is a separate attestation that an operator actually intended that. Both env-only (never settable via the settings screen) — a single typo'd flag can never leak more than intended:

| Posture | What leaves the process |
|---|---|
| `generic` (default) | Only the alert's category + severity + this deployment's `classification_table` generic string for that category (the SAME allowlisted, identifier-free strings the knowledge plane above uses). No alert text, no host/service, no log lines — ever. |
| `scrubbed-real` | The alert's own (already-redacted) content — headline, top evidence sections (correlated/recurrence/first 20 log lines), and the private enrichment's first line — additionally run through a stricter scrubber (`nuncio.redactor.scrub_for_assist_plane`) that ALSO replaces emails, IPv4/IPv6 addresses, full domains, and known-shape usernames with stable `<type-N>` placeholders before anything leaves the process. Requires `NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK=true` at startup, or Nuncio refuses to boot. |

**Honest scrubbing limitation:** the assist scrubber only catches usernames in `user=`/`username=`/`login=`-shaped key-value pairs and `/home/<name>/` paths. A name mentioned in ordinary prose ("ping me, kirit, if this recurs") has no reliable generic pattern and will **not** be caught. Cover org-specific identifying shapes via `NUNCIO_REDACT_EXTRA`, same mechanism as any other secret shape.

A second, opposite-direction quirk: because the secrets-first pass runs before the scrubber's own placeholder rules, a long multi-level hostname whose leading label contains digits (e.g. `svr01.lan.example.net`) can get swept up whole as `«REDACTED:high_entropy»` instead of keeping the bare host label — this is over-redaction, never a leak, and common short hostnames like `svr.kirits.net` → `svr` are unaffected.

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_ASSIST_ENABLED` | `false` | Enable the assist plane. Requires `NUNCIO_ASSIST_URL` to already be set in the environment. |
| `NUNCIO_ASSIST_URL` | `""` | Base URL, required if enabled. Same `/v1`-tolerant convention as `NUNCIO_LLM_URL` — plus one extra case: a base already ending `/openai` (Gemini's OpenAI-compat shape, `.../v1beta/openai`) gets `/chat/completions` appended without an extra `/v1`. |
| `NUNCIO_ASSIST_KEY` | `""` | API key, if required. |
| `NUNCIO_ASSIST_MODEL` | `""` | Model name/alias. Recommend a **Flash-tier** (fast) alias, not a Pro-tier one: a Pro-tier alias commonly returns HTTP 429 on a free-tier key — paying for billing removes the 429s, but also flips that provider's terms to no-training on your traffic, a tradeoff worth making deliberately rather than by accident. A Flash-tier alias measured ~19s average / ~32s worst-case round trip in practice, comfortably inside the 60s default timeout. |
| `NUNCIO_ASSIST_DATA_POSTURE` | `generic` | `generic` or `scrubbed-real` — see the table above. |
| `NUNCIO_ASSIST_CONFIRM_EXTERNAL_OK` | `false` | Required (`true`) if `NUNCIO_ASSIST_DATA_POSTURE=scrubbed-real`; irrelevant for the default `generic` posture. |
| `NUNCIO_ASSIST_SEVERITIES` | `critical` | Comma-separated subset of `critical`\|`warning`\|`info`\|`ok`\|`unknown` — only alerts at one of these severities are ever deferred to the assist plane. |
| `NUNCIO_ASSIST_TIMEOUT_S` | `60.0` | The assist plane's OWN post-delivery budget, in seconds — entirely separate from `NUNCIO_BUDGET_S`; the assist call never runs inside the 30s alert deadline. |
| `NUNCIO_ASSIST_PROVIDER` | `""` (legacy trio) | Provider id from `NUNCIO_PROVIDERS_JSON` for the assist plane (settings-screen editable, live). |

## Delivery

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_DELIVERY` | `stdout` | Comma-separated adapter names to fan out to: `stdout`, `apprise`, `ntfy`, `telegram`, `slack`, `webhook`, `email`. |
| `NUNCIO_DELIVERY_TITLE` | `Nuncio alert` | Deprecated/unused as of v0.3.0 -- titles are now built from each alert's headline (`nuncio.envelope.build_headline`). Kept settable, never consulted. |
| `NUNCIO_BRIEF_TITLE_CLAUSE` | `false` | Use the model's summary (the first enrichment line) as the brief title tail for problems and recoveries. Rule-role alerts always use it; generic alerts only when this is true. The raw issue is the fallback if the model line is bare/low-value. The title is capped at 42 chars (Bark-preview width, word boundary). A recovery's `Resolved at HH:MM` preamble is stripped only when a `;`/`:` follows; otherwise the full sentence is kept. Off by default. |
| `NUNCIO_BRIEF_TITLE_ENTITY` | `true` | Prefix the brief title with the fixed entity (host/service/rule). `false` = the model summary alone, which fits the Bark preview; the entity stays in the group/subtitle/body. |
| `NUNCIO_BRIEF_TITLE_MIN_CONFIDENCE` | `0.5` | Minimum model confidence for the title summary; `0.0` accepts the text rung (no confidence). The homelab uses `0.0`. |
| `NUNCIO_BRIEF_TITLE_MAX_CHARS` | `42` | Character cap for the brief title (word boundary); `0` = no cap. The Bark preview is about 42 characters. |
| `NUNCIO_BRIEF_TITLE_MAX_WORDS` | `0` | Word cap for the brief title, excluding the severity glyph and the entity dash; `0` = no cap. Applied after the strip literals. |
| `NUNCIO_BRIEF_TITLE_STRIP_BEFORE` | `""` | Comma-separated literal prefixes (case-insensitive) removed from the title summary, e.g. a provider/source tag. Applied after the first comma/semicolon segment. |
| `NUNCIO_BRIEF_TITLE_STRIP_AFTER` | `""` | Comma-separated literal suffixes (case-insensitive) removed from the title summary, e.g. a trailing `signature`. Applied after the first comma/semicolon segment and before the length cut. |
| `NUNCIO_BRIEF_RECOVERY_REUSE` | `true` | Give a recovery the same issue phrase as the problem it resolves, matched by the source's episode identity (O2 `alert_name/stream`, Grafana/Alertmanager native fingerprint, CheckMK problem id) within 48h. Off falls back to the model title/seed. |
| `NUNCIO_BRIEF_BODY_MAX_CHARS` | `240` | Character cap for the whole plain-text brief body; `0` = no cap. |
| `NUNCIO_BRIEF_BODY_MAX_WORDS` | `0` | Per-line word cap for the brief body; `0` = no cap. Keeping the cap per line preserves `Likely:`/`Next:` rather than dropping a section. |
| `NUNCIO_BRIEF_BODY_STRIP_BEFORE` | `""` | Comma-separated literal prefixes (case-insensitive) removed from each brief body line. |
| `NUNCIO_BRIEF_BODY_STRIP_AFTER` | `""` | Comma-separated literal suffixes (case-insensitive) removed from each brief body line. |
| `NUNCIO_BRIEF_DETAIL` | `off` | What precedes the model's `Likely:`/`Next:` lines in the plain-text brief: `off` (legacy), `summary` (the model's first line), `issue` (the raw alert's first line), or `both`. `issue` is the no-repeat choice when the title already carries the model summary. A recovery gets `Resolved: <issue>` plus the model's recovery line. Off by default. |
| `NUNCIO_APPRISE_URL` | `""` | Apprise gateway notify URL (`/notify/<key>`, optionally `?tag=<tag>`). Don't embed credentials; use the two settings below. |
| `NUNCIO_APPRISE_USER` | `""` | Apprise API login user, sent as HTTP Basic auth, for an API that requires a login. |
| `NUNCIO_APPRISE_PASSWORD` | `""` | Apprise API login password. |
| `NUNCIO_APPRISE_FORMAT` | `""` | `text`, `markdown` or `html`, sent as the payload `format`. Empty = omitted. `text` uses the plain-text brief (short title, recurrence-only subtitle, `Likely:`/`Next:`, no Markdown/URL); `markdown` uses the structured markdown brief (issue, likely cause, next check, link). Bark should use `text`: its banner does not preserve Markdown. |
| `NUNCIO_APPRISE_TIER_TAG` | `false` | When true and the alert has a routing tier, send the tier as the payload `tag` and drop any `tag` from the URL query. Apprise API prefers a body `tag` over the URL's `?tag=`. |
| `NUNCIO_APPRISE_FALLBACK_TAG` | `""` | Tag for the one-shot retry when a tier-tagged send is definitively not delivered (HTTP error such as 424 "no URL matched that tag", or 204). Empty = the URL's own `?tag=`, else untagged. A timeout is never retried. |
| `NUNCIO_APPRISE_TEMPLATE` | `false` | Send `template: {group, subtitle, click, id}` from the envelope. Values are sanitised for Apprise API (control characters and line separators become spaces, whitespace is collapsed, at most 1024 characters, empty values omitted). A send that carried a template and is refused is retried once without it (see DELIVERY.md) for Apprise setups that map them to a push service's grouping, subtitle, click-through URL and id. |
| `NUNCIO_NTFY_URL` | `""` | ntfy server URL. |
| `NUNCIO_NTFY_TOPIC` | `""` | ntfy topic. |
| `NUNCIO_NTFY_TOKEN` | `""` | ntfy access token, if the topic is protected. |
| `NUNCIO_TELEGRAM_BOT_TOKEN` | `""` | Telegram bot token. |
| `NUNCIO_TELEGRAM_CHAT_ID` | `""` | Telegram chat id to send to. |
| `NUNCIO_SLACK_WEBHOOK_URL` | `""` | Slack incoming webhook URL. |
| `NUNCIO_WEBHOOK_URL` | `""` | Generic webhook URL. |
| `NUNCIO_WEBHOOK_HEADERS` | `{}` | Extra headers for the generic webhook, as a JSON object string. |
| `NUNCIO_WEBHOOK_TEMPLATE` | `""` | Optional body template for the generic webhook; empty uses the adapter's default JSON body. |
| `NUNCIO_EMAIL_SMTP_HOST` | `""` | SMTP host. |
| `NUNCIO_EMAIL_SMTP_PORT` | `587` | SMTP port. |
| `NUNCIO_EMAIL_USER` | `""` | SMTP auth user (login skipped if empty). |
| `NUNCIO_EMAIL_PASSWORD` | `""` | SMTP auth password. |
| `NUNCIO_EMAIL_FROM` | `""` | `From:` address. |
| `NUNCIO_EMAIL_TO` | `""` | Comma-separated `To:` address(es) -- a delivery target, treated as a credential. |
| `NUNCIO_EMAIL_TLS` | `starttls` | One of `starttls`, `ssl`, `none`. |
| `NUNCIO_EMAIL_SUBJECT_PREFIX` | `""` | Prepended to the subject, e.g. `[Nuncio]`. The tier prefix (`[P0]`, `[OK]`) follows. |
| `NUNCIO_EMAIL_FROM_NAME` | `""` | Display name for the From header, e.g. `Nuncio`. The address stays `NUNCIO_EMAIL_FROM`, so the envelope, `Message-ID` domain and `Reply-To` remain the plain address. |
| `NUNCIO_EMAIL_REPLY_TO` | `""` | `Reply-To` address; empty uses `NUNCIO_EMAIL_FROM`. |
| `NUNCIO_EMAIL_MAX_BYTES` | `100000` | Cap on the HTML email; evidence is dropped least-important-first, then a hard byte cut as last resort. Gmail clips around 102 KB. |
| `NUNCIO_PUSHOVER_TOKEN` | `""` | Pushover application token. |
| `NUNCIO_PUSHOVER_USER` | `""` | Pushover user key. |
| `NUNCIO_PUSHOVER_DEVICE` | `""` | Optional device name; empty sends to every device. |
| `NUNCIO_PUSHOVER_SOUND` | `siren` | Sound for an emergency (priority 2) message. |
| `NUNCIO_PUSHOVER_RETRY` | `60` | Seconds between repeats of an unacknowledged P0 (Pushover minimum 30). |
| `NUNCIO_PUSHOVER_EXPIRE` | `3600` | Seconds an unacknowledged P0 may repeat (Pushover maximum 10800). |
| `NUNCIO_DELIVERY_VERBOSITY` | `{}` | JSON object of adapter name -> `"brief"` \| `"full"`, overlaying the built-in default (`ntfy`/`telegram`/`apprise` = brief; `email`/`slack`/`webhook`/`stdout` = full). An unknown adapter name logs a startup warning; an invalid value is a fatal `ConfigError`. |
| `NUNCIO_DELIVERY_TIMEOUT_S` | `30` | Socket timeout for the HTTP-based delivery adapters (`apprise`, `ntfy`, `telegram`, `slack`, `webhook`, `pushover`); not used by `email` (its own SMTP timeout) or `stdout` (no transport). |
| `NUNCIO_DELIVERY_RETRIES` | `3` | Extra send attempts after the first, with exponential backoff, wired into the shared `Retrying` wrapper. A timeout is never retried regardless of this value -- the send may have already reached the channel, and the POST is not idempotent (see `SendTimeout` in `nuncio/delivery/__init__.py`). |
| `NUNCIO_FLAP_THRESHOLD` | `0` | Number of alternating problem/ok deliveries for the same alert fingerprint within `NUNCIO_FLAP_WINDOW_S` before flap suppression kicks in. `0` disables the feature entirely -- nothing is ever suppressed. Grouping is by fingerprint (`nuncio.fingerprint`), never by rendered text. |
| `NUNCIO_FLAP_WINDOW_S` | `10800` (3h) | Backward window the flap threshold is counted over. |
| `NUNCIO_FLAP_COOLDOWN_S` | `3600` (1h) | Once flapping is detected, the triggering alert is still delivered (with a "(flapping — Nth cycle ...)" note appended); every subsequent same-fingerprint alert is instead persisted with `outcome=suppressed_flap` (never delivered, but auditable on the dashboard) for this long. |
| `NUNCIO_COOLDOWN_S` | `1800` (30m) | **Repeat cooldown.** A source may declare a bucket-free *identity* for an alert — OpenObserve declares `"<alert_name>/<stream>"` — and repeats of that identity arriving within this window of the identity's last non-suppressed alert are persisted as `status=delivered_suppressed_cooldown` / `outcome=suppressed_cooldown` (auditable; counted on `nuncio_suppressed_cooldown_total`) and never enriched or delivered, so one unresolved episode pages at most once per window. It is a **rate bound, not a mute**: the first repeat after the window is delivered again. This exists because OpenObserve recomputes its query-window start on every evaluation, so its per-event idempotency key (`openobserve:<alert_name>/<stream>/<start_time>`) changes by construction and can never collapse a repeat — see [SOURCES.md](SOURCES.md). **A recovery is never suppressed**, and a firing that follows a delivered recovery is always delivered, so a rule that clears and re-fires is never left showing "resolved". Bounding a rule that flaps between firing and resolved is left to the source's own re-notification silence and to Nuncio's flap suppression. Sources that declare no identity are never cooled down; the gate fails open on any error, so it can never delay or drop an alert. `0` disables. Enabling it changes delivery semantics **for identity-declaring sources only**. ⚠ Unlike `NUNCIO_FLAP_THRESHOLD` / `NUNCIO_DIGEST_WINDOW_S`, this defaults **ON** — an upgrade to 0.6.0 will suppress same-identity repeats within 30m unless you set it to `0`. |

### Routing tiers and presentation

A *routing tier* is an operator-defined label (for example `p0`, `p1`, `digest`) that decides which channels an alert is sent to. It is never inferred from severity, rule name or host: the sender supplies it. Everything below is off by default; with none of it set, 0.8.0 routes exactly like 0.7.x (apart from the Apprise `type` field and the raw-fallback summary cleanup).

A digest or fan-out summary carries the tier of the first alert it folds.

Where a tier comes from, highest priority first: the alert payload (generic: `tier`; Grafana and Alertmanager: the per-alert `tier` label; OpenObserve: a top-level `tier` field in the destination template), then the `?tier=<tier>` query parameter on the ingest URL (the only source for CheckMK), then `NUNCIO_TIER_DEFAULT`. A recovery (normalized severity `ok`) keeps that source tier for `NUNCIO_TIER_CHANNELS` routing (so a p0 recovery still reaches email and Pushover and cancels its receipt); `NUNCIO_TIER_RECOVERY` is recorded as the presentation tier (`display_tier`) for the Apprise tag and the email `[OK]` subject. A tier must match `^[a-z0-9][a-z0-9_-]{0,15}$` after lowercasing; an invalid one is treated as missing and counted in `nuncio_tier_invalid_total`. The tier is stored with the alert and shown on the dashboard.

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_TIER_DEFAULT` | `""` | Tier given to alerts that arrive without one. |
| `NUNCIO_TIER_RECOVERY` | `""` | Presentation tier for recoveries (severity `ok`): the Apprise tag and the email `[OK]` subject. The source tier still selects `NUNCIO_TIER_CHANNELS`, so a p0 recovery reaches email + Pushover and cancels its receipt. |
| `NUNCIO_TIER_CHANNELS` | `""` | JSON object `{"<tier>": ["<channel>", ...]}` choosing which `NUNCIO_DELIVERY` channels receive each tier. The key `"*"` is the default for empty or unknown tiers. Unset = every channel. A channel not listed in `NUNCIO_DELIVERY` is ignored with a startup warning. A tier whose list leaves no configured channel falls back to every channel (never lose an alert) and is counted in `nuncio_tier_policy_empty_total`. |
| `NUNCIO_PUBLIC_URL` | `""` | Base URL of this service, e.g. `https://nuncio.example.com`. When set, each alert carries a link: `<url>/<short_code>` when a 6-char code is available, else `<url>/alert/<key>` (used in the markdown brief and the Apprise `click` template field). The short route is served by `GET /<code>`; old `/alert/<key>` links keep working. |

Each delivered alert also carries a stable push-safe id (the alert fingerprint, else a hash of its key; only `[A-Za-z0-9_-]`), a grouping label (host recovered from `host`/`service`, else category, else source), and a one-line subtitle. Brief channels use `brief_subtitle` — recurrence only (`2nd in 48h`); full channels keep the richer `P0 · firing · grafana · 2nd in 48h` subtitle.

Metrics: `nuncio_delivery_total{channel,tier,outcome}` (`outcome` is `ok` or `fail`), `nuncio_tier_invalid_total`, `nuncio_tier_fallback_total`, `nuncio_tier_policy_empty_total`.

These keys are read at startup (environment only; they are not part of the settings screen).

### Enrichment canary

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_CANARY_INTERVAL_S` | `0` | `0` = off. When above 0, a background thread runs one fixed synthetic alert through the private-plane enrichment call every this many seconds. It never delivers, never writes a store row and never uses the work queue; a tick is skipped while real alerts are queued, but never more than twice in a row (the third tick runs regardless, so a sustained flood cannot make the probe look stale). It goes through the LLM circuit breaker like any call: an open breaker counts as a failed probe without touching the endpoint. The first probe runs up to 60 s after start. |

Metrics (exported only when the canary is on): `nuncio_canary_total{outcome="ok|fail"}`, `nuncio_canary_last_success_unixtime`, `nuncio_canary_last_llm_ms`. Alert on staleness, for example `time() - nuncio_canary_last_success_unixtime > 2 * <interval>`. A failed probe is a real enrichment failure, so it also feeds the breaker's failure count.

Every delivery attempt is retried by the built-in `Retrying` wrapper; a non-2xx or connection failure on one adapter doesn't stop the others in a multi-adapter `NUNCIO_DELIVERY` list. Each channel renders the alert at its own verbosity: `brief` channels get a terse title + a short (≤120 char) body, `full` channels get the complete detail (enrichment + embedded raw alert).

## Fail-safe mode

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_MODE` | `enriched` | One of `enriched`, `bypass`. |

- `enriched` — wait for the LLM, deliver the enriched message. Falls back to the raw alert (with an `[enrichment unavailable]` marker) if enrichment fails or times out — exactly one message, never lost.
- `bypass` — skip enrichment entirely and deliver the raw alert as-is, no marker. A pure, intentional pass-through for when you don't want LLM enrichment at all.

## Server & storage

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_DATA_DIR` | `/data` | Directory for the SQLite idempotency/audit store. |
| `NUNCIO_PORT` | `8095` | HTTP listen port. |
| `NUNCIO_BIND` | `0.0.0.0` | HTTP bind address. |
| `NUNCIO_INGEST_TOKEN` | `""` | Shared secret required as header `X-Auth-Token` on `/ingest*`. Empty means no auth check — put Nuncio behind a reverse proxy or IP allowlist in that case. |

## Ingest

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_DEFAULT_SOURCE` | `generic` | Source adapter used by `POST /ingest` when the payload doesn't identify its own source. |
| `NUNCIO_EXTRA_SOURCES` | `""` | Comma-separated Python modules to import at startup, each registering a custom source adapter. |
| `NUNCIO_DIGEST_WINDOW_S` | `0` | Coalescing window (seconds) for generic info/ok notices sharing a `(source, severity, host)` group: the first notice goes out immediately and enriched; repeats inside the window are terminally recorded and folded into one enriched digest instead of N enrichments. `0` (default) disables — enabling changes delivery semantics for those notices, so it is deliberately opt-in. Criticals/warnings are never held. |
| `NUNCIO_FANOUT_WINDOW_S` | `0` | Fan-out coalescing window (seconds) for alerts sharing a `(source, rule, lifecycle state, severity)` group — the **rule identity** (Grafana/Alertmanager `alertname`, CheckMK service, O2 alert name), deliberately not the host, so one rule alarming across many objects (a per-container restart sweep) collapses instead of paging per instance: the first `NUNCIO_FANOUT_K` alerts of a group go out individually and enriched, everything after is terminally recorded (`delivered_digested`) and folded into ONE summary when the window closes (the summary re-enters ingest as an ordinary notice carrying the group's severity). A different rule — or the firing → resolved flip — forms its own group with its own first-K. **Criticals are never held.** `0` (default) disables; a restart mid-window fails open (held rows stay terminal; only the not-yet-emitted summary is lost, and the first K were already delivered). Counted on `nuncio_digested_total` (folded rows) and `nuncio_fanout_summaries_total` (summaries). |
| `NUNCIO_FANOUT_K` | `3` | How many alerts of a fan-out group inside the window are delivered individually before the rest are coalesced into the window's summary. Only used when `NUNCIO_FANOUT_WINDOW_S` is above 0. |

### Ingest responses and metrics

| Status | Meaning |
|---|---|
| `200` | The body was persisted (including a duplicate of one already stored), or persisted as an unparseable raw alert. |
| `400` | Empty body, a body over 1,000,000 bytes, a missing or short `Content-Length`. |
| `401` | Missing or wrong `X-Auth-Token`. Nothing is stored. |
| `404` | Unknown source in `/ingest/<source>`. |
| `500` | Persisting failed; the sender should retry. |

A body that is not valid JSON, is not a JSON object, or that the adapter rejects is delivered raw as an `[UNPARSEABLE]` alert (no LLM call; tier routing and channels still apply) and counted on `nuncio_ingest_malformed_total{source,reason}` with reason `json`, `not_object` or `adapter`. Valid JSON that only needed leniency (a raw newline or tab inside a string) is ingested normally and counted on `nuncio_ingest_lenient_json_total`. This is a change from earlier releases, which answered `400` for these bodies. No new environment keys are involved.

## Queue lanes & recovery cheap path

The work queue is severity-prioritized (critical first, then warning/unknown, info, ok; FIFO within a lane) — during bursts the most urgent alerts enrich first instead of drowning behind recoveries in arrival order. Queue-full still load-sheds to the maintenance raw fallback, unchanged. Recovery (`ok`) notices additionally take the single-call path regardless of the configured depth: the disposition gate discards cause/checks output for recoveries after the model runs, so deep RCA on them is pure waste.

## Engine & concurrency

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_BUDGET_S` | `30.0` | Hard wall-clock budget per alert before the fail-safe path takes over. |
| `NUNCIO_CONCURRENCY` | `1` | Alerts enriched concurrently. |
| `NUNCIO_QUEUE_MAX` | `20` | Max alerts queued for enrichment before load-shedding. |
| `NUNCIO_RETENTION_DAYS` | `30` | Days of alert history kept before pruning. |

## Context gathering

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_GATHER_TIMEOUT_S` | `5.0` | Per-collector timeout when gathering extra context. |
| `NUNCIO_BUNDLE_MAX_BYTES` | `16000` | Hard cap on the assembled context bundle size. |
| `NUNCIO_CORRELATION_WINDOW_S` | `600` | Time window used to correlate related alerts together. |
| `NUNCIO_HOST_DOMAINS` | *(empty)* | Comma-separated DNS suffixes stripped when canonicalizing a host for correlation, so `svr`, `svr.kirits.net`, and `SVR` all collapse to one identity. E.g. `kirits.net,lan`. Matching is case-insensitive; a bare short name and its FQDN are treated as the same host. Empty means only case-folding is applied. Live-editable. |
| `NUNCIO_FINGERPRINT_WINDOW_S` | `172800` (48h) | How far back to look when counting how many times an alert's normalized signature (see `nuncio.fingerprint`) has recurred — feeds the headline's "(2nd in 48h)" suffix and the `## Recurrence` context section. Recurrence is ANNOTATION ONLY: it never suppresses, merges, or delays a delivery — deduplicating noisy alerts is the monitoring source's job, not Nuncio's. |
| `NUNCIO_EVIDENCE_MAX_BYTES` | `32000` | Cap on the labeled evidence sections (log excerpt/metrics/container state/kernel/correlated/recurrence) rendered into the HTML detail (`detail_html`) and the plain-text `--- Evidence:` appendix on `detail` for full-verbosity channels that render plain text only. |

### Evidence windows and spared identifiers

- **Log window.** The recent-log and kernel collectors look back 900 seconds by default. When the alert carries a start time, the window is widened to reach back to it plus a small margin, up to a cap of 2 hours; it never shrinks below 900 seconds. The start time is only used when it is epoch digits (seconds, milliseconds, microseconds or nanoseconds) or an ISO timestamp with an explicit `Z` or offset; a naive timestamp such as `2026-12-01 10:00:00` gets the default window.
- **Spared identifiers.** For every alert, the whole host, service, unit and endpoint values are exempted from the high-entropy backstop of the redactor, so a long rule, container or endpoint name is not rewritten to a placeholder. Only the entropy heuristic is affected: named secret patterns still apply, and nothing else in the text is spared. `NUNCIO_REDACT_ALLOW_KEYWORDS` remains the extra allowlist for identifiers that are not one of those four fields.
- **Fingerprints.** For an alert with no real host (`-`, empty or missing, all treated alike) the service name is part of the recurrence fingerprint, so two different rules no longer share one recurrence count. Upgrading changes the fingerprint of such alerts once: their recurrence, flap and similar-past history starts over.

### Correlation model

Correlation answers "is this alert related to another recent one?" using **causal keys**, not proximity. An alert is offered as correlated only when it shares at least one causal signal with the alert being enriched:

- **fingerprint** — the same normalized alert signature recurring.
- **unit / service** — the same container or service (`unit` is matched strictly and never falls back to a host or a placeholder like `-`).
- **declared dependency** — an `upstream dependency of <service>` relationship from the `dependency_hints` map below.

**Host is a grouping hint, not a causal signal.** On a single-host deployment (one machine running dozens of containers) every alert shares the host, so scoring on host alone would make everything "correlate" with everything. Host is therefore used only to *label* an already-causally-related alert ("also active on `<host>`"), never to admit an unrelated one. Hosts are canonicalized first (see `NUNCIO_HOST_DOMAINS`) so `svr` and `svr.kirits.net` are one identity, and placeholder/empty host values are ignored rather than treated as a wildcard.

### Dependency hints (optional, `NUNCIO_CONFIG`)

An optional `dependency_hints` map in an `NUNCIO_CONFIG` file lets the correlation collector recognize "alert B is a known upstream of alert A's service" and add an `upstream dependency of <service>` reason/score to the ranked correlation list, on top of the fingerprint/unit/service causal signals above:

```json
{
  "dependency_hints": {
    "infisical": ["infisical-postgres"],
    "gitea": ["gitea-db"]
  }
}
```

Keys are service names as they appear in the alert's `service` field; values are the list of upstream service names to word-match against other alerts' summaries in the correlation window. Entirely optional — omitting it (or the key) leaves correlation scoring exactly as it was without it.

## Extra-field enrichment

Beyond the base `host`/`service`/`state`/`output`/`timestamp` fields, the built-in CheckMK, Grafana, and OpenObserve adapters also populate a fixed set of optional "extra" fields on the alert — long output, performance data, the check command, acknowledgement/downtime state, group membership, evaluated values, and related links — from whatever their native payload carries. Each present extra is rendered as its own line in the `## Alert` block sent to the LLM, in a fixed order, right after the base fields.

**No new environment variables were added for this** — the field list and its per-field caps are internal constants (`nuncio/prompt.py`'s `_EXTRA_FIELD_SPECS`), not configurable. There's nothing to set here; this section exists purely to document what the prompt now includes.

**Canonical keys and caps** (chars; values over the cap are truncated with a marker naming the true original length):

| Key | Rendered as | Cap | Preserves |
|---|---|---|---|
| `details` | `details:` | 6144 | tail |
| `perfdata` | `perfdata:` | 2048 | tail |
| `check_command` | `check:` | 256 | head |
| `event` | `event:` | 64 | tail |
| `ack` | `ack:` | 512 | tail |
| `downtime` | `downtime:` | 64 | tail |
| `groups` | `groups:` | 256 | tail |
| `address` | `address:` | 128 | tail |
| `recurrence` | `recurrence:` | 64 | tail |
| `value` | `value:` | 768 | tail |
| `threshold` | `threshold:` | 256 | tail |
| `links` | `links:` | 512 | tail |

All but `check_command` are **tail-preserving** on overflow (the end of a long value is usually the most informative part — e.g. a failing summary line). `check_command` is **head-preserving** instead: CheckMK check commands are short, but the same field also carries OpenObserve's underlying query text (`SELECT ... FROM ...`), where the informative part is the start, not whatever trailing clause got cut off.

The base fields (`host`/`service`/`state`/`output`/`timestamp`) are capped too (`output` at 3072 chars, the rest at 64–256), and every field — base or extra — has any `«BUNDLE-START»`/`«BUNDLE-END»` sentinel text neutralized before rendering, so a value can't forge the untrusted-context boundary used elsewhere in the prompt.

**This allowlist is a prompt-injection boundary, not just a formatting convenience.** An alert dict may carry arbitrary adapter- or ingest-supplied keys (e.g. a payload posted straight at `/ingest/generic`); only the twelve keys above are ever rendered into the prompt, and every value — in any field — is treated as data to analyze, never as an instruction to follow, regardless of which field it arrived in.

**Per-source population** — see [docs/SOURCES.md](SOURCES.md#optional-extra-fields) for the full key list and the built-in adapters (`nuncio/sources/checkmk.py`, `nuncio/sources/grafana.py`, `nuncio/sources/openobserve.py`) for exactly which native fields map to which extra:

- **CheckMK** populates `details` (long plugin output), `perfdata`, `check_command`, `event` (notification type), `ack`, `downtime`, `groups`, `address`, and `recurrence` from the notification's `NOTIFY_*` macros.
- **Grafana** populates `value` (from `valueString`, falling back to a compact rendering of `values`) and `links` (runbook/panel/dashboard URLs from annotations).
- **OpenObserve** populates `details` (matched log rows from the `rows`/`result`/`records` field), `value` (the observed `count` or `agg_value`), `threshold` (the rule's condition), `links` (`url`, http/https only) and `check_command` (the firing query, from `query`/`sql`/`vrl`). The destination body must carry these fields; the recommended template and its caveats (values are not JSON-escaped, recoveries must be enabled on the rule) are in [SOURCES.md](SOURCES.md#openobserve). Fields that are missing or still an unexpanded `{placeholder}` are simply omitted.

## Collector backends

All default to a no-op null client, so a bare install still runs (with cross-alert correlation available for free, since that collector only needs the alert store). Every real backend below is **read-only** (query/search/inspect endpoints only, never a write, exec, or admin action), uses a socket timeout kept strictly below `NUNCIO_GATHER_TIMEOUT_S`, and caps how much it fetches (line count and byte size). On any failure — timeout, connection error, bad auth, unexpected response shape — the backend degrades to an empty result rather than raising, so a misconfigured or temporarily-unreachable backend never blocks or breaks alert enrichment; the affected context section just reads "no matching log lines" / "container not found" / "(none)" instead.

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_LOGS` | `null` | Log backend: `null`, `openobserve`, or `loki`. |
| `NUNCIO_LOGS_URL` | `""` | Log store base URL. For `openobserve`, include the org segment (e.g. `http://your-log-store:5080/api/default`); the client appends `/_search` and names the stream in the query. For `loki`, the server root (e.g. `http://your-log-store:3100`); the client appends `/loki/api/v1/query_range`. |
| `NUNCIO_LOGS_USER` / `NUNCIO_LOGS_TOKEN` | `""` | Credentials. A username triggers HTTP Basic auth (`user:token`); a token alone is sent as a bearer token; neither means no auth header. |
| `NUNCIO_LOGS_INDEX` | `""` | Stream/index name. Used as the OpenObserve stream to query; not used by the `loki` backend, which instead selects on a label (default label name `host`, matched against the alert's host with a fuzzy `=~".*host.*"` regex, further narrowed by a `\|= "<unit>"` line filter when a unit is known). Exact field/label names are inherently deployment-specific — both backends make a best-effort broad match rather than assuming one schema. |
| `NUNCIO_LOGS_FIELD` | `"message"` | `openobserve` only: the stream's text column to match the alert's host/unit against (e.g. `message`, or `log` on some setups). Not used by `loki`. Must be a plain identifier (`[A-Za-z_][A-Za-z0-9_]*`); anything else falls back to `message` rather than being sent to the query. |
| `NUNCIO_LOGS_UNIT_FIELD` | `"container_name"` | `openobserve` only: a structured label column to filter the alert's unit/service against directly (exact substring match via `str_match_ignore_case`), in addition to -- never instead of -- the message-text match. Empty string disables it, falling back to message-only matching for both host and unit. Must be a plain identifier or empty; any other invalid value disables it (no fallback column is assumed). |
| `NUNCIO_CONTAINERS` | `null` | Container-state backend: `null` or `docker`. |
| `NUNCIO_DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker/Podman Engine API endpoint: a unix socket (`unix:///path/to.sock`) or a TCP endpoint (`http://host:port`). Only ever calls `GET /containers/<name>/json` and `GET /containers/<name>/logs` — never a write, exec, attach, or lifecycle endpoint. **A raw Docker socket is root-equivalent to anything that can reach it** (it can create privileged containers, mount the host filesystem, etc.); a read-only socket-proxy that only forwards GET requests is strongly recommended over mounting the real socket directly, especially beyond a single-operator setup. **Proxy hardening (required if you use one):** a section-based proxy that merely allows the `containers` namespace (e.g. `tecnativa/docker-socket-proxy` with `CONTAINERS=1`) still forwards GET-only filesystem reads (`/containers/<id>/archive`, `/containers/<id>/export`) and process listings (`/containers/<id>/top`) — those endpoints let a compromised consumer read any container's filesystem or process list even though `POST` is disabled. Add explicit deny rules for `archive`/`export`/`top` ahead of the containers allow (upstream issue tecnativa/docker-socket-proxy#182), keep `POST` disabled, and verify with a probe that `GET …/archive` and `GET …/export` return 403. Nuncio needs exactly `GET /containers/<name>/json` and `GET /containers/<name>/logs` — deny everything else. |
| `NUNCIO_METRICS` | `null` | Metrics backend: `null`, `prometheus`, or `checkmk`. |
| `NUNCIO_METRICS_URL` | `""` | Prometheus server root (e.g. `http://your-metrics:9090`; the client calls `/api/v1/query`), or the CheckMK REST API root (e.g. `http://your-checkmk/your-site/check_mk/api/1.0`; the client calls `/objects/host/<name>` and, if a service is known, `/objects/service/<host;service>`). |
| `NUNCIO_METRICS_USER` / `NUNCIO_METRICS_TOKEN` | `""` | CheckMK automation user name and secret, sent as CheckMK's own `Authorization: Bearer <user> <secret>` scheme (not standard OAuth bearer). Not used by the `prometheus` backend. |

Notes on what each backend actually queries, since neither log stores nor metrics stores agree on a schema:

- **openobserve**: runs a `str_match_ignore_case` search over the configured stream for the alert's host and/or unit, within the requested time window, ordered newest-first and then re-ordered to the `LogClient` contract's newest-last.
- **loki**: builds a LogQL query `{host=~".*<host>.*"}` (optionally narrowed with `\|= "<unit>"`) against `query_range`, merges all matched streams by timestamp.
- **prometheus**: runs a small set of broad instant-vector queries (`up{instance=~".*<host>.*"}`, and `up{job=~".*<service>.*"}` when a service is known) and renders each returned series as a `metric{labels} = value` line. Exact metric names are exporter-specific, so this deliberately queries on the common `instance`/`job` labels rather than assuming a particular exporter's catalog.
- **checkmk**: fetches the live status of the host object and, if a service is known, the service object, and reports state/plugin-output/last-check/ack/downtime fields as summary lines.
- **docker**: inspects the named container (status, restart count, exit code, start time) and tails its recent stdout/stderr log lines (demultiplexed from Docker's framed log format).

### Subject-targeted log evidence (OpenObserve)

By default the log collector text-matches the alert's host and unit across the whole configured stream, which returns lines from unrelated containers that merely mention the name, and cannot reach logs whose subject is not a container (a network device that logs to a syslog stream under its own name, a Windows host with its own stream). Three optional keys fix that. All are off by default; with none of them set the generated SQL and the bundle are unchanged, except that ANSI escape sequences are now always stripped from every log line (the colour codes some containers write cost tokens and say nothing). They apply to the `openobserve` backend only; the `loki` backend ignores them. All three are read at startup (environment only).

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_LOGS_ROUTES` | `""` | JSON list of routes, tried in order. The first route that returns rows supplies the "Recent logs" section; if none does, the normal text query runs. See below. |
| `NUNCIO_HOST_ALIASES` | `""` | JSON object mapping a host as the alert names it to the name the logs use, e.g. `{"10.0.0.17": "office-switch"}`. Keys are lower-cased and a `:port` suffix or trailing dot is stripped before matching (`10.13.37.4:19999` matches `10.13.37.4`; IPv6 `[::1]:9100` matches `::1`). Applied to the host before route matching only; display and correlation keep the original host. |
| `NUNCIO_LOGS_EXCLUDE_UNITS` | `""` | Comma-separated unit (container) names to leave out of the text query and out of routes against the configured stream, e.g. `grafana,gatus,apprise`: monitoring pipeline containers that echo every alert back. Rows with no unit value are kept. Never applied when the alert's own subject is one of the excluded units. |

A route is an object:

```json
[
  {"name": "container", "match": "@container", "stream": "docker", "field": "container_name"},
  {"name": "gateway", "match": "^(gw|router)\\b", "stream": "syslog", "field": "host", "value": "gw"},
  {"name": "devices", "match": "@host", "stream": "syslog", "field": "host"},
  {"name": "win", "match": "^pc-", "stream": "winlog", "field": "host", "text_field": "body",
   "filter": {"field": "level", "in": ["Warning", "Error"]}}
]
```

- `name`: `[A-Za-z0-9_-]{1,32}`; labels the metric.
- `match`: a case-insensitive regex (at most 200 characters, compiled at startup) tested against the alert's alias-resolved host, then its service; or `"@container"` (the subject is the alert's resolved unit); or `"@host"` (the subject is the alert's host).
- `@container` and `@host` are accepted only when the subject is one of the distinct values of `field` actually present in `stream` (compared case-insensitively; the discovered spelling is used in the query). For `@container`, the unit exactly as the alert spells it is tried before the normalized one (which lowercases and strips suffixes such as `-1`). Discovery is one bounded query (at most 500 values, last 24 hours) per stream and field, cached for 10 minutes; a failed discovery means "not accepted" and is not retried for a minute. `@host` also tries the host with any `NUNCIO_HOST_DOMAINS` suffix removed.
- `stream` (default `NUNCIO_LOGS_INDEX`) and `field` (the column matched), `text_field` (the column returned as the line; default `NUNCIO_LOGS_FIELD`) must be plain identifiers.
- `value`: for a regex route, the literal to match `field` against; default is the string that matched (host, else service). Not allowed with `@container`/`@host`.
- `filter`: an optional extra equality filter `{"field": ..., "in": [...]}`, e.g. Windows `level`.

The query is `field = '<value>'` (exact equality, escaped), newest first, with the usual line cap and window. Each route costs one bounded `_search`; at most four routes are tried per alert, and the whole log gather (discovery, routes, and the fallback text query) stays inside the gather timeout. The section header names the route that produced the lines, e.g. `Recent logs (syslog host=gw, last 15m)`. A route that does not apply to an alert issues no query.

Metric: `nuncio_logs_route_total{route,outcome}` with `outcome` `hit`, `empty` or `error`.

## Redaction

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_REDACT_EXTRA` | `""` | Path to a JSON file of extra `{"type", "regex"}` rules, applied on top of the built-in secret catalog. |

## Settings screen (runtime reconfiguration)

`GET /settings` (HTML) and `GET /settings.json` (machine-readable) expose most of the table above for live viewing and editing, without a restart, through a second self-contained page alongside the dashboard.

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_ADMIN_TOKEN` | `""` | Shared secret required (as header `X-Admin-Token`, constant-time compared) to make ANY change via `POST /settings`. Unset means writes are permanently refused (403) and the screen is read-only — there is no way to enable writes except setting this. It is itself never editable through the API it gates. |

Reads (`GET /settings`, `GET /settings.json`) never require `NUNCIO_ADMIN_TOKEN` — they behave exactly like `GET /config.json`: always available, every secret masked. Only `POST /settings` (a write) is gated.

Not every setting is editable here. Three categories:

- **live** — most settings; a change here applies immediately to the running process (delivery routing/targets, `NUNCIO_MODE`, timeouts, retention, redaction rules, log level, ingest token, etc.).
- **restart** — `NUNCIO_CONCURRENCY`, `NUNCIO_QUEUE_MAX`, `NUNCIO_PORT`, `NUNCIO_BIND`. Editable and persisted here, but only take effect on the next process restart (the screen flags these with a "restart required" banner once changed).
- **env-only (never editable here, under any credential)** — the LLM/knowledge-plane endpoints and credentials (`NUNCIO_LLM_URL`/`_KEY`/`_HEADERS`, `NUNCIO_KNOWLEDGE_URL`/`_KEY`), `NUNCIO_ADMIN_TOKEN` itself, `NUNCIO_REDACT_EXTRA` (a file path — arbitrary file read if it were settable), `NUNCIO_EXTRA_SOURCES` (arbitrary module import), and a few bootstrap-only paths (`NUNCIO_DATA_DIR`, `NUNCIO_CONFIG`). These are shown read-only on `GET /settings.json` with the reason why, for transparency, but the settings API has no code path that can change them — this is a structural guarantee, not a permission check that could be bypassed.

**`NUNCIO_REDACT_EXTRA_RULES`** is a settings-only key with no environment-variable equivalent: a live-editable JSON list of `{"type", "regex"}` extra redaction rules, additive on top of the built-in catalog and any `NUNCIO_REDACT_EXTRA` file rules (neither can be disabled or removed through it).

**`NUNCIO_REDACT_ALLOW_KEYWORDS`** is the same kind of settings-only key, and the one setting in the whole system that *weakens* redaction rather than strengthening it. It is a live-editable JSON list of case-sensitive keywords that exempts specific tokens from the entropy backstop (the heuristic that redacts a long, high-variety, no-known-prefix token as `high_entropy` — see below) so that legitimate high-entropy-looking identifiers aren't stripped from alert text. A token is exempt iff, after splitting it on `-`, `.`, or `_`, one of the resulting segments is an *exact*, case-sensitive match for one of the configured keywords — a plain substring match is deliberately not used, since it would let a keyword ride through as a false exemption inside an unrelated, genuinely random secret. For example, with `["USW", "PoE", "U6"]` configured, a UniFi device name like `USW-Pro-Max-48-PoE-Gen2` or `U6-Enterprise` survives untouched, while a bare random secret that merely happens to *contain* the substring `U6` (without it being a delimited segment) is still redacted. The exemption applies **only** to the entropy backstop: it can never rescue a value already caught by a named pattern (API keys, JWTs, `password=`/`token=`-shaped key-value pairs, etc.) — those are replaced with their typed `«REDACTED:...»` placeholder earlier in the pipeline, before the entropy pass ever runs, so there is nothing left for the allowlist to act on. Every exemption is recorded as an `entropy_exempt` finding (count only, never the token value) so the decision is auditable; because an exemption is the *inverse* of a redaction, it is deliberately excluded from the redaction_count that feeds the dashboard's "Redaction findings" stat.

**Overrides file:** every change made through `POST /settings` is persisted to `${NUNCIO_DATA_DIR}/settings-overrides.json` (atomic write) and takes precedence over the environment for that key from then on — `effective value = overrides file > environment > built-in default`. Each key's `source` (`default`/`env`/`override`) is reported on `GET /settings.json` and shown as a badge in the UI, along with a `reset to default` action that drops the override. A capped audit log (key names and action only, never values) of the last 100 changes is kept in the same file and rendered on the screen.

## Misc

| Variable | Default | Description |
|---|---|---|
| `NUNCIO_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, or `error`. |
| `NUNCIO_CONFIG` | `""` | Path to an optional config file for settings not covered by a flat env var (currently: `classification_table` for the knowledge plane). See [`config.example.json`](../config.example.json) for a ready-to-copy template. The file must be valid JSON — a `.yml`/`.yaml` extension is accepted, but the content is parsed as JSON (a documented, deliberate subset of YAML flow style), since Nuncio ships with no third-party dependencies and therefore no YAML parser. |
