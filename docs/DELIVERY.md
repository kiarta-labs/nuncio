# Writing a delivery adapter

A delivery adapter sends an already-rendered title/body to one notification channel. Nuncio ships adapters for Apprise, ntfy, Telegram, Slack, native Pushover, a generic webhook, email, and stdout.

## The interface

```python
from nuncio.delivery import DeliveryAdapter, register

@register
class MyChannel(DeliveryAdapter):
    name = "mychannel"  # used in NUNCIO_DELIVERY=mychannel

    def __init__(self, cfg: dict):
        self.url = cfg.get("url")

    def send(self, title: str, body: str, severity: str = "unknown", **kw) -> bool:
        """Return True only if the channel actually accepted the message
        for delivery. Return False (don't raise) on any failure -- the
        caller (Retrying) handles retry, and a raised exception is treated
        the same as a False return, but returning False directly is
        clearer.

        `**kw` carries optional richer context taken from the alert's
        Envelope: `headline`, `summary`, `host`, `service`, `html`. Most
        adapters ignore it entirely; the webhook adapter exposes
        headline/summary/host/service as extra template placeholders, and
        the email adapter attaches `html` as a multipart/alternative body
        when present. Always accept and ignore `**kw` even if you don't use
        it -- this is a widened, backward-compatible signature.

        Watch for a channel's own "accepted but delivered to nobody" modes.
        Apprise, for example, returns HTTP 204 when the configured
        destination key has no actual target configured -- trusting that as
        success would silently black-hole every alert, so the Apprise
        adapter treats 204 as failure.
        """
        ...
```

## Rendering: brief vs. full

The engine builds one `Envelope` per alert (`nuncio/envelope.py`, `nuncio/render.py`'s `build_envelope`) carrying a terse `headline`, a one-line `summary`, and the complete `detail` (enrichment + verbatim embedded raw alert). `nuncio/delivery/__init__.py`'s `Dispatch` renders that envelope differently per channel depending on the channel's verbosity:

- **`brief`** (default for `ntfy`, `telegram`, `apprise`) — `title=brief_title` (the model's dedicated `title` field: a title-ready issue phrase, <=8 words/42 chars, validated against the source; the deterministic `title_seed` from the rule name/alertname/plugin output is the anchor and fallback), `body=brief_text` when present. For a recovery, the problem's stored title clause is reused when the source declares an episode identity (`NUNCIO_BRIEF_RECOVERY_REUSE`, default true); otherwise the model title/seed is used. `NUNCIO_BRIEF_TITLE_ENTITY=false` (homelab) drops the fixed entity so the title fits the Bark preview; the entity stays in the group/subtitle/body. `NUNCIO_BRIEF_TITLE_MAX_CHARS` (default 42) and `NUNCIO_BRIEF_TITLE_MAX_WORDS` (default 0 = off) cap the title; `NUNCIO_BRIEF_TITLE_STRIP_BEFORE`/`_AFTER` remove comma-separated literal prefixes/suffixes first, after the first comma/semicolon segment and before the length cut. An over-budget title cuts at the latest natural phrase boundary; a boundary that would leave only recovery framing (`Resolved`, `Recovered at 13:57`) is skipped, and trailing filler (`and`, `with`, `of`, …) is trimmed before the ellipsis. The summary is dropped when it repeats the rule threshold or is a low-value placeholder (`Insufficient signal`, `unknown`, `no matching log lines`, …), a recurrence-only line (`3rd occurrence in 48h`), or a recovery line that only says that it recovered (`Resolved after repeated firing`, `Recovered after 3 retries`); those belong in the subtitle or have no issue context, so the raw issue is the title. The generic title is opt-in via `NUNCIO_BRIEF_TITLE_CLAUSE=true` (off by default); the rule-role title always uses the summary; `NUNCIO_BRIEF_TITLE_MIN_CONFIDENCE` (default `0.5`) sets the minimum model confidence, and `0.0` accepts the text rung (no confidence). A recovery's leading `Resolved at HH:MM` preamble is stripped only when a `;`/`:` separator follows, so `Resolved at 07:37 after timeout/worker-pool exhaustion` keeps the full sentence instead of becoming a fragment; when the model gave no recovery summary, the raw issue is framed as `Recovered: <issue>`. `NUNCIO_BRIEF_DETAIL=off|summary|issue|both` (default `off`) chooses what precedes the model's `Likely:`/`Next:` lines: the model's first line (`summary`), the raw alert's first line (`issue`), or both; `issue` avoids repeating the title's model summary. A recovery gets `Resolved: <issue>` plus the model's recovery line. The plain-text brief is: `Likely:` / `Next:` for a problem, a single `Resolved at HH:MM.` for a recovery, or `[enrichment unavailable]` plus two raw lines; `NUNCIO_BRIEF_BODY_MAX_CHARS` (default 240) caps the whole body, `NUNCIO_BRIEF_BODY_MAX_WORDS` (default 0 = off) caps each line, and `NUNCIO_BRIEF_BODY_STRIP_BEFORE`/`_AFTER` remove literal prefixes/suffixes; no Markdown and no URL in the body. The Apprise `click` template carries the short link. If no brief is built, the old `title=headline`, `body=summary` ≤120 chars fallback remains.
- **`full`** (default for `email`, `slack`, `webhook`, `stdout`) — `title=headline`, `body=detail` (the complete text).

- **Markdown brief**: a `brief` channel whose adapter sets `supports_markdown = True` (Apprise with `NUNCIO_APPRISE_FORMAT=markdown`) receives `envelope.brief_md` as its body when one exists: `**Issue:**`, `**Likely cause:**`, `**Next:**` (first check) and an `[Open alert]` link, at most 600 characters, cut on a line boundary. A raw-fallback alert gets `_enrichment unavailable_` plus up to three de-duplicated raw lines. Use `NUNCIO_APPRISE_FORMAT=text` for Bark: its banner is plain text and the Markdown syntax would be shown literally.
- **Subtitle**: `brief_subtitle` is the recurrence only (`2nd in 48h`); the richer `subtitle` (`P0 · firing · grafana · 2nd in 48h`) remains on the envelope for full/Markdown channels. `Dispatch` sends the brief subtitle to the adapter when present.
- **Extra send arguments**: `send()` also receives `tier`, `state`, `source`, `group`, `link`, `alert_id` and `subtitle` as keyword arguments (all `""` when unknown). Adapters that don't use them ignore them.
- **Channel policy**: with `NUNCIO_TIER_CHANNELS` set, `Dispatch` first narrows the configured channels to those the alert's tier selects, then applies the brief/full split. `Dispatch(..., on_result=cb)` calls `cb(channel, tier, ok)` after each channel send.

Override any adapter's verbosity with `NUNCIO_DELIVERY_VERBOSITY` (a JSON object of adapter name -> `"brief"`/`"full"`; see `docs/CONFIGURATION.md`). A degraded/raw-fallback alert's body always starts with the `[enrichment unavailable]` marker line, in both brief and full rendering, and that line is never truncated -- only the summary/detail text after it is.

## Wiring it in

Every configured adapter is automatically wrapped in bounded exponential-backoff retry (`nuncio/delivery/retrying.py`) — don't implement your own retry loop inside an adapter. `NUNCIO_DELIVERY=a,b,c` builds a `Dispatch` of `[(name, Retrying(adapter), verbosity), ...]`; `Dispatch.send(envelope)` reports success if *any* channel accepted the message (favoring never losing an alert over any single channel's reliability). The older `Fanout` class (title/body/severity only, no verbosity split) is kept for backward compatibility but is no longer built by `nuncio/config.py`.

Built-in adapters register themselves on import inside `nuncio/delivery/__init__.py`. A third-party adapter registers the same way in its own module; wire it up by importing that module from wherever you call `nuncio.config.build_app()` (there is currently no `NUNCIO_EXTRA_DELIVERY` env hook analogous to `NUNCIO_EXTRA_SOURCES` — if you need one, it's a small addition to `nuncio/config.py`'s `_delivery_cfg_by_name`/`build_delivery`). Also add your adapter's name to `nuncio.delivery.DEFAULT_VERBOSITY` if its default shouldn't be `full`.

## Config dict

Whatever config keys your adapter needs, thread them through `nuncio/config.py`'s `_delivery_cfg_by_name` (or your own composition root if you're not using `build_app()` directly), keyed by your adapter's `name`.

## Testing your adapter

Inject a fake transport instead of hitting the network — see `tests/test_delivery_*.py` for the pattern used by the built-in adapters (each one accepts an optional `transport` callable in its constructor for exactly this purpose). The email adapter instead accepts a `smtp_factory` (see `tests/test_delivery_email.py`).

## Apprise adapter

`NUNCIO_DELIVERY=apprise` POSTs `{"title", "body", "type"}` (`type` is `failure` for critical, `warning`, `success` for ok, otherwise `info`) to an [Apprise API](https://github.com/caronc/apprise-api) stateful notify URL, `NUNCIO_APPRISE_URL` (`http://apprise:8000/notify/<key>`). A 204 counts as failure (see above). If the key's configuration is tagged, append `?tag=<tag>` to the URL; the API reads the tag from the query string as well as from the body.

Optional payload fields (all off by default, see [CONFIGURATION.md](CONFIGURATION.md)): `format` (`NUNCIO_APPRISE_FORMAT`), `template` (`NUNCIO_APPRISE_TEMPLATE`: `group`, `subtitle`, `click`, `id`), and `tag` (`NUNCIO_APPRISE_TIER_TAG`: the alert's routing tier, with any `tag` removed from the URL query so the two cannot disagree).

**Template values and never-lose.** Apprise API rejects the whole notify with HTTP 400 when a template value contains a control character or exceeds 1024 characters, so every value is sanitised first. If a send that carried a `template` is refused anyway, the retry drops the template: on the tier-tag path the fallback-tag retry is sent without it; on the plain path one retry without the template is made, only after an HTTP 400.

**Never-lose tag fallback.** Apprise API answers `424` when a notify request's tag matches no configured URL, and `204` when the key has no configuration at all. If a tier-tagged send comes back that way (any HTTP error status, or 204) the adapter retries once with the fallback tag (`NUNCIO_APPRISE_FALLBACK_TAG`, else the URL's own `?tag=`, else untagged) and counts `nuncio_tier_fallback_total`. A timeout is never retried (the first send may have been delivered), and a connection failure is left to `Retrying`: nothing reached the server, so a different tag cannot help. The fallback happens inside one `send()`, so a successful fallback returns success and `Retrying` does not resend.

If the API requires a login (`APPRISE_AUTH_REQUIRED=yes`, or a key with its own `user`/`locked` access mode in Apprise API 2.x), set `NUNCIO_APPRISE_USER` and `NUNCIO_APPRISE_PASSWORD`. They are sent as HTTP Basic auth (UTF-8, RFC 7617); with both empty no `Authorization` header is sent. Keep credentials out of the URL itself: `urllib` does not turn `user:pass@host` into a login. Basic auth over plain `http://` is readable by anything on the path, so keep the Apprise API on a private network or put it behind `https://`.

## Email adapter

`NUNCIO_DELIVERY=email` sends via plain `smtplib`/`email.message.EmailMessage`, stdlib only: `NUNCIO_EMAIL_SMTP_HOST`, `NUNCIO_EMAIL_SMTP_PORT` (587), `NUNCIO_EMAIL_USER`/`NUNCIO_EMAIL_PASSWORD` (login skipped if either is empty), `NUNCIO_EMAIL_FROM`, `NUNCIO_EMAIL_FROM_NAME` (display name, e.g. `Nuncio`; the address and `Message-ID` domain stay the plain From), `NUNCIO_EMAIL_TO` (comma-separated), `NUNCIO_EMAIL_TLS` (`starttls` default, `ssl`, or `none`), `NUNCIO_EMAIL_SUBJECT_PREFIX` (e.g. `[Nuncio]`), `NUNCIO_EMAIL_REPLY_TO` (defaults to From), and `NUNCIO_EMAIL_MAX_BYTES` (HTML cap, default 100000). The subject is `[<TIER>] <headline>` (`[OK]` for a recovery, including a raw fallback), severity emoji stripped, at most 120 chars on a word boundary; every header value is CR/LF-stripped. The message is `multipart/alternative`: a plain-text twin **starting with `Issue:`** (the subject already carries the headline) plus a 640 px inline-CSS HTML email with a hidden `Issue:` preheader, severity/tier header, issue/likely-cause/next, metadata table, "Open alert" CTA, evidence in `<details>`, raw alert, and footer; evidence is dropped least-important-first to honour the cap. A recovery uses the `ok` display tier for the `[OK]` subject and the tier pill; the source tier still controls the delivery channels. Headers include `Reply-To`, `X-Nuncio-Tier`, `X-Nuncio-Alert-Id`, `X-Nuncio-Severity`, `Auto-Submitted`, and a `Message-ID` in the From domain.

This is at-least-once delivery: if the SMTP server accepts the message but the connection then times out before this call returns, the `Retrying` wrapper sees a failure and resends — a rare duplicate is accepted as the price of never silently losing an alert.

**Alternative:** if you already run an [Apprise](https://github.com/caronc/apprise) gateway (Nuncio's `apprise` adapter talks to one), a `mailto://` Apprise URL gets you email delivery with zero SMTP config in Nuncio itself - use the `email` adapter above only for a bare install with no Apprise gateway in front of it. For per-tier routing, `NUNCIO_TIER_CHANNELS` can send `p0`/`p1m` to `["apprise","email"]` and `*` to `["apprise"]`.

## Pushover adapter

`NUNCIO_DELIVERY=pushover` talks to Pushover's own JSON API: `NUNCIO_PUSHOVER_TOKEN` (application token), `NUNCIO_PUSHOVER_USER` (user key), optional `NUNCIO_PUSHOVER_DEVICE`, `NUNCIO_PUSHOVER_SOUND` (`siren`), `NUNCIO_PUSHOVER_RETRY` (60 s), and `NUNCIO_PUSHOVER_EXPIRE` (3600 s).

- A **firing P0** (`tier=p0`) is `priority=2`: it repeats every `retry` seconds until acknowledged, for at most `expire` seconds. The returned `receipt` is stored in `pushover-receipts.json` under the data dir.
- Any **other firing** is `priority=1` (high) -- never emergency.
- A **recovery** (`severity=ok`, or a resolved state) is `priority=0`; the stored receipt is cancelled first (`/1/receipts/<receipt>/cancel.json`) so a short outage does not ring for an hour. `cancel_by_tag` is used only when no receipt is stored.
- The message carries `html=1` (escaped text with `<br>` line breaks, 1024 chars), the alert link as the single tap target (`url`/`url_title`), and a state-independent episode tag (`source|host|service`) -- not the alert fingerprint, which includes the lifecycle state and therefore differs between a firing and its resolve.

`maintain()` (called by the server's maintenance loop) polls stored receipts no faster than every 5 s until acknowledged or expired, counts `nuncio_pushover_ack_total{state}`, and prunes old rows. A 2xx response with an unparseable body is treated as delivered and never retried -- a duplicate emergency ring is worse than a missing receipt, which the tag fallback covers.
