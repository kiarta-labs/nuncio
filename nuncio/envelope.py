"""The delivery envelope — a rendering-agnostic bundle of everything a
delivery adapter might want to show (title, terse body, full detail, an
optional HTML rendering) built ONCE per alert and handed to every configured
channel. Channels then pick brief vs. full framing (see
`nuncio/delivery/__init__.py`'s `Dispatch`).

Pure module except one import: `real_host` from nuncio.model (stdlib-only,
no cycle) -- the single codebase-wide placeholder guard, so display names
can never be built from a "-" host every other layer rejects.
Every public function is
wrapped so degenerate/garbage input degrades to a safe default rather than
raising -- a formatting bug here must never be able to strand an alert.
"""
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from html import escape as _html_escape
from urllib.parse import quote as _url_quote, urlsplit as _urlsplit

from nuncio.model import is_unexpanded_placeholder, real_host

# severity -> ntfy's 1(min)-5(max) priority header. Canonical home for this
# table; nuncio/delivery/ntfy.py imports it under its old local name so that
# module's diff stays a one-liner.
SEVERITY_PRIORITY = {"critical": "5", "warning": "4", "info": "3", "ok": "2", "unknown": "3"}

# severity -> colored emoji token. Emoji are used (rather than text labels)
# because they render in color in push notifications (iOS/Bark) where plain
# text cannot be colored; this is the ONE definition other modules import
# from (e.g. nuncio/sources/checkmk.py's raw_text) so the mapping never drifts.
_SEV_LABEL = {"critical": "❗", "warning": "🟡", "info": "🔵", "ok": "✅", "unknown": "❔"}


def severity_symbol(severity) -> str:
    """Map a severity string to its colored-emoji token. Unknown/garbage
    severities default to the "unknown" token, same fallback as build_headline."""
    try:
        return _SEV_LABEL.get(severity, _SEV_LABEL["unknown"])
    except Exception:
        return _SEV_LABEL["unknown"]


def _rule_unit(alert):
    """The alert's unit when it is a real value (not an unexpanded template
    placeholder, has an alphanumeric). Never raises."""
    try:
        unit = str((alert or {}).get("unit") or "").strip()
        if unit and any(c.isalnum() for c in unit) and not is_unexpanded_placeholder(unit):
            return unit
    except Exception:
        pass
    return ""


def title_subject(alert) -> str:
    """The workload a rule-role alert fired on: its unit, else the real host,
    else "". Non-rule alerts give "" (their titles are unchanged). Never
    raises."""
    try:
        if not isinstance(alert, dict) or alert.get("service_role") != "rule":
            return ""
        return _rule_unit(alert) or real_host(alert.get("host")) or ""
    except Exception:
        return ""


def best_display_name(alert) -> str:
    """Best human-readable "service on host"-style entity for an alert dict
    (S-track). Skips placeholder/empty/redacted parts via the shared
    `real_host` guard (a "-" host is not a host); falls back to `source`,
    then `source + category`, then the literal "alert" -- never empty.
    Never raises. This replaces LLM-composed identity (docker IDs, None,
    bare IPs-as-names) with deterministic composition from alert fields."""
    try:
        d = alert if isinstance(alert, dict) else {}
        host = real_host(d.get("host"))

        def _clean(value):
            try:
                text = str(value or "").strip()
            except Exception:
                return None
            if not text or text == "-" or text.startswith("«REDACTED"):
                return None
            return text

        service = _clean(d.get("service"))
        if d.get("service_role") == "rule":
            unit = _rule_unit(d)
            if unit:
                # A rule name is not a workload: name the unit it fired on.
                service = unit
        if host and service:
            entity = f"{host}/{service}"
        elif host:
            entity = host
        elif service:
            entity = service
        else:
            source = _clean(d.get("source"))
            category = _clean(d.get("category"))
            if source and category:
                entity = f"{source} {category}"
            elif source:
                entity = source
            else:
                entity = "alert"
        if len(entity) > _ENTITY_CAP:
            entity = entity[:_ENTITY_CAP] + "…"
        return entity
    except Exception:
        return "alert"

_SOFT_CAP = 70
_HARD_CAP = 120
_ENTITY_CAP = 32

# The model's first line is the issue clause. These are not issues: when the
# model says one of them, the fixed entity title is more useful than the
# clause. Matched after _brief_clause() strips punctuation/case.
_LOW_VALUE_CLAUSES = frozenset({
    "alert", "unknown", "unclear", "none",
    "insufficient signal", "insufficient evidence",
    "no clear cause", "no clear cause identified",
    "no matching log lines", "no logs found", "no evidence", "no data",
    "not enough information",
})

_ORDINAL_SUFFIX = {1: "st", 2: "nd", 3: "rd"}


def _ordinal(n):
    try:
        n = int(n)
    except (TypeError, ValueError):
        return str(n)
    if 10 <= (n % 100) <= 20:
        suffix = "th"
    else:
        suffix = _ORDINAL_SUFFIX.get(n % 10, "th")
    return f"{n}{suffix}"


def severity_to_notify_type(severity) -> str:
    """Map a severity string to ntfy's 1-5 priority string. Unknown/garbage
    severities default to "3" (the same default as SEVERITY_PRIORITY.get)."""
    try:
        return SEVERITY_PRIORITY.get(severity, "3")
    except Exception:
        return "3"


@dataclass(frozen=True)
class Envelope:
    severity: str
    host: str
    service: str
    headline: str
    summary: str
    detail: str
    detail_html: "str | None" = None
    notify_type: str = "3"
    marker: bool = False
    # Presentation fields, all optional (""): a routing tier, the source's
    # short lifecycle word, the source adapter, a grouping label, a link back
    # to the alert page, a stable push-safe id, a one-line subtitle, and a
    # markdown brief for channels that render markdown. Defaults keep every
    # existing construction working.
    tier: str = ""
    # Presentation-only tier: `ok` for a recovery (the Apprise tag and the
    # `[OK]` subject), while `tier` above remains the source routing tier.
    display_tier: str = ""
    state: str = ""
    source: str = ""
    group: str = ""
    link: str = ""
    alert_id: str = ""
    subtitle: str = ""
    brief_md: str = ""
    # Plain-text brief for Bark/Apprise text mode: short title, recurrence-only
    # subtitle, and a link-free body (the tap target rides the Apprise click
    # template). Empty = the channel falls back to headline/summary.
    brief_title: str = ""
    brief_title_clause: str = ""
    brief_subtitle: str = ""
    brief_text: str = ""
    # Full-email presentation (Phase 3): subject base (no severity emoji),
    # multipart HTML, and the plain-text twin. Empty = the email adapter falls
    # back to headline/detail.
    email_subject: str = ""
    email_html: str = ""
    email_text: str = ""
    # Stable episode identity (firing and its resolve share it); lets a
    # channel pair a resolve with its firing when host/service differ.
    episode: str = ""


def _truncate(s, limit):
    if len(s) <= limit:
        return s
    cut = s.rfind(" ", 0, limit)
    if cut <= 0:
        cut = limit
    return s[:cut].rstrip() + "…"


# Split on the FIRST of ".", "—", ";" -- but a "." must be followed by
# whitespace/EOL (or preceded+followed by non-digits handled implicitly,
# since a bare "10.0.0.2" or "web.service" has no space after the dot) to
# avoid splitting inside an IP address or a dotted service name.
_CLAUSE_SPLIT = re.compile(r"(\.(?=\s|$))|(—)|(;)")


def _first_clause(text):
    m = _CLAUSE_SPLIT.search(text)
    if not m:
        return text.strip()
    return text[: m.start()].strip()


def build_headline(severity, host, service, summary_line, raw_first_line=None,
                    recurrence_count=0, window_label="", entity=None) -> str:
    """Build a terse, deterministic one-line headline for an alert. `entity`,
    when given (S-track: best_display_name(alert)), replaces the
    host/service composition -- callers that don't track it pass nothing and
    get the legacy composition."""
    try:
        sev = _SEV_LABEL.get(severity, _SEV_LABEL["unknown"])

        if entity is None:
            host = (host or "").strip()
            service = (service or "").strip()
            if host and service:
                entity = f"{host}/{service}"
            elif host:
                entity = host
            elif service:
                entity = service
            else:
                entity = ""
        try:
            entity = str(entity or "").strip()
        except Exception:
            entity = ""
        if len(entity) > _ENTITY_CAP:
            entity = entity[:_ENTITY_CAP] + "…"

        crux_source = summary_line if summary_line and summary_line.strip() else (raw_first_line or "")
        crux_source = crux_source.strip()
        # RAW_FALLBACK_MARKER may be imported lazily to avoid a circular
        # import at module load time (render.py doesn't import envelope.py
        # at import time in a way that would cycle, but this keeps the
        # dependency one-directional and explicit).
        marker = "[enrichment unavailable]"
        if crux_source.startswith(marker):
            crux_source = crux_source[len(marker):].strip()
        crux = _first_clause(crux_source) or "alert"
        crux = _truncate(crux, _SOFT_CAP)
        if len(crux) > _HARD_CAP:
            crux = crux[:_HARD_CAP - 1].rstrip() + "…"

        if entity:
            headline = f"{sev} {entity} — {crux}"
        else:
            headline = f"{sev} — {crux}"

        if recurrence_count and recurrence_count > 1:
            headline += f" ({_ordinal(recurrence_count)} in {window_label})"
        return headline
    except Exception:
        return "❔ alert"


# Evidence-section labels + fixed rendering order, shared by build_detail_html
# and build_envelope's plain-text appendix.
_EVIDENCE_LABELS = [
    ("recent_logs", "Log excerpt"),
    ("metrics", "Metrics"),
    ("container_state", "Container state"),
    ("kernel", "Kernel/journal"),
    ("correlated", "Correlated"),
    ("history", "Alert history"),
    ("changes", "Recent changes"),
    ("past_incidents", "Similar past incidents"),
    ("recurrence", "Recurrence"),
]

_RAW_ALERT_MARK = "--- Raw alert:"
# The plain-text evidence appendix marker (see nuncio.render.build_envelope) --
# _raw_text stops here so the HTML raw-alert <pre> never doubles up with the
# plain-text appendix when both are present in the same `detail` string.
_EVIDENCE_MARK = "--- Evidence:"


def _findings_text(detail):
    """The enrichment portion of `detail` -- everything before the raw-alert
    embed marker (see nuncio.render.build_envelope, which always appends
    `--- Raw alert:\\n<red_raw>`)."""
    idx = detail.find(_RAW_ALERT_MARK)
    return detail[:idx].rstrip() if idx != -1 else detail.rstrip()


def _raw_text(detail):
    idx = detail.find(_RAW_ALERT_MARK)
    if idx == -1:
        return ""
    tail = detail[idx + len(_RAW_ALERT_MARK):]
    ev_idx = tail.find(_EVIDENCE_MARK)
    if ev_idx != -1:
        tail = tail[:ev_idx]
    return tail.strip()


def build_detail_html(envelope, sections_red=None, cap_bytes=32000) -> str:
    """Full HTML rendering: an escaped findings paragraph (the enrichment
    text, first line bolded), then labeled EVIDENCE blocks in a fixed order
    (each `<h4>label</h4><pre>escaped section</pre>`), then the raw alert in
    its own escaped `<pre>`. Every section is `html.escape`d -- untrusted log
    lines are an injection vector. Truncates to `cap_bytes`,
    least-important-first (nuncio.bundle._TRUNCATE_ORDER), never dropping the
    findings paragraph or the raw-alert embed. Falls back to a minimal
    headline+detail rendering (Batch A shape) when `sections_red` isn't
    given, or on ANY internal failure -- never raises, never strands the
    alert."""
    try:
        headline = getattr(envelope, "headline", "") or ""
        detail = getattr(envelope, "detail", "") or ""
        if not sections_red:
            html = f"<p><strong>{_html_escape(headline)}</strong></p><pre>{_html_escape(detail)}</pre>"
            if cap_bytes and len(html.encode("utf-8", errors="ignore")) > cap_bytes:
                html = html.encode("utf-8", errors="ignore")[:cap_bytes].decode("utf-8", errors="ignore")
            return html

        findings = _findings_text(detail)
        findings_lines = [ln for ln in findings.splitlines() if ln.strip()]
        if findings_lines:
            first, rest = findings_lines[0], findings_lines[1:]
            findings_html = f"<p><strong>{_html_escape(first)}</strong>"
            if rest:
                findings_html += "<br>" + "<br>".join(_html_escape(ln) for ln in rest)
            findings_html += "</p>"
        else:
            findings_html = f"<p><strong>{_html_escape(headline)}</strong></p>"

        raw = _raw_text(detail)
        raw_html = f"<h4>Raw alert</h4><pre>{_html_escape(raw)}</pre>"

        # from nuncio.bundle import here (not at module top) -- avoids a
        # potential import cycle since bundle.py has no reason to know about
        # envelope.py, but keeping the dependency one-directional/explicit.
        from nuncio.bundle import _TRUNCATE_ORDER

        blocks = {}
        for name, label in _EVIDENCE_LABELS:
            text = sections_red.get(name)
            if text:
                blocks[name] = f"<h4>{_html_escape(label)}</h4><pre>{_html_escape(text)}</pre>"

        def render():
            parts = [findings_html]
            for name, _label in _EVIDENCE_LABELS:
                if name in blocks:
                    parts.append(blocks[name])
            parts.append(raw_html)
            return "".join(parts)

        html = render()
        if cap_bytes:
            for name in _TRUNCATE_ORDER:
                if len(html.encode("utf-8", errors="ignore")) <= cap_bytes:
                    break
                if name in blocks:
                    del blocks[name]
                    html = render()
            # findings + raw are never dropped; if still over cap, hard-cut
            # bytes (last resort -- keeps the fail-safe "never raise" spirit).
            encoded = html.encode("utf-8", errors="ignore")
            if len(encoded) > cap_bytes:
                html = encoded[:cap_bytes].decode("utf-8", errors="ignore")
        return html
    except Exception:
        return ""


# Mirrors engine.KNOWLEDGE_GUIDANCE_HEADER (engine imports this module, so the
# text is repeated here; a test pins the two together).
_KNOWLEDGE_HEADER = "General guidance (knowledge plane)"


def _is_knowledge_separator(lines, idx):
    """True when lines[idx] is the `---` separator that precedes the knowledge
    guidance block: a `---` line whose next non-blank line starts with the
    knowledge header. Any other `---` (a Markdown horizontal rule the model
    emitted mid-text) is ordinary content."""
    try:
        if not str(lines[idx]).lstrip().startswith("---"):
            return False
        for nxt in lines[idx + 1:]:
            nxt = str(nxt).strip()
            if nxt:
                return nxt.startswith(_KNOWLEDGE_HEADER)
        return False
    except Exception:
        return False


# --- presentation helpers (pure; never raise) ---

_ALERT_ID_BAD = re.compile(r"[^A-Za-z0-9_-]")
_ALERT_ID_MAX = 64
_SUBTITLE_MAX = 80
_BRIEF_MD_MAX = 600
_BRIEF_MD_RAW_LINES = 3
_BRIEF_TITLE_MAX = 42
_BRIEF_TEXT_MAX = 240
_BRIEF_SERVICE_MAX = 24
_METRIC_MAX = 8


def make_alert_id(key, fingerprint=None) -> str:
    """A stable id safe for push services that restrict ids to
    [A-Za-z0-9_-]: the alert fingerprint when known (sanitized), else the
    first 16 hex chars of sha1(key). At most 64 chars."""
    try:
        cleaned = _ALERT_ID_BAD.sub("", str(fingerprint or ""))[:_ALERT_ID_MAX]
        if cleaned:
            return cleaned
        return hashlib.sha1(str(key or "").encode("utf-8", errors="ignore")).hexdigest()[:16]
    except Exception:
        return ""


def build_link(public_url, key, short_code="") -> str:
    """`<public_url>/<short_code>` when a code is known, else
    `<public_url>/alert/<quoted key>`; "" when no public URL is set."""
    try:
        base = str(public_url or "").strip().rstrip("/")
        if not base or not key:
            return ""
        if short_code:
            return f"{base}/{_url_quote(str(short_code), safe='')}"
        return f"{base}/alert/{_url_quote(str(key), safe='')}"
    except Exception:
        return ""


def recurrence_text(count, window_label) -> str:
    """"3rd in 1h" for a repeat, "" for a first occurrence."""
    try:
        if count and int(count) > 1 and window_label:
            return f"{_ordinal(count)} in {window_label}"
    except Exception:
        pass
    return ""


def build_subtitle(tier, state, source, recurrence="") -> str:
    """Non-empty parts of [TIER upper-cased, state, source, recurrence]
    joined with " · ", at most 80 chars."""
    try:
        parts = [str(p).strip() for p in (str(tier or "").upper(), state, source, recurrence)
                 if p and str(p).strip()]
        text = " · ".join(parts)
        if len(text) > _SUBTITLE_MAX:
            text = text[:_SUBTITLE_MAX - 1].rstrip() + "…"
        return text
    except Exception:
        return ""


def group_for(alert) -> str:
    """Grouping label: the host recovered from host/service, else the real
    host, category or source."""
    try:
        d = alert if isinstance(alert, dict) else {}
        h, _service = split_entity(d.get("host"), d.get("service"))
        for v in (h, real_host(d.get("host")), d.get("category"), d.get("source")):
            if v and str(v).strip():
                return str(v).strip()
    except Exception:
        pass
    return ""


def _cap_lines(lines, link_line):
    """Join `lines` (+ the link line), dropping trailing body lines until the
    result fits _BRIEF_MD_MAX; a lone oversized first line is cut."""
    body = list(lines)
    while True:
        text = "\n".join(body + ([link_line] if link_line else []))
        if len(text) <= _BRIEF_MD_MAX:
            return text
        if len(body) > 1:
            body.pop()
            continue
        room = _BRIEF_MD_MAX - (len(link_line) + 1 if link_line else 0)
        if room < 20:
            return body[0][:_BRIEF_MD_MAX - 1] + "…"
        body[0] = body[0][:room - 1].rstrip() + "…"


def build_brief_md_enriched(enrichment_text, link="") -> str:
    """Markdown brief for an enriched alert: **Issue:** (first line), then
    **Likely cause:** and **Next:** (the first check) parsed from the
    enrichment's fixed lead-ins; when neither is present, the next two
    non-empty lines instead. `[Open alert](link)` closes it. Content after a
    knowledge-guidance separator is never included."""
    try:
        lines = []
        src = str(enrichment_text or "").splitlines()
        for idx, ln in enumerate(src):
            if _is_knowledge_separator(src, idx):
                break
            ln = ln.strip()
            if ln:
                lines.append(ln)
        if not lines:
            return ""
        out = [f"**Issue:** {lines[0]}"]
        rest = lines[1:]
        cause = nxt = None
        for ln in rest:
            m = re.match(r"(?i)likely caused by\s+(.*)$", ln)
            if m and cause is None:
                cause = m.group(1).strip()
                continue
            m = re.match(r"(?i)next:\s*(.*)$", ln)
            if m and nxt is None:
                nxt = m.group(1).split(";")[0].strip().rstrip(".")
        if cause or nxt:
            if cause:
                out.append(f"**Likely cause:** {cause}")
            if nxt:
                out.append(f"**Next:** {nxt}")
        else:
            out.extend(rest[:2])
        link_line = f"[Open alert]({link})" if link else ""
        return _cap_lines(out, link_line)
    except Exception:
        return ""


def build_brief_md_raw(raw_text, link="", unavailable=True, entity="", host=None, service=None) -> str:
    """Markdown brief for a raw (unenriched) alert: `_enrichment
    unavailable_` (omitted for a bypass pass-through), up to three
    de-duplicated raw lines, and the link. When the alert's entity is given,
    lines that only echo the title are dropped."""
    try:
        seen, lines = set(), []
        known = bool(entity or real_host(host) or service)
        for ln in str(raw_text or "").splitlines():
            ln = ln.strip()
            if known and ln:
                # a line that only echoes the title adds nothing; one that
                # merely starts with it is shown without the echo
                ln = _strip_echo(ln, entity, host, service)
            k = ln.lower()
            if ln and k not in seen:
                seen.add(k)
                lines.append(ln)
            if len(lines) >= _BRIEF_MD_RAW_LINES:
                break
        out = (["_enrichment unavailable_"] if unavailable else []) + lines
        if not out:
            return ""
        link_line = f"[Open alert]({link})" if link else ""
        return _cap_lines(out, link_line)
    except Exception:
        return ""


_STATE_BRACKET_RE = re.compile(
    r"^\[\s*(triggered|resolved|firing|problem|recovery|recovered|ok|warning|warn|critical|crit|"
    r"alert|pending|unknown)\s*\]", re.I)
# A bare state word is stripped when it is upper-case (PROBLEM, RECOVERY ...)
# or followed by a colon, so ordinary prose that merely starts with such a
# word survives.
_STATE_BARE_UPPER_RE = re.compile(r"^(?:TRIGGERED|RESOLVED|FIRING|PROBLEM|RECOVERY|RECOVERED)\b")
_STATE_BARE_COLON_RE = re.compile(r"^(?:triggered|resolved|firing|problem|recovery|recovered)\s*:", re.I)
_PLACEHOLDER_HOST_RE = re.compile(r"^-\s*(?:/\s*|[—–]\s+)")
_LEADING_SEP_RE = re.compile(r"^(?:[—–|:]|-(?=\s))")


def _strip_leading_glyphs(text):
    """Drop a leading run of whitespace, symbols (severity emoji such as the
    red/green marks) and the invisible marks that ride on them."""
    i = 0
    while i < len(text):
        c = text[i]
        cat = unicodedata.category(c)
        if c.isspace() or cat[0] == "S" or cat in ("Mn", "Me", "Cf"):
            i += 1
        else:
            break
    return text[i:]


def _echo_pattern(candidate):
    """Regex source matching `candidate` with flexible whitespace, and
    flexible whitespace around "/" (`a/b` == `a / b`)."""
    pieces = [r"\s+".join(re.escape(w) for w in part.split()) for part in str(candidate).split("/")]
    return r"\s*/\s*".join(p for p in pieces)


def _strip_echo_prefix(text, cands, host_cands):
    """Strip one leading entity echo. `cands` (the full entity, host/service)
    match at a word boundary; `host_cands` (a bare host or service name)
    only when a separator or an upper-case state word follows, so a line
    like "nginx is down" is not eaten."""
    for cand in cands:
        m = re.match(_echo_pattern(cand) + r"(?![A-Za-z0-9_])", text, re.I)
        if m:
            return text[m.end():]
    for cand in host_cands:
        m = re.match(_echo_pattern(cand) + r"(?=\s*(?:[—–|:]|-\s)|(?-i:\s+[A-Z]{2,}\b)|\s*$)", text, re.I)
        if m:
            return text[m.end():]
    return text


def _strip_echo(line, entity="", host=None, service=None):
    """`line` with leading severity glyphs, state tokens, separators and
    entity echoes removed, repeatedly until nothing more strips. May return
    "" when the whole line was an echo."""
    h = real_host(host)
    svc = str(service).strip() if service else ""
    cands = []
    if h and svc:
        cands += [f"{h}/{svc}"]
    if entity and entity != "alert":
        cands.append(str(entity))
    cands = sorted(set(cands), key=len, reverse=True)
    host_cands = sorted({c for c in (h, svc) if c}, key=len, reverse=True)
    text = str(line or "").strip()
    for _ in range(12):
        before = text
        text = _strip_leading_glyphs(text)
        if not h:
            text = _PLACEHOLDER_HOST_RE.sub("", text)
        m = _STATE_BRACKET_RE.match(text) or _STATE_BARE_UPPER_RE.match(text) or _STATE_BARE_COLON_RE.match(text)
        if m:
            text = text[m.end():]
        text = _LEADING_SEP_RE.sub("", text.lstrip()).lstrip()
        text = _strip_echo_prefix(text, cands, host_cands).lstrip()
        if text == before:
            break
    return text.strip()


def clean_raw_summary(line, entity="", host=None, service=None) -> str:
    """The raw-fallback summary line with its leading severity glyph, state
    token ([TRIGGERED], PROBLEM:, ...), separators and entity echo
    (`<entity> —`, `<host> / <service>`) removed, so the body never repeats
    what the headline already says. Never returns empty: falls back to
    `line`. Use `summarize_raw` to also look past an all-echo first line."""
    try:
        original = str(line or "").strip()
        return _strip_echo(original, entity, host, service) or original
    except Exception:
        return str(line or "")


def summarize_raw(raw_text, entity="", host=None, service=None) -> str:
    """The first raw line that says something beyond the title: lines are
    cleaned with `clean_raw_summary`'s rules and the first non-empty result
    wins (a first line that is nothing but an echo is skipped). When every
    line is an echo, the first raw line unchanged."""
    try:
        lines = [ln.strip() for ln in str(raw_text or "").splitlines() if ln.strip()]
        for ln in lines:
            cleaned = _strip_echo(ln, entity, host, service)
            if cleaned:
                return cleaned
        return lines[0] if lines else ""
    except Exception:
        return str(raw_text or "")


# --- plain-text brief (Bark/Apprise text mode, 2026-12-02) ---

_NON_HOST_WORDS = frozenset({
    "critical", "warning", "info", "ok", "unknown", "alert", "firing",
    "resolved", "problem", "recovery", "recovered",
})
_SERVICE_TAIL_WORDS = frozenset({
    "temperature", "high", "low", "usage", "utilization", "utilisation",
    "sensor", "alert", "status", "warning", "critical",
})
_COUNT_RE = re.compile(r"^\s*count\s*=\s*(\d+)\s*$", re.I)
_NUM_RE = re.compile(r"(?<![\w.])\d+(?:\.\d+)?(?![\w.])")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_METRIC_RE = re.compile(r"([-+]?\d+(?:\.\d+)?)\s*(%|°?[CF])?", re.I)


def split_entity(host, service):
    """(host, service) with `host` recovered when a source embeds it in the
    service string (Grafana alerts without an `instance` label). Never raises."""
    try:
        h = real_host(host)
        svc = " ".join(str(service or "").split())
        if h:
            if svc.lower().startswith(h.lower() + " "):
                svc = svc[len(h):].strip()
            return h, svc
        m = re.match(r"^([a-z0-9][a-z0-9._-]*)\s+(.+)$", svc)
        if m:
            first, rest = m.group(1), m.group(2).strip()
            # Require a multi-word remainder: "disk usage" stays a service,
            # while "kiritpc GPU hot spot ..." recovers the host.
            if first.lower() not in _NON_HOST_WORDS and len(rest.split()) >= 2:
                return first, rest
        return "", svc
    except Exception:
        return "", str(service or "")


def short_service(service):
    """A title-sized service: drop trailing qualifiers and cap at a word
    boundary. Never raises."""
    try:
        words = " ".join(str(service or "").split()).split()
        while len(words) > 2 and words[-1].lower().strip(".,:;") in _SERVICE_TAIL_WORDS:
            words.pop()
        text = " ".join(words)
        if len(text) <= _BRIEF_SERVICE_MAX:
            return text
        cut = text.rfind(" ", 0, _BRIEF_SERVICE_MAX)
        text = text[:cut if cut > 0 else _BRIEF_SERVICE_MAX].rstrip(" ,;:-")
        return text + "…"
    except Exception:
        return str(service or "")[:_BRIEF_SERVICE_MAX]


def format_metric(value):
    """A short title metric from a Grafana `valueString`/value. Prefers the
    last `value=` occurrence in bracketed strings; normalises C/F to °C/°F.
    Empty when no number is present. Never raises."""
    try:
        text = str(value or "")
        count = _COUNT_RE.match(text)
        if count:
            return f"×{count.group(1)}"[:_METRIC_MAX]
        matches = list(_METRIC_RE.finditer(text))
        if not matches:
            return ""
        match = matches[-1] if "value=" in text else matches[0]
        number, unit = match.group(1), (match.group(2) or "").upper()
        if unit in ("C", "°C"):
            unit = "°C"
        elif unit in ("F", "°F"):
            unit = "°F"
        elif unit != "%":
            unit = ""
        return f"{number}{unit}"[:_METRIC_MAX]
    except Exception:
        return ""


def _rule_brief_title(sev, severity, service, value, rule_subject, clause, threshold,
                      entity_first=True, max_chars=_BRIEF_TITLE_MAX, max_words=0,
                      strip_before="", strip_after=""):
    """Title for an alert whose `service` is a rule name (service_role ==
    "rule"): `emoji subject — clause|rule-name metric`, or the clause alone
    when `entity_first` is false (the rule name stays in the group/body)."""
    name = short_service(service) or "alert"
    clause = _CTRL_RE.sub("", str(clause or ""))
    # Cut at strong punctuation first, then apply the configured strip
    # literals to that segment: a suffix such as `signature` after a comma
    # must be removed before the length cap or it becomes a dangling `…`.
    clause = _strip_brief(_brief_clause(clause, 200), strip_before, strip_after)
    clause = _brief_capitalize(clause)
    if _brief_recurrence_only(clause):
        clause = ""
    if not entity_first:
        clause = _brief_clause(
            clause, (max_chars - len(f"{sev} ")) if max_chars else 200)
        if clause:
            try:
                if set(_NUM_RE.findall(clause)) & set(_NUM_RE.findall(str(threshold or ""))):
                    clause = ""
            except Exception:
                pass
        tail = clause or name
        metric = "" if str(severity).lower() == "ok" else format_metric(value)
        title = f"{sev} {tail}"
        if metric:
            title += f" {metric}"
        return _limit_title(title, max_chars, max_words, strip_before, strip_after)
    head = rule_subject or name
    prefix = f"{sev} {head}"
    clause = _brief_clause(clause, (max_chars - len(prefix)) if max_chars else 200)
    if clause:
        try:
            if set(_NUM_RE.findall(clause)) & set(_NUM_RE.findall(str(threshold or ""))):
                clause = ""
        except Exception:
            pass
    tail = clause or (name if rule_subject else "")
    metric = "" if str(severity).lower() == "ok" else format_metric(value)
    title = prefix
    if tail and tail != head:
        title += f" — {tail}"
    if metric:
        title += f" {metric}"
    return _limit_title(title, max_chars, max_words, strip_before, strip_after)


def build_brief_title(severity, host, service, value="", entity="", summary="",
                      rule=False, subject="", clause="", threshold="", entity_first=True,
                      max_chars=_BRIEF_TITLE_MAX, max_words=0,
                      strip_before="", strip_after=""):
    """The one-line Bark title: the model's summary, optionally prefixed with
    the fixed entity. No recurrence/state/source/tier. Never raises.

    `rule=True` (the service field is a rule name, not a workload) selects
    the rule title. `entity_first=False` drops the entity and uses the
    summary alone, which is what fits the Bark preview; the entity stays in
    the group/subtitle/body. `max_chars`/`max_words` and the strip literals
    are the NUNCIO_BRIEF_TITLE_* presentation options."""
    try:
        sev = _SEV_LABEL.get(severity, _SEV_LABEL["unknown"])
        if rule:
            return _rule_brief_title(sev, severity, service, value, subject, clause, threshold,
                                     entity_first=entity_first, max_chars=max_chars,
                                     max_words=max_words, strip_before=strip_before,
                                     strip_after=strip_after)
        h, svc = split_entity(host, service)
        svc = short_service(svc)
        if not svc:
            ent = str(entity or "").strip()
            if ent and ent != "alert":
                eh, es = split_entity("", ent)
                h = h or eh
                svc = short_service(es or ent)
            if not svc:
                svc = _first_clause(str(summary or "")) or "alert"
        metric = "" if str(severity).lower() == "ok" else format_metric(value)
        clause = _CTRL_RE.sub("", str(clause or ""))
        clause = _strip_brief(_brief_clause(clause, 200), strip_before, strip_after)
        clause = _brief_capitalize(clause)
        if _brief_recurrence_only(clause):
            clause = ""
        if not entity_first:
            clause = _brief_clause(
                clause, (max_chars - len(f"{sev} ")) if max_chars else 200)
            try:
                if set(_NUM_RE.findall(clause)) & set(_NUM_RE.findall(str(threshold or ""))):
                    clause = ""
            except Exception:
                pass
            tail = ""
            if (clause and clause.lower() not in _LOW_VALUE_CLAUSES
                    and clause.lower() != str(svc or "").lower()):
                tail = clause
            if not tail:
                tail = svc or _first_clause(str(summary or "")) or "alert"
            title = f"{sev} {tail}"
            if metric:
                title += f" {metric}"
            return _limit_title(title, max_chars, max_words, strip_before, strip_after)
        tail = ""
        if clause:
            fixed = h or svc
            prefix = f"{sev} {fixed} — " if fixed else f"{sev} "
            clause = _brief_clause(clause, (max_chars - len(prefix)) if max_chars else 200)
            try:
                if set(_NUM_RE.findall(clause)) & set(_NUM_RE.findall(str(threshold or ""))):
                    clause = ""
            except Exception:
                pass
            if (clause and clause.lower() not in _LOW_VALUE_CLAUSES
                    and clause.lower() != str(svc or "").lower()):
                tail = clause
        if tail:
            if h:
                title = f"{sev} {h} — {tail}"
            elif svc:
                title = f"{sev} {svc} — {tail}"
            else:
                title = f"{sev} {tail}"
        else:
            title = f"{sev} {h} — {svc}" if h else f"{sev} {svc}"
        if metric:
            title += f" {metric}"
        return _limit_title(title, max_chars, max_words, strip_before, strip_after)
    except Exception:
        return f"{_SEV_LABEL['unknown']} alert"


def build_brief_subtitle(recurrence=""):
    """Bark subtitle: recurrence only (`2nd in 48h`), never tier/state/source."""
    try:
        return str(recurrence or "").strip()[:_SUBTITLE_MAX]
    except Exception:
        return ""


def _clean_brief_line(text):
    try:
        text = str(text or "")
        text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
        text = re.sub(r"https?://\S+", "", text)
        text = re.sub(r"[*_`#]+", "", text)
        return " ".join(text.split()).strip()
    except Exception:
        return ""


_GENERIC_RECOVERY_WORDS = frozenset({
    "a", "an", "the", "and", "or", "of", "in", "on", "over", "past", "last",
    "this", "that", "it", "again", "once", "twice", "thrice", "several",
    "multiple", "few", "some", "about", "around", "repeated", "repeating",
    "recurring", "firing", "firings", "occurrence", "occurrences", "time",
    "times", "retry", "retries", "attempt", "attempts", "reset", "m", "min",
    "mins", "minute", "minutes", "h", "hr", "hrs", "hour", "hours", "second",
    "seconds", "s", "of", "later", "then",
})


def _brief_recovery_generic(text):
    """True for a recovery summary that only says *that* it recovered
    (`Resolved after repeated firing`, `Recovered after about 7m`) and never
    names the issue: the raw issue is the useful title context."""
    try:
        first = re.split(r"[;,]", _clean_brief_line(text), maxsplit=1)[0].strip()
        if re.fullmatch(
                r"(?i)(?:resolved|recovered|ok|up)(?:\s+at\s+\d{1,2}:\d{2})?\.?",
                first):
            return True
        match = re.match(
            r"(?i)^(?:resolved|recovered)(?:\s+at\s+\d{1,2}:\d{2})?"
            r"\s+after\s+(.+)$", first)
        if not match:
            return False
        words = re.findall(r"[a-z]+", match.group(1).lower())
        return bool(words) and all(w in _GENERIC_RECOVERY_WORDS for w in words)
    except Exception:
        return False


def _brief_capitalize(text):
    """Sentence-case a model-supplied clause without touching service names
    or known mixed-case product names."""
    try:
        t = str(text or "")
        if not t or not t[0].islower():
            return t
        first = t.split(" ", 1)[0].rstrip(".:;,")
        if first in ("iOS", "iPhone", "iPad", "macOS", "watchOS", "tvOS", "eBPF",
                     "nftables"):
            return t
        return t[0].upper() + t[1:]
    except Exception:
        return str(text or "")


def _brief_weak_fragment(text):
    """True for a phrase-cut candidate that says nothing useful: too short,
    one word, or only recovery framing (`Resolved`, `Resolved at 13:57`)."""
    try:
        t = " ".join(str(text or "").split())
        if re.fullmatch(
                r"(?i)(?:resolved|recovered|ok|up)(?:\s+at\s+\d{1,2}:\d{2})?", t):
            return True
        return len(t) < 12 or len(t.split()) < 2
    except Exception:
        return True


def _brief_clause(text, limit=80):
    try:
        text = _clean_brief_line(text)
        cuts = [text.find(sep) for sep in (";", "(", ",", " — ", " – ")]
        cuts = [idx for idx in cuts if idx > 0]
        if cuts:
            text = text[:min(cuts)]
        text = text.strip(" .;:,-")
        if len(text) > limit:
            # Over budget: prefer a natural phrase boundary over a hard cut.
            # A boundary that leaves a bare fragment (`Resolved` from
            # `Resolved after ...`) is rejected; take the latest usable one.
            cuts = [text.find(sep) for sep in (
                " with ", " due to ", " caused by ", " because ", " after ", " while ",
                " and ",
            )]
            cuts = [idx for idx in cuts if 0 < idx <= limit]
            picked = ""
            for idx in sorted(cuts, reverse=True):
                candidate = text[:idx].strip(" .;:,-")
                if not _brief_weak_fragment(candidate):
                    picked = candidate
                    break
            if picked:
                text = picked
            else:
                cut = text.rfind(" ", 0, limit)
                text = text[:cut if cut > 0 else limit].rstrip()
                text = re.sub(
                    r"(?i)\s+(?:and|or|with|after|for|to|of|in|on|the|a|an)$", "", text)
                text = text.rstrip() + "…"
        return text
    except Exception:
        return ""


def _brief_line(text):
    """First non-empty, non-knowledge line, cleaned; never raises."""
    try:
        src = str(text or "").splitlines()
        for idx, raw in enumerate(src):
            if _is_knowledge_separator(src, idx):
                break
            line = _clean_brief_line(raw)
            if line:
                return line
    except Exception:
        pass
    return ""


def _brief_low_value(line):
    try:
        key = _brief_clause(line).lower()
        return (key in _LOW_VALUE_CLAUSES
                or _clean_brief_line(line).lower().strip(" .") in _LOW_VALUE_CLAUSES)
    except Exception:
        return False


def _brief_same(a, b):
    """Exact normalized equality only. A prefix match would drop the model's
    extra recurrence/context when the raw issue is a prefix of the summary."""
    try:
        na = " ".join(str(a or "").lower().split()).strip(" .")
        nb = " ".join(str(b or "").lower().split()).strip(" .")
        return bool(na) and na == nb
    except Exception:
        return False


def _brief_bare_resolved(text):
    """True for a bare `Resolved.` / `Resolved at HH:MM.` line, which adds no
    summary and should not replace the raw issue in a recovery title."""
    try:
        return bool(re.fullmatch(
            r"(?i)(?:resolved|recovered)(?:\s+at\s+\d{1,2}:\d{2})?\.?",
            str(text or "").strip()))
    except Exception:
        return False


def _brief_recurrence_only(text):
    """True for a line that only says `3rd occurrence in 48h` / `2nd in 48h`
    (the subtitle already carries this; it is not a recovery summary)."""
    try:
        t = " ".join(str(text or "").lower().split())
        return bool(re.fullmatch(
            r"(?:(?:\d+(?:st|nd|rd|th))|first|second|third|fourth|fifth|sixth|"
            r"seventh|eighth|ninth|tenth)(?:\s+(?:occurrence|time)s?)?\s+in\s+"
            r"\d+\s*(?:h|hours?)\.?",
            t))
    except Exception:
        return False


def _strip_brief(text, before="", after=""):
    """Remove configured literal prefixes/suffixes (comma-separated,
    case-insensitive) from a title/body line."""
    try:
        text = str(text or "")
        for s in str(before or "").split(","):
            s = s.strip()
            if s and text.lower().startswith(s.lower()):
                text = text[len(s):].lstrip(" -:;,")
        for s in str(after or "").split(","):
            s = s.strip()
            stripped = text.rstrip(" .;:,-")
            if s and stripped.lower().endswith(s.lower()):
                text = stripped[:-len(s)].rstrip(" -:;,")
        return text
    except Exception:
        return str(text or "")


def _truncate_words(text, max_words=0, max_chars=0):
    """Truncate at a character cap (word boundary) and/or a word count."""
    text = _truncate(text, max_chars) if max_chars else str(text or "")
    if max_words and max_words > 0:
        words = text.split()
        if len(words) > max_words:
            text = " ".join(words[:max_words]).rstrip(" .;:,-") + "…"
    return text


def _cap_title_words(title, max_words):
    """Cap the title's words. The severity glyph and the em/en-dash
    separators are not words; a cut gets an ellipsis."""
    try:
        head, _, rest = str(title or "").partition(" ")
        glyph = f"{head} " if head in _SEV_LABEL.values() else ""
        if not glyph:
            rest = str(title or "")
        words = rest.split()
        if sum(1 for w in words if w not in ("—", "–", "-")) <= max_words:
            return title
        out, count = [], 0
        for w in words:
            if w not in ("—", "–", "-"):
                if count >= max_words:
                    break
                count += 1
            out.append(w)
        return (glyph + " ".join(out)).rstrip(" .;:,-—–") + "…"
    except Exception:
        return str(title or "")


def _limit_title(title, max_chars=_BRIEF_TITLE_MAX, max_words=0,
                 strip_before="", strip_after=""):
    """Apply NUNCIO_BRIEF_TITLE_STRIP_* and the char/word limits. The
    severity glyph is not counted as a word; the char cap includes it."""
    try:
        title = _strip_brief(title, strip_before, strip_after)
        if max_words and max_words > 0:
            title = _cap_title_words(title, max_words)
        return _truncate(title, max_chars) if max_chars else title
    except Exception:
        return str(title or "")


def _ensure_period(text):
    """End a short clause with a period unless it already ends with terminal
    punctuation (including an ellipsis, so a truncated clause never becomes
    `retry….`)."""
    try:
        t = str(text or "").rstrip()
        if not t or t.endswith((".", "!", "?", "…")):
            return t
        return t + "."
    except Exception:
        return str(text or "")


def _limit_body_line(line, max_words=0, strip_before="", strip_after=""):
    """Per-line body strip + word cap (the whole-body char cap is applied
    once, after the lines are joined)."""
    try:
        return _truncate_words(_strip_brief(line, strip_before, strip_after),
                               max_words=max_words,
                               max_chars=0)
    except Exception:
        return str(line or "")


def build_brief_text_enriched(enrichment_text, severity="unknown", detail="off", raw_issue="",
                              max_chars=_BRIEF_TEXT_MAX, max_words=0,
                              strip_before="", strip_after=""):
    """Link-free, Markdown-free brief body.

    `detail` (NUNCIO_BRIEF_DETAIL) chooses what precedes the model's
    Likely/Next lines: `off` (the legacy action-only body), `summary` (the
    model's first line), `issue` (the raw alert's first line), or `both`.
    `raw_issue` is the already-redacted raw alert's first line. A recovery
    gets `Resolved: <issue>` / the model's recovery line instead of the bare
    `Resolved.`. `max_chars`/`max_words` and the strip literals are the
    NUNCIO_BRIEF_BODY_* presentation options (the word cap is per line).
    Never raises."""
    try:
        text = str(enrichment_text or "")
        mode = str(detail or "off").strip().lower()
        if mode not in ("off", "summary", "issue", "both"):
            mode = "off"
        raw = _strip_brief(_clean_brief_line(raw_issue), strip_before, strip_after)
        issue = _strip_brief(_brief_line(text), strip_before, strip_after)
        if str(severity).lower() == "ok":
            if mode == "off":
                match = re.search(r"resolved at (\d{1,2}:\d{2})", text, re.I)
                return f"Resolved at {match.group(1)}." if match else "Resolved."
            lines = []
            if mode in ("issue", "both") and raw and not _brief_low_value(raw):
                first = _truncate(raw, max_chars) if max_chars else raw
                lines.append(_limit_body_line(f"Resolved: {first}",
                                              max_words, strip_before, strip_after))
            if mode in ("summary", "both") and issue and not _brief_low_value(issue):
                if not lines or not _brief_same(issue, raw):
                    if not (lines and _brief_bare_resolved(issue)):
                        first = _truncate(issue, max_chars) if max_chars else issue
                        lines.append(_limit_body_line(first, max_words,
                                                      strip_before, strip_after))
            if not lines:
                match = re.search(r"resolved at (\d{1,2}:\d{2})", text, re.I)
                return f"Resolved at {match.group(1)}." if match else "Resolved."
            return (_truncate("\n".join(lines), max_chars) if max_chars
                    else "\n".join(lines)).rstrip()
        lines = []
        if mode in ("issue", "both") and raw and not _brief_low_value(raw):
            first = _truncate(raw, max_chars) if max_chars else raw
            lines.append(_limit_body_line(first, max_words, strip_before, strip_after))
        if mode in ("summary", "both") and issue and not _brief_low_value(issue):
            if not lines or not _brief_same(issue, raw):
                first = _truncate(issue, max_chars) if max_chars else issue
                lines.append(_limit_body_line(first, max_words, strip_before, strip_after))
        cause = nxt = None
        src = text.splitlines()
        for idx, raw_line in enumerate(src):
            if _is_knowledge_separator(src, idx):
                break
            line = _clean_brief_line(raw_line)
            if not line:
                continue
            match = re.match(r"(?i)likely caus(?:ed by\b|e\b)\s*:?\s*(.*)$", line)
            if match and cause is None:
                cause = match.group(1)
                continue
            match = re.match(r"(?i)next:\s*(.*)$", line)
            if match and nxt is None:
                nxt = match.group(1)
        if cause:
            clause = _brief_clause(_strip_brief(cause, strip_before, strip_after))
            if clause:
                lines.append(_limit_body_line("Likely: " + _ensure_period(clause),
                                              max_words, strip_before, strip_after))
        if nxt:
            clause = _brief_clause(_strip_brief(nxt, strip_before, strip_after))
            if clause:
                lines.append(_limit_body_line("Next: " + _ensure_period(clause),
                                              max_words, strip_before, strip_after))
        if not lines and issue:
            clause = _brief_clause(issue, (max_chars - 1) if max_chars else 80)
            if clause:
                lines.append(_limit_body_line(_ensure_period(clause),
                                              max_words, strip_before, strip_after))
        return (_truncate("\n".join(lines), max_chars) if max_chars
                else "\n".join(lines)).rstrip()
    except Exception:
        return ""


def build_brief_text_raw(raw_text, unavailable=True, max_chars=_BRIEF_TEXT_MAX,
                         max_words=0, strip_before="", strip_after=""):
    """Link-free raw fallback: the marker plus up to two de-duplicated lines."""
    try:
        lines, seen = [], set()
        for raw in str(raw_text or "").splitlines():
            line = _strip_brief(_clean_brief_line(raw), strip_before, strip_after)
            key = line.lower()
            if not line or key in seen:
                continue
            seen.add(key)
            lines.append(_limit_body_line(line, max_words))
            if len(lines) >= 2:
                break
        out = (["[enrichment unavailable]"] if unavailable else []) + lines
        joined = "\n".join(out)
        return (_truncate(joined, max_chars) if max_chars else joined).rstrip()
    except Exception:
        return "[enrichment unavailable]" if unavailable else ""


# --- full email presentation (Phase 3, 2026-12-02) ---

_EMAIL_SEVERITY_COLOR = {
    "critical": "#b42318", "warning": "#b54708", "info": "#175cd3",
    "ok": "#067647", "unknown": "#475467",
}
_EMAIL_MAX_SUBJECT = 120


def build_email_subject(severity, tier, headline):
    """A mail subject: `[TIER] headline` (or `[OK]`), severity emoji stripped,
    CR/LF-free, <=120 chars on a word boundary. Never raises."""
    try:
        base = " ".join(str(headline or "Nuncio alert").replace("\r", " ").replace("\n", " ").split())
        for emoji in _SEV_LABEL.values():
            if base.startswith(emoji):
                base = base[len(emoji):].lstrip()
                break
        if tier:
            base = f"[{str(tier).upper()}] {base}"
        elif str(severity).lower() == "ok":
            base = f"[OK] {base}"
        return _truncate(base, _EMAIL_MAX_SUBJECT)
    except Exception:
        return "Nuncio alert"


def _email_blocks(envelope):
    """(issue, likely_cause, next) from the envelope's findings. The full
    `detail` may start with the Severity/Affected header; skip those lines."""
    try:
        findings = _findings_text(getattr(envelope, "detail", "") or "")
        lines = [ln.strip() for ln in findings.splitlines() if ln.strip()]
        lines = [ln for ln in lines
                 if not ln.lower().startswith(("severity:", "affected:"))]
        issue = lines[0] if lines else (getattr(envelope, "summary", "") or "")
        cause = nxt = None
        for idx, line in enumerate(lines):
            if _is_knowledge_separator(lines, idx):
                break
            match = re.match(r"(?i)likely caus(?:ed by\b|e\b)\s*:?\s*(.*)$", line)
            if match and cause is None:
                cause = match.group(1).strip()
            match = re.match(r"(?i)next:\s*(.*)$", line)
            if match and nxt is None:
                nxt = match.group(1).strip()
        return issue, cause, nxt
    except Exception:
        return (getattr(envelope, "summary", "") or ""), None, None


def _safe_http_url(value):
    try:
        text = str(value or "").strip()
        parts = _urlsplit(text)
        return text if parts.scheme in ("http", "https") and parts.netloc else ""
    except Exception:
        return ""


def _evidence_text(sections_red, max_lines=8):
    parts = []
    for name, label in _EVIDENCE_LABELS:
        text = (sections_red or {}).get(name)
        if not text:
            continue
        lines = [ln for ln in str(text).splitlines() if ln.strip()][:max_lines]
        if lines:
            parts.append(f"[{label}]\n" + "\n".join(lines))
    return "\n\n".join(parts)


def build_email_text(envelope, sections_red=None, cap_bytes=100000):
    """Plain-text twin for the multipart email. Mirrors the HTML's facts
    (issue/cause/next, metadata, CTA, raw, evidence) and never raises."""
    try:
        issue, cause, nxt = _email_blocks(envelope)
        tier = str(getattr(envelope, "display_tier", "") or getattr(envelope, "tier", "") or "")
        # The subject already carries the headline; start the body with the
        # issue so Mail's notification preview is not a duplicate of the subject.
        lines = [f"Issue: {issue}"]
        if cause:
            lines.append(f"Likely cause: {cause}")
        if nxt:
            lines.append(f"Next: {nxt}")
        lines += [
            "",
            f"Host: {getattr(envelope, 'host', '') or '-'}",
            f"Service: {getattr(envelope, 'service', '') or '-'}",
            f"Source: {getattr(envelope, 'source', '') or '-'}",
            f"State: {getattr(envelope, 'state', '') or '-'}",
            f"Tier: {tier or '-'}",
        ]
        link = _safe_http_url(getattr(envelope, "link", ""))
        if link:
            lines += ["", f"Open alert: {link}"]
        raw = _raw_text(getattr(envelope, "detail", "") or "")
        if raw:
            lines += ["", "--- Raw alert:", raw]
        evidence = _evidence_text(sections_red)
        if evidence:
            lines += ["", "--- Evidence:", evidence]
        text = "\n".join(lines).rstrip()
        if cap_bytes:
            encoded = text.encode("utf-8", errors="ignore")
            if len(encoded) > int(cap_bytes):
                text = encoded[:int(cap_bytes)].decode("utf-8", errors="ignore")
        return text
    except Exception:
        return str(getattr(envelope, "detail", "") or "")


def build_email_html(envelope, sections_red=None, cap_bytes=100000):
    """640px inline-CSS HTML email: header band/tier pill, issue/cause/next,
    metadata, CTA, evidence in <details>, raw alert, footer. Every dynamic
    value escaped; only http/https links; least-important evidence dropped to
    honour cap_bytes. Never raises."""
    try:
        severity = str(getattr(envelope, "severity", "") or "unknown").lower()
        color = _EMAIL_SEVERITY_COLOR.get(severity, _EMAIL_SEVERITY_COLOR["unknown"])
        issue, cause, nxt = _email_blocks(envelope)
        tier = str(getattr(envelope, "display_tier", "") or getattr(envelope, "tier", "") or "")
        state = str(getattr(envelope, "state", "") or "")
        source = str(getattr(envelope, "source", "") or "")
        host = str(getattr(envelope, "host", "") or "")
        service = str(getattr(envelope, "service", "") or "")
        subtitle = str(getattr(envelope, "subtitle", "") or "")
        alert_id = str(getattr(envelope, "alert_id", "") or "")
        link = _safe_http_url(getattr(envelope, "link", ""))
        headline = str(getattr(envelope, "headline", "") or "")
        tier_pill = (f'<span style="display:inline-block;border:1px solid rgba(255,255,255,.55);'
                     f'border-radius:999px;padding:2px 8px;font-size:11px;font-weight:700;'
                     f'letter-spacing:.06em;margin-right:8px;">{_html_escape(tier.upper())}</span>'
                     if tier else "")
        cause_html = (f'<p style="margin:0 0 10px;"><strong>Likely cause:</strong> '
                      f'{_html_escape(cause)}</p>' if cause else "")
        if nxt:
            next_items = [part.strip() for part in nxt.split(";") if part.strip()]
            next_html = ('<p style="margin:0 0 4px;"><strong>Next:</strong></p>'
                         '<ul style="margin:0 0 16px;padding-left:20px;">'
                         + "".join(f"<li>{_html_escape(part)}</li>" for part in next_items)
                         + "</ul>")
        else:
            next_html = ""
        rows = [
            ("Host", host or "-"), ("Service", service or "-"),
            ("Source", source or "-"), ("State", state or "-"),
            ("Tier", tier or "-"), ("Alert id", alert_id or "-"),
        ]
        if subtitle:
            rows.append(("Context", subtitle))
        metadata = "".join(
            f'<tr><td style="padding:5px 12px 5px 0;color:#667085;font-size:12px;'
            f'white-space:nowrap;">{_html_escape(label)}</td>'
            f'<td style="padding:5px 0;font-size:13px;word-break:break-word;">'
            f'{_html_escape(value)}</td></tr>' for label, value in rows)
        cta = (f'<p style="margin:18px 0 4px;"><a href="{_html_escape(link, quote=True)}" '
               f'style="display:inline-block;background:{color};color:#fff;text-decoration:none;'
               f'padding:10px 18px;border-radius:8px;font-weight:700;font-size:14px;">'
               f'Open alert</a></p>' if link else "")
        raw = _raw_text(getattr(envelope, "detail", "") or "")
        blocks = {}
        for name, label in _EVIDENCE_LABELS:
            text = (sections_red or {}).get(name)
            if text:
                blocks[name] = (f'<details style="margin:10px 0;border:1px solid #e4e7eb;'
                                f'border-radius:8px;padding:8px 12px;background:#fafbfc;">'
                                f'<summary style="cursor:pointer;font-weight:600;font-size:13px;">'
                                f'{_html_escape(label)}</summary>'
                                f'<pre style="white-space:pre-wrap;word-break:break-word;'
                                f'font-size:12px;margin:8px 0 0;">{_html_escape(str(text))}</pre>'
                                f'</details>')
        raw_block = (f'<h3 style="font-size:14px;margin:18px 0 6px;">Raw alert</h3>'
                     f'<pre style="white-space:pre-wrap;word-break:break-word;font-size:12px;'
                     f'background:#f8f9fb;border:1px solid #e4e7eb;border-radius:8px;'
                     f'padding:10px;">{_html_escape(raw)}</pre>' if raw else "")
        footer = (f'<p style="margin:18px 0 0;color:#667085;font-size:11px;">'
                  f'Nuncio · {_html_escape(alert_id or "-")} · '
                  f'{datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}</p>')

        def render():
            evidence = "".join(blocks[name] for name, _label in _EVIDENCE_LABELS if name in blocks)
            preheader = (f'<div style="display:none;max-height:0;overflow:hidden;opacity:0;">'
                         f'Issue: {_html_escape(issue)}</div>' if issue else "")
            return (
                '<!doctype html><html><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1">'
                '<style>@media (prefers-color-scheme: dark){'
                'body{background:#0b0f14!important;color:#e5e7eb!important}'
                '.card{background:#111827!important;border-color:#263244!important}'
                'pre{background:#0b1220!important;border-color:#263244!important;color:#e5e7eb!important}'
                'details{background:#0b1220!important;border-color:#263244!important}'
                '}</style></head>'
                '<body style="margin:0;padding:0;background:#f4f6f8;color:#1f2933;'
                'font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">'
                + preheader
                + '<div style="max-width:640px;margin:0 auto;padding:16px;">'
                '<div class="card" style="background:#fff;border:1px solid #e4e7eb;border-radius:12px;overflow:hidden;">'
                f'<div style="background:{color};color:#fff;padding:18px 20px;">'
                f'<h1 style="margin:0;font-size:20px;line-height:1.3;">{_html_escape(headline)}</h1>'
                f'<div style="margin-top:8px;font-size:11px;letter-spacing:.08em;'
                f'text-transform:uppercase;opacity:.92;">'
                f'{tier_pill}{_html_escape(state or source or "alert")}</div>'
                f'<div style="margin-top:5px;font-size:12px;opacity:.92;">{_html_escape(subtitle)}</div>'
                '</div><div style="padding:20px;">'
                f'<p style="margin:0 0 10px;"><strong>Issue:</strong> {_html_escape(issue)}</p>'
                f'{cause_html}{next_html}'
                f'<table style="border-collapse:collapse;margin:8px 0 0;width:100%;">{metadata}</table>'
                f'{cta}{evidence}{raw_block}{footer}'
                '</div></div></div></body></html>'
            )

        html = render()
        if cap_bytes:
            cap = int(cap_bytes)
            for name in ("past_incidents", "changes", "history", "correlated",
                         "kernel", "container_state", "metrics", "recent_logs", "recurrence"):
                if len(html.encode("utf-8", errors="ignore")) <= cap:
                    break
                if name in blocks:
                    del blocks[name]
                    html = render()
            encoded = html.encode("utf-8", errors="ignore")
            if len(encoded) > cap:
                html = encoded[:cap].decode("utf-8", errors="ignore")
        return html
    except Exception:
        return ""
