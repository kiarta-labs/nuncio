"""Deterministic brief-title anchor and validation.

The phone title is generated in two layers:

1. `brief_title_seed(alert)` picks the best deterministic issue phrase the
   source already provided. This is the fallback and the anchor the model is
   told to keep; it never depends on the model.
2. `valid_brief_title(...)` accepts a model-written `title` only when it is a
   short, issue-bearing phrase that shares content with the source. Anything
   else returns "" and the caller falls back to the seed.

This exists because the model's free-form `issue` sentence is written for the
body/detail (up to 12 words, with state and recurrence), while the phone title
is 42 characters. Parsing one into the other with punctuation heuristics is
what produced `✅ Recovered`, `✅ Resolved`, and dangling `…` titles.

Pure functions, no I/O; never raise.
"""
import re

from nuncio.envelope import (
    _brief_bare_resolved, _brief_capitalize, _brief_clause, _brief_low_value,
    _brief_recurrence_only, _clean_brief_line,
)

TITLE_MAX_CHARS = 42
TITLE_MAX_WORDS = 8

# Leading lifecycle/state words. Only stripped when followed by punctuation
# or the end of the string: `OK response rate dropped` keeps its `OK`, while
# `OK - everything is fine` and `Recovered, repeated firing` lose the state.
_STATE_PREFIX_RE = re.compile(
    r"(?i)^\s*(?:"
    r"\[\s*(?:resolved|recovered|firing|ok|up|down|recovery|problem|critical|warning|unknown)\s*\]"
    r"|(?:resolved|recovered|firing|recovery|problem|critical|warning|unknown|ok|up|down)"
    r")\s*(?:[-:—,\]]\s*|\.\s*|$)"
)

_ORDINAL = (r"(?:\d+(?:st|nd|rd|th)|first|second|third|fourth|fifth|sixth|"
            r"seventh|eighth|ninth|tenth)")
_RECURRENCE_TAIL_RE = re.compile(
    r"(?i)[,;]?\s*" + _ORDINAL + r"\s+(?:occurrence|time)s?\s+in\s+"
    r"\d+\s*(?:h|hours?).*$")
_SINCE_TAIL_RE = re.compile(r"(?i)[,;]?\s+since\s+\d{1,2}:\d{2}.*$")

# The model's title must share at least one content token with the source
# text; this rejects a hallucinated or purely generic phrase.
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")


def _strip_state(text):
    try:
        return _clean_brief_line(_STATE_PREFIX_RE.sub("", str(text or "")))
    except Exception:
        return str(text or "")


def _strip_recurrence_tail(text):
    try:
        text = _RECURRENCE_TAIL_RE.sub("", str(text or ""))
        return _SINCE_TAIL_RE.sub("", text).strip(" .;:,-")
    except Exception:
        return str(text or "")


def _normalize_service(service):
    """Machine rule names (`hermes_channel_down`, `dr-passive-pull-failed`)
    become readable; human service names with spaces are left alone. The
    separator pass runs on the raw string because `_clean_brief_line` strips
    underscores (treating them as Markdown)."""
    try:
        text = str(service or "").strip()
        if text and " " not in text and ("_" in text or "-" in text):
            text = re.sub(r"[_-]+", " ", text)
        return _clean_brief_line(text).strip(" .;:,-")
    except Exception:
        return str(service or "")


def _issue_like(text):
    try:
        t = _clean_brief_line(text)
        return bool(t) and len(t) >= 8 and not _brief_low_value(t) \
            and not _brief_recurrence_only(t) and not _brief_bare_resolved(t)
    except Exception:
        return False


def brief_title_seed(alert, raw_issue=""):
    """The deterministic issue phrase for `alert`, capped to the title budget.

    Source-aware by contract: rule-role alerts (O2) use the rule name, Grafana/
    Alertmanager use the alertname, CheckMK/generic use the human output when
    it is issue-like. Never raises; returns "alert" as the last resort."""
    try:
        a = alert if isinstance(alert, dict) else {}
        source = str(a.get("source") or "").lower()
        service = _clean_brief_line(a.get("service") or "")
        output = _clean_brief_line(a.get("output") or "")
        raw = _clean_brief_line(raw_issue or "")
        host = _clean_brief_line(a.get("host") or "")
        is_rule = a.get("service_role") == "rule"

        if is_rule and service and service != "-":
            seed = _normalize_service(a.get("service") or service)
        elif source in ("grafana", "alertmanager") and service and service != "-":
            # A one-word Grafana alertname is usually generic; the summary is
            # the issue. A human multi-word rule title is the better anchor.
            if len(service.split()) >= 2 or not _issue_like(output):
                seed = service
            else:
                seed = output
        elif source == "checkmk" and (service or output):
            # CheckMK's output is `Type: wan, Uptime: 100.0 %`: keep the
            # comma-separated detail together, prefixed by the check name.
            detail = re.sub(r"\s*,\s*", " ", output).strip()
            seed = f"{service}: {detail}" if service and detail else (detail or service)
        elif _issue_like(output):
            seed = output
        elif _issue_like(raw):
            seed = raw
        elif service and service != "-":
            seed = _normalize_service(service)
        else:
            seed = host or "alert"

        seed = _strip_state(seed)
        seed = _strip_recurrence_tail(seed)
        seed = _brief_clause(seed, TITLE_MAX_CHARS)
        seed = _brief_capitalize(seed)
        return seed or _brief_capitalize(host) or "alert"
    except Exception:
        return "alert"


def title_source_text(alert, raw_issue=""):
    """The text the model's title is allowed to draw from (for validation)."""
    try:
        a = alert if isinstance(alert, dict) else {}
        parts = [a.get(k) for k in
                 ("service", "output", "details", "value", "threshold", "host")]
        if raw_issue:
            parts.append(raw_issue)
        return " ".join(str(p) for p in parts if p)
    except Exception:
        return ""


def valid_brief_title(text, source_text=""):
    """Return a normalized title, or "" when `text` is not title-ready.

    Rejects state/recovery-only phrases, recurrence-only phrases, low-value
    placeholders, over-budget text, and phrases with no content token shared
    with `source_text` (when supplied)."""
    try:
        t = _strip_state(text)
        t = _strip_recurrence_tail(t)
        t = _clean_brief_line(t).strip(" .;:,-")
        if not t or len(t) > TITLE_MAX_CHARS:
            return ""
        if len(t) < 8 or len(t.split()) < 2:
            return ""
        if len(t.split()) > TITLE_MAX_WORDS:
            return ""
        if (_brief_low_value(t) or _brief_recurrence_only(t)
                or _brief_bare_resolved(t)):
            return ""
        if re.match(r"(?i)^(?:resolved|recovered|ok|up|firing|problem|alert)\b", t):
            return ""
        if source_text:
            src = set(_TOKEN_RE.findall(str(source_text).lower()))
            words = set(_TOKEN_RE.findall(t.lower()))
            if not (words & src):
                return ""
        return _brief_capitalize(t)
    except Exception:
        return ""


def choose_brief_title(model_title="", issue="", seed="", source_text="",
                       frame_seed=False):
    """The title field first (validated against the source), then a usable
    issue line (the legacy path), then the deterministic seed. `frame_seed`
    prefixes a recovery seed with `Recovered:` when it does not already say
    so; the model's own title/issue is left as written."""
    title = valid_brief_title(model_title, source_text=source_text)
    if title:
        return title
    title = valid_brief_title(issue)
    if title:
        return title
    if seed:
        if frame_seed and not re.search(
                r"(?i)\b(?:recover(?:ed|y|ing)?|resolved|restored|cleared|back)\b",
                seed):
            return f"Recovered: {seed}"
        return seed
    return ""
