"""Final delivery-message rendering — builds the `Envelope` that
`nuncio/delivery/__init__.py`'s `Dispatch` renders per-channel.

The raw alert is ALWAYS embedded verbatim in an enriched message's detail;
the fallback ALWAYS carries the [enrichment unavailable] marker. These
markers are part of the fail-safe invariant, not cosmetics.
"""
from dataclasses import replace as _dc_replace
import re

from nuncio.envelope import (
    Envelope, _EVIDENCE_LABELS, _BRIEF_TEXT_MAX, _BRIEF_TITLE_MAX,
    build_brief_md_enriched, build_brief_subtitle,
    build_brief_text_enriched, build_brief_text_raw, build_brief_title,
    build_detail_html, build_email_html, build_email_subject, build_email_text,
    build_headline, build_subtitle, recurrence_text, severity_to_notify_type,
    summarize_raw,
)

RAW_FALLBACK_MARKER = "[enrichment unavailable]"

_EVIDENCE_APPENDIX_LINES = 12
_EVIDENCE_APPENDIX_MAX_BYTES = 8000


def _first_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


def _evidence_appendix(sections_red, evidence_max_bytes):
    """Plain-text evidence appendix for brief-unaware full-detail channels
    (slack/stdout/webhook full mode) that don't render `detail_html`: a
    `--- Evidence:` block with `[Label]` + the first 12 lines of each
    section, same order/labels as `build_detail_html`, capped at
    `min(evidence_max_bytes // 4, 8000)` bytes -- deliberately much smaller
    than the HTML cap since this is a supplementary appendix, not the
    primary evidence surface."""
    if not sections_red:
        return ""
    parts = []
    for name, label in _EVIDENCE_LABELS:
        text = sections_red.get(name)
        if not text:
            continue
        lines = [ln for ln in str(text).splitlines() if ln.strip()][:_EVIDENCE_APPENDIX_LINES]
        if not lines:
            continue
        parts.append(f"[{label}]\n" + "\n".join(lines))
    if not parts:
        return ""
    appendix = "\n\n--- Evidence:\n" + "\n\n".join(parts)
    limit = max(0, min(int(evidence_max_bytes or 0) // 4, _EVIDENCE_APPENDIX_MAX_BYTES)) \
        if evidence_max_bytes else _EVIDENCE_APPENDIX_MAX_BYTES
    encoded = appendix.encode("utf-8", errors="ignore")
    if len(encoded) > limit:
        appendix = encoded[:limit].decode("utf-8", errors="ignore")
    return appendix


def build_envelope(enrichment_text, red_raw, severity="unknown", host="", service="",
                    marker=False, detail_html=None, recurrence_count=0, window_label="",
                    sections_red=None, evidence_max_bytes=32000, entity=None, header=None,
                    tier="", display_tier="", state="", source="", group="", link="", alert_id="",
                    value="", email_max_bytes=100000, episode="", brief_detail="off",
                    raw_issue="", brief_title_entity=True, title_recovery_raw=False,
                    brief_title_max_chars=_BRIEF_TITLE_MAX,
                    brief_title_max_words=0,
                    brief_title_strip_before="", brief_title_strip_after="",
                    brief_body_max_chars=_BRIEF_TEXT_MAX,
                    brief_body_max_words=0,
                    brief_body_strip_before="", brief_body_strip_after="",
                    title_rule=False, title_subject="", title_clause="",
                    threshold="") -> Envelope:
    """Build the one Envelope delivered for an alert.

    `enrichment_text` is the (already knowledge-garnished, if applicable)
    private-plane result; `red_raw` is the already-redacted raw alert text,
    embedded verbatim so nothing is lost even if enrichment misleads.
    `sections_red`, when given, feeds BOTH `build_detail_html`'s structured
    evidence blocks AND a plain-text `--- Evidence:` appendix on `detail`
    itself (for full-verbosity channels that render plain text only, e.g.
    slack/stdout/webhook) -- brief renders never read `detail`/`detail_html`
    (already structural, see nuncio/delivery/__init__.py's Dispatch), so this
    never affects a brief channel.

    S-track: `entity` (best_display_name) overrides the headline's identity
    composition; `header` (pre-rendered "Severity:/Affected:" block) is
    prepended to `detail` AFTER summary/headline are derived from the
    enrichment text, so the terse legs keep reading the issue first line.

    Presentation: `tier`/`state`/`source`/`group`/`link`/`alert_id` ride the
    envelope as given ("" when unknown); the subtitle (tier, state, source,
    recurrence) and the markdown brief are derived here.
    """
    enrichment_text = enrichment_text or ""
    summary = _first_line(enrichment_text)
    raw_issue = (raw_issue or summarize_raw(red_raw, entity, host, service))
    title_clause = title_clause or ""
    if (severity == "ok" and not title_clause and raw_issue
            and (title_recovery_raw or brief_detail in ("issue", "both"))):
        # A recovery for which the model gave no usable summary: frame the raw
        # issue as recovered, or the bare issue reads as still firing. This is
        # independent of NUNCIO_BRIEF_DETAIL: `off` only suppresses the body
        # copy; `title_recovery_raw` keeps it opt-in for generic titles.
        title_clause = raw_issue
        if not re.search(r"(?i)\b(recover(?:y|ed|ing)?|resolved|restored|back)\b",
                         title_clause[:48]):
            title_clause = f"Recovered: {title_clause}"
    prefix = (RAW_FALLBACK_MARKER + "\n") if marker else ""
    detail = f"{prefix}{enrichment_text.rstrip()}\n\n--- Raw alert:\n{red_raw}"
    if header:
        detail = f"{str(header).strip()}\n\n{detail}"
    detail += _evidence_appendix(sections_red, evidence_max_bytes)
    headline = build_headline(
        severity, host, service, summary,
        recurrence_count=recurrence_count, window_label=window_label,
        entity=entity,
    )
    envelope = Envelope(
        severity=severity, host=host or "", service=service or "",
        headline=headline, summary=summary, detail=detail,
        detail_html=None, notify_type=severity_to_notify_type(severity), marker=marker,
        tier=tier or "", state=state or "", source=source or "", group=group or "",
        link=link or "", alert_id=alert_id or "",
        display_tier=display_tier or tier or "",
        episode=episode or "",
        subtitle=build_subtitle(tier, state, source, recurrence_text(recurrence_count, window_label)),
        brief_md=build_brief_md_enriched(enrichment_text, link or ""),
        brief_title=build_brief_title(
            severity, host, service, value=value, entity=entity, summary=summary,
            rule=bool(title_rule), subject=title_subject or "",
            clause=title_clause, threshold=threshold or "",
            entity_first=brief_title_entity,
            max_chars=brief_title_max_chars, max_words=brief_title_max_words,
            strip_before=brief_title_strip_before,
            strip_after=brief_title_strip_after),
        brief_title_clause=title_clause,
        brief_subtitle=build_brief_subtitle(
            recurrence_text(recurrence_count, window_label)),
        brief_text=(build_brief_text_raw(
                        red_raw, unavailable=True,
                        max_chars=brief_body_max_chars, max_words=brief_body_max_words,
                        strip_before=brief_body_strip_before,
                        strip_after=brief_body_strip_after) if marker
                    else build_brief_text_enriched(
                        enrichment_text, severity=severity, detail=brief_detail,
                        raw_issue=raw_issue,
                        max_chars=brief_body_max_chars, max_words=brief_body_max_words,
                        strip_before=brief_body_strip_before,
                        strip_after=brief_body_strip_after)),
    )
    if detail_html is None:
        try:
            detail_html = build_detail_html(envelope, sections_red=sections_red,
                                             cap_bytes=evidence_max_bytes)
        except Exception:
            detail_html = None
    email_subject = build_email_subject(severity, display_tier or tier, headline)
    email_html = build_email_html(envelope, sections_red=sections_red,
                                  cap_bytes=email_max_bytes)
    email_text = build_email_text(envelope, sections_red=sections_red,
                                  cap_bytes=email_max_bytes)
    return _dc_replace(envelope, detail_html=detail_html, email_subject=email_subject,
                       email_html=email_html, email_text=email_text)
