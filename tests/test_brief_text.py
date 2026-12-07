"""Plain-text brief for Bark/Apprise text mode (2026-12-02).

The Bark banner is plain text; this module is the operator-approved shape:
short title, recurrence-only subtitle, Likely/Next body, no Markdown and no
URL in the body (the tap target rides Bark's `url`/Apprise `click`).
"""
from nuncio.envelope import (
    build_brief_subtitle,
    build_brief_text_enriched,
    build_brief_text_raw,
    build_brief_title,
    format_metric,
    group_for,
    short_service,
    split_entity,
)
from nuncio.render import build_envelope

ENRICH = (
    "GPU hot spot 106.7C; second firing in 48h, resolved 21m ago.\n\n"
    "Likely caused by inadequate cooling under load, thermally cycling "
    "(110.7C peak 31m prior, resolved then refired).\n"
    "Next: check GPU fan/pump RPM"
)
RAW = "GPU hot spot 106.7C\nsecond line\nthird line"


def test_title_is_short_entity_plus_metric():
    title = build_brief_title(
        "warning", "", "kiritpc GPU hot spot temperature high",
        value="106.7C", summary="GPU hot spot 106.7C")
    assert title == "🟡 kiritpc — GPU hot spot 106.7°C"
    assert len(title) <= 60


def test_recovery_title_has_no_metric():
    assert build_brief_title(
        "ok", "", "kiritpc GPU hot spot temperature high",
        value="106.7C") == "✅ kiritpc — GPU hot spot"


def test_title_uses_host_when_present_and_strips_echo():
    assert build_brief_title(
        "warning", "svr", "svr Disk usage", value="92%") \
        == "🟡 svr — Disk usage 92%"


def test_split_entity_recovers_a_host_only_when_it_looks_like_one():
    assert split_entity("", "kiritpc GPU hot spot temperature high") \
        == ("kiritpc", "GPU hot spot temperature high")
    assert split_entity("", "Nuncio enrichment DOWN") \
        == ("", "Nuncio enrichment DOWN")
    assert split_entity("svr", "svr Disk usage") == ("svr", "Disk usage")
    assert split_entity("", "disk usage") == ("", "disk usage")


def test_short_service_drops_trailing_qualifiers():
    assert short_service("GPU hot spot temperature high") == "GPU hot spot"
    assert short_service("Check_MK Discovery") == "Check_MK Discovery"
    assert short_service("Nuncio enrichment DOWN") == "Nuncio enrichment DOWN"


def test_format_metric_prefers_value_equals_and_normalises_units():
    assert format_metric("106.7C") == "106.7°C"
    assert format_metric("[ var='A' ... value=95.3 ]") == "95.3"
    assert format_metric("92%") == "92%"
    assert format_metric("") == ""


def test_subtitle_is_recurrence_only():
    assert build_brief_subtitle("2nd in 48h") == "2nd in 48h"
    assert build_brief_subtitle("") == ""


def test_firing_body_is_likely_and_next_only():
    body = build_brief_text_enriched(ENRICH, severity="warning")
    assert body == (
        "Likely: inadequate cooling under load.\n"
        "Next: check GPU fan/pump RPM."
    )
    assert "**" not in body
    assert "](" not in body
    assert "http" not in body
    assert "Issue:" not in body
    assert "2nd in 48h" not in body
    assert len(body) <= 240


def test_body_accepts_likely_cause_colon_wording():
    body = build_brief_text_enriched(
        "GPU hot spot 106.7C.\nLikely cause: inadequate cooling under load.\n"
        "Next: check GPU fan/pump RPM", severity="warning")
    assert body == (
        "Likely: inadequate cooling under load.\n"
        "Next: check GPU fan/pump RPM.")


def test_recovery_body_is_a_single_resolved_line():
    body = build_brief_text_enriched(
        "GPU hot spot resolved at 01:20 after recurring since 00:54.", severity="ok")
    assert body == "Resolved at 01:20."


def test_truncated_likely_line_does_not_get_a_second_period():
    body = build_brief_text_enriched(
        "issue.\nLikely caused by " + "very long cause phrase " * 10 + "\nNext: check",
        severity="warning")
    assert "\u2026." not in body
    assert "\u2026" in body


def test_recovery_title_uses_raw_issue_when_body_detail_is_off():
    env = build_envelope(
        "Resolved.", "raw", severity="ok", host="web-1", service="nginx",
        brief_detail="off", raw_issue="upstream timed out", title_recovery_raw=True)
    assert env.brief_title.startswith("\u2705 web-1 \u2014 Recovered: upstream timed out")
    assert env.brief_text == "Resolved."


def test_body_falls_back_to_the_issue_when_no_action_lines_exist():
    body = build_brief_text_enriched(
        "GPU hot spot 106.7C; second firing in 48h.", severity="warning")
    assert body == "GPU hot spot 106.7C."


def test_body_strip_and_word_limit_are_configurable():
    body = build_brief_text_enriched(
        "[stream] GPU hot spot 106.7C with thermal throttling\n"
        "Likely caused by inadequate cooling under heavy load\n"
        "Next: check GPU fan/pump RPM",
        severity="warning", detail="summary", max_words=5,
        strip_before="[stream]")
    assert body.splitlines()[0] == "GPU hot spot 106.7C with…"
    assert body.splitlines()[1] == "Likely: inadequate cooling under heavy\u2026"
    assert body.splitlines()[2] == "Next: check GPU fan/pump RPM."


def test_raw_body_strip_and_word_limit_are_configurable():
    body = build_brief_text_raw(
        "[stream] GPU hot spot 106.7C with thermal throttling\nsecond line",
        max_words=5, strip_before="[stream]")
    assert body.splitlines() == [
        "[enrichment unavailable]",
        "GPU hot spot 106.7C with…",
        "second line",
    ]


def test_raw_body_starts_with_the_plain_marker_and_two_lines():
    body = build_brief_text_raw(RAW)
    assert body.splitlines()[0] == "[enrichment unavailable]"
    assert body.splitlines()[1:] == ["GPU hot spot 106.7C", "second line"]


def test_group_for_uses_the_host_recovered_from_the_service():
    assert group_for({
        "host": None,
        "service": "kiritpc GPU hot spot temperature high",
    }) == "kiritpc"


def test_build_envelope_populates_all_three_brief_fields():
    env = build_envelope(
        ENRICH, RAW, severity="warning", host="", service=(
            "kiritpc GPU hot spot temperature high"),
        value="106.7C", entity="kiritpc GPU hot spot temperature high")
    assert env.brief_title == "🟡 kiritpc — GPU hot spot 106.7°C"
    assert env.brief_subtitle == ""
    assert env.brief_text.startswith("Likely: inadequate cooling under load.")
    assert "http" not in env.brief_text


# --- `---` separator and the cause regex ---

def test_brief_text_stops_at_separator():
    text = ("Pool exhausted.\nLikely cause: a leak.\n\n---\n"
            "General guidance (knowledge plane):\nLikely cause: something generic.\nNext: do generic things.")
    out = build_brief_text_enriched(text, severity="critical")
    assert out == "Likely: a leak."
    assert "generic" not in out


def test_brief_text_mid_text_rule_does_not_truncate():
    text = "Pool exhausted.\n\n---\n\nLikely cause: a leak.\nNext: restart the pool."
    out = build_brief_text_enriched(text, severity="critical")
    assert "a leak" in out and "restart the pool" in out


def test_brief_md_mid_text_rule_does_not_truncate_but_separator_does():
    from nuncio.envelope import build_brief_md_enriched
    mid = "Pool exhausted.\n---\nLikely caused by a leak.\nNext: restart."
    md = build_brief_md_enriched(mid, "")
    assert "a leak" in md and "restart" in md
    real = ("Pool exhausted.\nLikely caused by a leak.\n\n---\n"
            "General guidance (knowledge plane):\nNext: do generic things.")
    assert "generic" not in build_brief_md_enriched(real, "")


def test_knowledge_header_mirrors_the_engine_constant():
    from nuncio.engine import KNOWLEDGE_GUIDANCE_HEADER
    from nuncio.envelope import _KNOWLEDGE_HEADER
    assert _KNOWLEDGE_HEADER == KNOWLEDGE_GUIDANCE_HEADER


def test_brief_text_likely_causes_include_is_not_a_cause_line():
    text = "Pool exhausted.\nLikely causes include a leak or load."
    assert build_brief_text_enriched(text, severity="critical") == "Pool exhausted."


def test_brief_text_likely_cause_colon():
    assert build_brief_text_enriched("Issue.\nLikely cause: X", severity="critical") == "Likely: X."
    assert build_brief_text_enriched("Issue.\nLikely caused by Y", severity="critical") == "Likely: Y."


# --- NUNCIO_BRIEF_DETAIL (0.9.2) ---

def test_summary_detail_prepends_the_model_summary():
    body = build_brief_text_enriched(ENRICH, severity="warning", detail="summary")
    assert body.startswith("GPU hot spot 106.7C; second firing in 48h, resolved 21m ago.")
    assert "Likely: inadequate cooling under load." in body
    assert "Next: check GPU fan/pump RPM." in body


def test_issue_detail_prepends_the_raw_issue():
    body = build_brief_text_enriched(ENRICH, severity="warning", detail="issue",
                                     raw_issue="GPU hot spot 106.7C")
    assert body.startswith("GPU hot spot 106.7C\n")
    assert "Likely: inadequate cooling under load." in body


def test_both_detail_prepends_raw_and_summary():
    body = build_brief_text_enriched(ENRICH, severity="warning", detail="both",
                                     raw_issue="GPU hot spot 106.7C")
    assert body.startswith("GPU hot spot 106.7C\nGPU hot spot 106.7C; second firing")
    assert "Likely: inadequate cooling under load." in body


def test_both_detail_dedupes_exact_duplicate():
    issue = "GPU hot spot 106.7C; second firing in 48h, resolved 21m ago."
    body = build_brief_text_enriched(ENRICH, severity="warning", detail="both", raw_issue=issue)
    assert body.count("GPU hot spot 106.7C") == 1


def test_both_detail_drops_low_value_raw():
    body = build_brief_text_enriched(ENRICH, severity="warning", detail="both",
                                     raw_issue="Insufficient signal")
    assert "Insufficient signal" not in body
    assert "GPU hot spot 106.7C; second firing" in body


def test_both_detail_empty_raw_uses_summary():
    body = build_brief_text_enriched(ENRICH, severity="warning", detail="both", raw_issue="")
    assert body.startswith("GPU hot spot 106.7C; second firing")


def test_both_detail_caps_240():
    body = build_brief_text_enriched(ENRICH, severity="warning", detail="both",
                                     raw_issue="x " * 200)
    assert len(body) <= 240


def test_recovery_summary_detail_keeps_the_model_line():
    body = build_brief_text_enriched(
        "GPU hot spot resolved at 01:20 after recurring since 00:54.", severity="ok",
        detail="summary")
    assert body == "GPU hot spot resolved at 01:20 after recurring since 00:54."


def test_recovery_issue_detail_prepends_resolved():
    body = build_brief_text_enriched(
        "GPU hot spot resolved at 01:20.", severity="ok", detail="issue",
        raw_issue="GPU hot spot 106.7C")
    assert body == "Resolved: GPU hot spot 106.7C"


def test_recovery_both_detail_keeps_both():
    body = build_brief_text_enriched(
        "GPU hot spot resolved at 01:20 after recurring since 00:54.", severity="ok",
        detail="both", raw_issue="GPU hot spot 106.7C")
    assert body == ("Resolved: GPU hot spot 106.7C\n"
                    "GPU hot spot resolved at 01:20 after recurring since 00:54.")


def test_recovery_both_detail_skips_bare_resolved():
    body = build_brief_text_enriched("Resolved.", severity="ok", detail="both",
                                     raw_issue="GPU hot spot 106.7C")
    assert body == "Resolved: GPU hot spot 106.7C"


def test_build_envelope_brief_detail_both():
    env = build_envelope(
        ENRICH, RAW, severity="warning", host="", service=(
            "kiritpc GPU hot spot temperature high"),
        value="106.7C", entity="kiritpc GPU hot spot temperature high",
        brief_detail="both")
    assert env.brief_text.startswith("GPU hot spot 106.7C\n")
    assert "Likely: inadequate cooling under load." in env.brief_text


def test_build_envelope_recovery_title_uses_raw_issue():
    env = build_envelope(
        "Resolved.", "raw", severity="ok", host="dotto",
        service="hermes_channel_down", brief_detail="both",
        raw_issue="Hermes channel recovery canary: the test channel is connected again.",
        title_rule=True, title_subject="dotto")
    assert env.brief_title.startswith("\u2705 dotto \u2014 Hermes channel recovery canary")
    assert env.brief_text == (
        "Resolved: Hermes channel recovery canary: the test channel is connected again.")


def test_build_envelope_recovery_title_prefers_model_summary():
    env = build_envelope(
        "Resolved at 06:30; Apprise refused a request.",
        "raw", severity="ok", host="dotto", service="apprise-refused-request",
        brief_detail="issue", raw_issue="Apprise refused a request (401/403).",
        title_rule=True, title_subject="dotto",
        title_clause="Apprise refused a request.")
    assert env.brief_title.startswith("\u2705 dotto \u2014 Apprise refused a request")
    assert env.brief_text == "Resolved: Apprise refused a request (401/403)."


def test_build_envelope_generic_recovery_title_uses_raw_issue():
    env = build_envelope(
        "Resolved.", "raw", severity="ok", host="web-1", service="nginx",
        brief_detail="both", raw_issue="Upstream recovered after three retries.")
    assert env.brief_title.startswith("\u2705 web-1 \u2014 Upstream recovered")


def test_build_envelope_recovery_default_off_keeps_code_title():
    env = build_envelope(
        "Resolved.", "raw", severity="ok", host="dotto",
        service="hermes_channel_down", title_rule=True, title_subject="dotto")
    assert env.brief_title == "\u2705 dotto \u2014 hermes_channel_down"


def test_bare_url_is_stripped_from_the_brief():
    body = build_brief_text_enriched(
        "Pool exhausted. See https://example.com/x\nLikely cause: a leak.",
        severity="critical", detail="summary")
    assert "http" not in body
    assert "Likely: a leak." in body
