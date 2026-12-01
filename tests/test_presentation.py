"""Routing tiers + presentation: tier validation, the presentation helpers
(alert id, link, subtitle, markdown brief, raw-summary cleanup), and the
Envelope fields that carry them."""
import hashlib

import pytest

from nuncio.envelope import (
    Envelope, build_brief_md_enriched, build_brief_md_raw, build_link, build_subtitle,
    clean_raw_summary, group_for, make_alert_id, recurrence_text,
)
from nuncio.model import normalize_tier
from nuncio.render import build_envelope


# --- tier validation ---

@pytest.mark.parametrize("raw,expected", [
    ("p0", "p0"), ("P1", "p1"), ("  digest ", "digest"), ("a_b-c", "a_b-c"),
    ("0x", "0x"), ("a" * 16, "a" * 16),
    ("", None), (None, None), ("a" * 17, None), ("-p0", None), ("_p0", None),
    ("p 0", None), ("p0!", None), ("päd", None),
])
def test_normalize_tier(raw, expected):
    assert normalize_tier(raw) == expected


# --- Envelope defaults keep every existing construction working ---

def test_envelope_new_fields_default_empty():
    e = Envelope(severity="critical", host="h", service="s", headline="x",
                 summary="y", detail="z")
    for f in ("tier", "state", "source", "group", "link", "alert_id", "subtitle", "brief_md"):
        assert getattr(e, f) == ""


# --- alert id ---

def test_alert_id_prefers_fingerprint_and_is_bark_safe():
    assert make_alert_id("grafana:abc/firing", "0123456789abcdef") == "0123456789abcdef"
    weird = make_alert_id("k", "ab/cd e.f!g")
    assert weird == "abcdefg"


def test_alert_id_falls_back_to_sha1_of_key_and_is_capped():
    key = "checkmk:web-1/CPU load/1/PROBLEM/1"
    assert make_alert_id(key, None) == hashlib.sha1(key.encode()).hexdigest()[:16]
    assert len(make_alert_id("k", "x" * 200)) == 64


# --- link ---

def test_link_built_from_public_url_and_quoted_key():
    assert build_link("https://nuncio.example.com/", "grafana:a/b c") == \
        "https://nuncio.example.com/alert/grafana%3Aa%2Fb%20c"
    assert build_link("", "k") == ""
    assert build_link(None, "k") == ""


# --- subtitle ---

def test_subtitle_joins_non_empty_parts_tier_upper():
    assert build_subtitle("p0", "firing", "grafana", "3rd in 1h") == "P0 · firing · grafana · 3rd in 1h"
    assert build_subtitle("", "", "grafana", "") == "grafana"
    assert build_subtitle("", "", "", "") == ""


def test_subtitle_capped_at_80_chars():
    s = build_subtitle("p0", "x" * 60, "y" * 60, "")
    assert len(s) <= 80


def test_recurrence_text():
    assert recurrence_text(3, "1h") == "3rd in 1h"
    assert recurrence_text(1, "1h") == ""
    assert recurrence_text(0, "") == ""


# --- group ---

def test_group_prefers_real_host_then_category_then_source():
    assert group_for({"host": "web-1", "category": "network", "source": "grafana"}) == "web-1"
    assert group_for({"host": "-", "category": "network", "source": "grafana"}) == "network"
    assert group_for({"host": "-", "category": "", "source": "grafana"}) == "grafana"
    assert group_for({}) == ""


# --- markdown brief ---

ENRICHED = ("web-1 ran out of disk on /var.\n"
            "Likely caused by a runaway log file (prior alert 5m earlier).\n"
            "Next: check du -sh /var/log; rotate the oldest logs.\n\n"
            "---\nGeneral guidance:\nsomething else")


def test_brief_md_enriched_has_issue_cause_next_and_link():
    md = build_brief_md_enriched(ENRICHED, "https://n.example.com/alert/k")
    assert md.splitlines()[0] == "**Issue:** web-1 ran out of disk on /var."
    assert "**Likely cause:** a runaway log file (prior alert 5m earlier)." in md
    assert "**Next:** check du -sh /var/log" in md
    assert "rotate the oldest logs" not in md  # first check only
    assert "General guidance" not in md
    assert md.endswith("[Open alert](https://n.example.com/alert/k)")


def test_brief_md_enriched_fallback_uses_next_two_lines():
    md = build_brief_md_enriched("Summary line.\nSecond.\nThird.\nFourth.", "")
    assert md == "**Issue:** Summary line.\nSecond.\nThird."


def test_brief_md_capped_on_a_line_boundary():
    big = "Summary.\n" + "\n".join(f"line {i} " + "x" * 50 for i in range(50))
    md = build_brief_md_enriched(big, "")
    assert len(md) <= 600
    assert md.splitlines()[-1].startswith("line") or md.splitlines()[-1].startswith("**")


def test_brief_md_raw_marks_unavailable_dedupes_and_caps_lines():
    raw = "[FIRING] web-1 — disk\ndisk\n[FIRING] web-1 — disk\nthree\nfour\nfive"
    md = build_brief_md_raw(raw, "https://n.example.com/alert/k")
    lines = md.splitlines()
    assert lines[0] == "_enrichment unavailable_"
    body = lines[1:-1]
    assert len(body) == 3
    assert len(set(body)) == 3
    assert lines[-1] == "[Open alert](https://n.example.com/alert/k)"


def test_brief_md_raw_without_marker_for_bypass():
    md = build_brief_md_raw("only line", "", unavailable=False)
    assert md == "only line"


# --- raw summary cleanup ---

@pytest.mark.parametrize("line,expected", [
    ("[TRIGGERED] web-1 / nginx — upstream timed out", "upstream timed out"),
    ("[RESOLVED] web-1 / nginx — upstream recovered", "upstream recovered"),
    ("PROBLEM web-1/nginx: 502 from upstream", "502 from upstream"),
    ("RECOVERY web-1 — back to normal", "back to normal"),
    ("web-1/nginx — upstream timed out", "upstream timed out"),
    ("web-1 — upstream timed out", "upstream timed out"),
    ("plain message with no echo", "plain message with no echo"),
])
def test_clean_raw_summary_strips_state_and_entity(line, expected):
    assert clean_raw_summary(line, "web-1/nginx", "web-1", "nginx") == expected


def test_clean_raw_summary_never_returns_empty_and_ignores_dash_host():
    assert clean_raw_summary("[FIRING]", "alert", None, None) == "[FIRING]"
    assert clean_raw_summary("- — boom", "alert", "-", None) == "boom"


# --- build_envelope threads the new fields ---

def test_build_envelope_populates_presentation_fields():
    env = build_envelope(
        ENRICHED, "raw alert text", severity="critical", host="web-1", service="disk",
        recurrence_count=3, window_label="1h", entity="web-1/disk",
        tier="p0", state="firing", source="grafana", group="web-1",
        link="https://n.example.com/alert/k", alert_id="abc123",
    )
    assert env.tier == "p0" and env.state == "firing" and env.source == "grafana"
    assert env.group == "web-1" and env.alert_id == "abc123"
    assert env.link == "https://n.example.com/alert/k"
    assert env.subtitle == "P0 · firing · grafana · 3rd in 1h"
    assert env.brief_md.startswith("**Issue:** web-1 ran out of disk")


def test_build_envelope_without_new_args_is_unchanged_shape():
    env = build_envelope("Summary.", "raw", severity="warning", host="h", service="s")
    assert env.tier == "" and env.link == "" and env.alert_id == ""


# --- real raw-fallback titles: repeated stripping, glyphs, multi-line ---

from nuncio.envelope import summarize_raw  # noqa: E402


@pytest.mark.parametrize("raw,entity,host,service,expected", [
    ("10.0.0.20/Check_MK Discovery \u2014 \u2705 10.0.0.20/Check_MK Discovery\nServices vanished: 1",
     "10.0.0.20/Check_MK Discovery", "10.0.0.20", "Check_MK Discovery", "Services vanished: 1"),
    ("[TRIGGERED] web-1 / Khipra worklist\ndrift alarms unacked: 3",
     "web-1/Khipra worklist", "web-1", "Khipra worklist", "drift alarms unacked: 3"),
    ("web-1/Khipra worklist \u2014 [TRIGGERED] web-1 / Khipra worklist\ndrift alarms unacked: 3",
     "web-1/Khipra worklist", "web-1", "Khipra worklist", "drift alarms unacked: 3"),
    ("PROBLEM: router.example.com CRIT - packet loss 40%",
     "router.example.com", "router.example.com", None, "CRIT - packet loss 40%"),
    ("-/disk-monitor: GPU temp 88C", "disk-monitor", "-", "disk-monitor", "GPU temp 88C"),
    ("\u2757 [resolved] web-1 | back to normal", "web-1", "web-1", None, "back to normal"),
    ("RECOVERY: web-1 / nginx - upstream ok", "web-1/nginx", "web-1", "nginx", "upstream ok"),
])
def test_summarize_raw_real_titles(raw, entity, host, service, expected):
    assert summarize_raw(raw, entity, host, service) == expected


def test_summarize_raw_all_echo_falls_back_to_first_line():
    assert summarize_raw("[FIRING] web-1 / nginx", "web-1/nginx", "web-1", "nginx") == "[FIRING] web-1 / nginx"


def test_summarize_raw_keeps_prose_that_starts_with_the_service_name():
    assert summarize_raw("nginx is down", "web-1/nginx", "web-1", "nginx") == "nginx is down"


def test_clean_raw_summary_flexible_slash_whitespace():
    assert clean_raw_summary("web-1 / nginx \u2014 x", "web-1/nginx", "web-1", "nginx") == "x"
    assert clean_raw_summary("web-1/nginx \u2014 x", "web-1 / nginx", "web-1", "nginx") == "x"


def test_brief_md_raw_drops_echo_lines_when_entity_known():
    raw = "[TRIGGERED] web-1 / nginx\nweb-1/nginx \u2014 \u2705 web-1 / nginx\nupstream timed out\nsecond detail"
    md = build_brief_md_raw(raw, "", entity="web-1/nginx", host="web-1", service="nginx")
    assert md.splitlines() == ["_enrichment unavailable_", "upstream timed out", "second detail"]
