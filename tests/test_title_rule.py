"""Title rule for rule-role alerts, and the generic clause path: a confident
problem appends the model's issue clause to the fixed entity; every other
generic title stays byte-identical to the legacy composition."""
from nuncio.envelope import (
    best_display_name, build_brief_title, format_metric, title_subject,
    _brief_bare_resolved, _brief_recovery_generic, _brief_recurrence_only,
)

Y, G, B, OK = "\U0001f7e1", "\U0001f7e1", "\u2757", "\u2705"


def rule(**kw):
    a = {"service": "app-errors", "service_role": "rule", "host": "-", "severity": "warning"}
    a.update(kw)
    return a


def title(alert, clause="", value="", threshold="", severity=None):
    return build_brief_title(
        severity or alert.get("severity", "warning"), alert.get("host", ""), alert["service"],
        value=value, rule=True, subject=title_subject(alert), clause=clause, threshold=threshold)


def test_unit_clause_and_count():
    a = rule(unit="web_1")
    t = title(a, clause="Reindex job failed three times", value="count=3")
    assert t.startswith(f"{Y} web_1 \u2014 Reindex job failed three times")
    assert len(t) <= 42


def test_unit_without_clause_uses_rule_name():
    assert title(rule(unit="web_1"), value="count=3") == f"{Y} web_1 \u2014 app-errors \u00d73"


def test_no_subject_no_clause_is_rule_name():
    assert title(rule()) == f"{Y} app-errors"


def test_resolved_has_no_metric():
    a = rule(unit="web_1", severity="ok")
    assert title(a, value="count=3") == f"{OK} web_1 \u2014 app-errors"


def test_host_is_subject_when_no_unit():
    a = rule(host="host01")
    assert title_subject(a) == "host01"
    assert title(a) == f"{Y} host01 \u2014 app-errors"


def test_clause_repeating_threshold_number_is_dropped():
    a = rule(unit="web_1")
    assert title(a, clause="More than 5 errors seen", threshold=">= 5", value="count=7") == \
        f"{Y} web_1 \u2014 app-errors \u00d77"


def test_clause_with_other_number_kept():
    a = rule(unit="web_1")
    assert "4 retries" in title(a, clause="Gave up after 4 retries", threshold=">= 5")


def test_threshold_digit_inside_word_is_not_standalone():
    a = rule(unit="web_1")
    assert "web5" in title(a, clause="Pool web5 exhausted", threshold="> 5")


def test_truncated_to_60():
    t = title(rule(unit="web_1"), clause="x " * 80, value="count=3")
    assert len(t) <= 60


def test_count_14():
    assert format_metric("count=14") == "\u00d714"
    assert format_metric(" count = 14 ") == "\u00d714"
    assert format_metric("value=87.5") == "87.5"
    assert format_metric("87%") == "87%"


def test_placeholder_unit_ignored():
    a = rule(unit="{container_name}", host="host01")
    assert title_subject(a) == "host01"
    assert title_subject(rule(unit="{container_name}")) == ""


def test_title_subject_non_rule_is_empty():
    assert title_subject({"unit": "web_1", "host": "host01", "service": "x"}) == ""


def test_control_characters_stripped_from_clause():
    t = title(rule(unit="web_1"), clause="bad\x07 thing\x1b[0m")
    assert "\x07" not in t and "\x1b" not in t


def test_best_display_name_rule():
    assert best_display_name(rule(unit="web_1", host="host01")) == "host01/web_1"
    assert best_display_name(rule(unit="web_1")) == "web_1"
    assert best_display_name(rule(host="host01")) == "host01/app-errors"
    assert best_display_name(rule(unit="{x}", host="host01")) == "host01/app-errors"
    # non-rule: unit is not consulted
    assert best_display_name({"service": "svc", "unit": "u", "host": "host01"}) == "host01/svc"


def test_non_rule_titles_byte_identical_to_legacy():
    assert build_brief_title("warning", "web01", "disk usage high", value="87%") == \
        "\U0001f7e1 web01 \u2014 disk usage 87%"
    assert build_brief_title("ok", "", "db-primary", value="12") == "\u2705 db-primary"
    assert build_brief_title("critical", "", "", entity="host01/db",
                             summary="Interface down. more") == "\u2757 host01/db"


def test_non_rule_clause_appended():
    t = build_brief_title("critical", "web-1", "nginx",
                          clause="Upstream timed out after three retries.")
    assert t.startswith(f"{B} web-1 \u2014 Upstream timed out")
    assert len(t) <= 60


def test_non_rule_low_value_clause_dropped():
    assert build_brief_title("critical", "web-1", "nginx",
                             clause="Insufficient signal.") == f"{B} web-1 \u2014 nginx"


def test_non_rule_threshold_clause_dropped():
    assert build_brief_title("critical", "web-1", "nginx",
                             clause="More than 5 errors seen", threshold=">= 5") == \
        f"{B} web-1 \u2014 nginx"


def test_non_rule_other_number_kept():
    t = build_brief_title("critical", "web-1", "nginx",
                          clause="Gave up after 4 retries", threshold=">= 5")
    assert "4 retries" in t


def test_non_rule_recovery_uses_clause_when_provided():
    assert build_brief_title("ok", "web-1", "nginx",
                             clause="Something broke.") == f"{OK} web-1 \u2014 Something broke"


def test_non_rule_control_chars_stripped():
    t = build_brief_title("critical", "web-1", "nginx",
                          clause="bad\x07 thing\x1b[0m")
    assert "\x07" not in t and "\x1b" not in t


def test_non_rule_clause_truncated_to_42():
    t = build_brief_title("critical", "web-1", "nginx", clause="x " * 80)
    assert len(t) <= 42


def test_non_rule_clause_equal_to_service_dropped():
    assert build_brief_title("critical", "web-1", "nginx",
                             clause="nginx") == f"{B} web-1 \u2014 nginx"


def test_non_rule_no_host_keeps_service():
    assert build_brief_title("critical", "", "db-primary", clause="Disk full.") == \
        f"{B} db-primary \u2014 Disk full"


def test_non_rule_no_host_no_service_uses_alert_entity():
    assert build_brief_title("critical", "", "", clause="Disk full.") == \
        f"{B} alert \u2014 Disk full"


def test_entity_first_false_uses_summary_only():
    t = build_brief_title("critical", "web-1", "nginx",
                          clause="nginx upstream is timing out after three retries",
                          entity_first=False)
    assert t.startswith(f"{B} Nginx upstream is timing out")
    assert "web-1" not in t
    assert len(t) <= 42


def test_entity_dash_is_not_a_word_for_the_word_cap():
    t = build_brief_title("critical", "web-1", "nginx",
                          clause="nginx upstream is timing out",
                          max_chars=80, max_words=6)
    assert t == f"{B} web-1 — Nginx upstream is timing out"


def test_phrase_cut_rejects_a_bare_fragment():
    t = build_brief_title("ok", "web-1", "nginx",
                          clause="Resolved after upstream timeout and worker exhaustion.",
                          entity_first=False)
    assert t.startswith(f"{OK} Resolved after upstream timeout")
    assert "exhaustion" not in t
    assert len(t) <= 42


def test_phrase_cut_rejects_recovery_preamble_only():
    t = build_brief_title("ok", "web-1", "nginx",
                          clause="Resolved at 13:57 after upstream timeout and worker exhaustion.",
                          entity_first=False)
    assert t.startswith(f"{OK} Resolved at 13:57 after upstream")
    assert len(t) <= 42


def test_recovery_duration_title_keeps_time_and_duration():
    t = build_brief_title("ok", "web-1", "nginx",
                          clause="Recovered at 07:37 after about 7m of reset.",
                          entity_first=False)
    assert t.startswith(f"{OK} Recovered at 07:37 after about 7m")
    assert len(t) <= 42


def test_model_clause_is_capitalized():
    t = build_brief_title("critical", "web-1", "nginx",
                          clause="nginx upstream is timing out",
                          entity_first=False)
    assert t == f"{B} Nginx upstream is timing out"


def test_mixed_case_product_name_is_preserved():
    t = build_brief_title("critical", "web-1", "app",
                          clause="iOS app crashed on launch",
                          entity_first=False)
    assert t == f"{B} iOS app crashed on launch"


def test_strip_after_applies_after_the_comma_cut():
    t = build_brief_title("ok", "web-1", "nginx",
                          clause="recurring nginx upstream timeout signature, "
                                 "5th in 48h since 58m ago.",
                          entity_first=False, strip_after="signature")
    assert t == f"{OK} Recurring nginx upstream timeout"


def test_recurrence_only_matcher_accepts_subtitle_forms():
    assert _brief_recurrence_only("2nd in 48h")
    assert _brief_recurrence_only("3rd occurrence in 48h.")
    assert not _brief_recurrence_only("Recovered after the 2nd restart in 48h")


def test_generic_recovery_summary_matcher_needs_an_issue():
    assert _brief_recovery_generic("Resolved after repeated firing")
    assert _brief_recovery_generic("Recovered at 07:37 after about 7m of reset.")
    assert _brief_recovery_generic("Resolved after 3 retries")
    assert _brief_recovery_generic("Recovered, repeated ok state amid timeouts.")
    assert not _brief_recovery_generic("Resolved after upstream timeout")
    assert not _brief_recovery_generic("Recovered at 07:37 after BGP session reset")


def test_bare_recovered_is_a_recovery_frame():
    assert _brief_bare_resolved("Recovered.")
    assert _brief_bare_resolved("Recovered")
    assert _brief_bare_resolved("Resolved at 13:57.")
    assert not _brief_bare_resolved("Recovered after upstream timeout")


def test_rule_entity_first_false_uses_summary_only():
    t = build_brief_title("ok", "dotto", "hermes_channel_down",
                          rule=True, subject="dotto",
                          clause="Hermes channel recovery canary: the test channel is connected again.",
                          entity_first=False)
    assert t.startswith(f"{OK} Hermes channel recovery canary")
    assert "dotto" not in t
    assert len(t) <= 42
