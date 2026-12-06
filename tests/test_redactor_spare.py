"""Sparing an alert's own structural identifiers from the entropy backstop.

Whole-value identifiers of every alert are spared, and only from the
high-entropy heuristic -- never from named secret rules."""
from nuncio.redactor import redact, structural_identifiers, count_redactions

NAME = "Svc-Prod9_Web-Node42xQ"  # mixed classes, long: trips the entropy backstop


def _rule_alert(**kw):
    alert = {"service": NAME, "host": "-", "service_role": "rule"}
    alert.update(kw)
    return alert


def test_unspared_identifier_is_redacted_today():
    out, _ = redact(f"alert {NAME} fired")
    assert NAME not in out


def test_spared_identifier_survives_and_is_not_a_redaction():
    spare = structural_identifiers(_rule_alert())
    out, findings = redact(f"alert {NAME} fired", spare=spare)
    assert NAME in out
    assert {"type": "entropy_spared", "count": 1} in findings
    assert count_redactions(findings) == 0


def test_unrelated_high_entropy_token_still_redacted():
    spare = structural_identifiers(_rule_alert())
    other = "Zq8_Lm2-Pw9xRt4!Kd7vB"
    out, _ = redact(f"{NAME} saw {other}", spare=spare)
    assert NAME in out and other not in out


def test_named_rule_wins_over_spare():
    spare = structural_identifiers(_rule_alert())
    out, _ = redact(f"password={NAME}", spare=spare)
    assert NAME not in out


def test_non_rule_alert_spares_identifiers():
    alert = {"service": NAME, "host": "-"}
    assert NAME in structural_identifiers(alert)


def test_endpoint_spared():
    alert = {"service": "svc", "host": "h", "endpoint": "web_Node42-xQz9Prod_A"}
    assert "web_Node42-xQz9Prod_A" in structural_identifiers(alert)


def test_unit_and_host_spared_whole_values_only():
    alert = _rule_alert(unit="web_Node42-xQz9Prod_A", host="host-Rack9_Node42xQ.lab")
    spare = structural_identifiers(alert)
    assert "web_Node42-xQz9Prod_A" in spare
    assert "host-Rack9_Node42xQ.lab" in spare


def test_values_with_whitespace_or_too_long_not_spared():
    alert = _rule_alert(service="rotation failed for Xk9pQ2mZ7vR4tL8nW3", unit="a" * 129)
    spare = structural_identifiers(alert)
    assert spare == frozenset()


def test_no_inner_token_harvesting():
    secret = "Xk9pQ2mZ7vR4tL8nW3sB"
    alert = _rule_alert(service=f"job:{secret}")
    spare = structural_identifiers(alert)
    out, _ = redact(f"token {secret}", spare=spare)
    assert secret not in out


def test_placeholder_never_spared():
    alert = _rule_alert(unit="{container_name}")
    assert "{container_name}" not in structural_identifiers(alert)


def test_spare_none_is_byte_identical():
    corpus = [f"x {NAME} y", "password=abc", "plain text", "Zq8_Lm2-Pw9xRt4!Kd7vB"]
    for text in corpus:
        assert redact(text) == redact(text, spare=None)


def test_never_raises():
    assert structural_identifiers(None) == frozenset()
    assert structural_identifiers({"service": object(), "service_role": "rule"}) == frozenset()
