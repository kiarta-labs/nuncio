"""Deterministic brief-title seed and the model `title` field contract."""
from nuncio.prompt import validate_structured
from nuncio.title import (
    brief_title_seed, choose_brief_title, title_source_text, valid_brief_title,
)

O2 = {"source": "openobserve", "service": "hermes_channel_down", "host": "dotto",
      "output": "Hermes channel recovery canary: the test channel is connected again.",
      "service_role": "rule"}
GRAFANA = {"source": "grafana", "service": "UniFi AP airtime saturated", "host": "-",
           "output": "UniFi AP airtime saturated"}
CHECKMK = {"source": "checkmk", "service": "Fiber@Default", "host": "gw",
           "output": "Type: wan, Uptime: 100.0 %"}
GENERIC = {"source": "generic", "service": "nginx", "host": "brief-title-test",
           "output": "nginx upstream is timing out after three retries; the worker pool looks exhausted."}


def test_seed_uses_the_rule_name_for_a_rule_alert():
    assert brief_title_seed(O2) == "Hermes channel down"


def test_seed_uses_the_grafana_alertname():
    assert brief_title_seed(GRAFANA) == "UniFi AP airtime saturated"


def test_seed_uses_the_checkmk_output_with_the_check_name():
    seed = brief_title_seed(CHECKMK)
    assert seed.startswith("Fiber@Default: Type: wan")
    assert len(seed) <= 42


def test_seed_uses_the_generic_message():
    assert brief_title_seed(GENERIC) == "Nginx upstream is timing out"


def test_seed_normalizes_machine_rule_names():
    a = dict(O2, service="dr-passive-pull-failed")
    assert brief_title_seed(a) == "Dr passive pull failed"


def test_valid_title_accepts_an_issue_phrase():
    assert valid_brief_title("Nginx upstream timeout recovered",
                             title_source_text(GENERIC)) == \
        "Nginx upstream timeout recovered"


def test_valid_title_rejects_state_recurrence_and_over_budget():
    assert valid_brief_title("Recovered", title_source_text(GENERIC)) == ""
    assert valid_brief_title("3rd occurrence in 48h", title_source_text(GENERIC)) == ""
    assert valid_brief_title("x " * 40, title_source_text(GENERIC)) == ""
    assert valid_brief_title("Nginx", title_source_text(GENERIC)) == ""


def test_valid_title_rejects_a_hallucination():
    assert valid_brief_title("Kubernetes cluster on fire",
                             title_source_text(GENERIC)) == ""


def test_choose_prefers_the_title_field_then_the_issue_then_the_seed():
    source = title_source_text(GENERIC)
    assert choose_brief_title(model_title="Nginx upstream timeout recovered",
                              issue="something else", seed="Seed",
                              source_text=source) == "Nginx upstream timeout recovered"
    assert choose_brief_title(model_title="", issue="Nginx upstream timeout",
                              seed="Seed") == "Nginx upstream timeout"
    assert choose_brief_title(model_title="", issue="", seed="Seed") == "Seed"


def test_choose_frames_a_recovery_seed():
    assert choose_brief_title(model_title="", issue="", seed="Upstream timed out",
                              frame_seed=True) == "Recovered: Upstream timed out"
    assert choose_brief_title(model_title="", issue="", seed="nginx recovered",
                              frame_seed=True) == "nginx recovered"


def test_validate_structured_carries_the_title():
    obj = {"title": "Nginx upstream timeout", "issue": "nginx upstream timed out.",
           "likely_cause": "", "correlation": None, "checks": [], "confidence": 0.8}
    result = validate_structured(obj)
    assert result["title"] == "Nginx upstream timeout"


def test_validate_structured_accepts_a_missing_title_for_older_models():
    obj = {"issue": "nginx upstream timed out.", "likely_cause": "",
           "correlation": None, "checks": [], "confidence": 0.8}
    assert validate_structured(obj)["title"] == ""


def test_validate_structured_rejects_a_non_string_title():
    obj = {"title": ["no"], "issue": "nginx upstream timed out.", "likely_cause": "",
           "correlation": None, "checks": [], "confidence": 0.8}
    assert validate_structured(obj) is None
