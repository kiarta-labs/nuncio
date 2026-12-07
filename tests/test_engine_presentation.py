"""Engine -> Envelope presentation: tier/link/subtitle/brief on the enriched
path, and the raw fallback's headline + summary cleanup, including the
store-backed drain/maintenance paths that have no live alert."""
from nuncio.deadline import Deadline
from nuncio.engine import Engine
from nuncio.fingerprint import fingerprint
from nuncio.llm import LLMError
from nuncio.store import Store

import pytest


class Clock:
    def __call__(self):
        return 1000.0


class LLM:
    def __init__(self, text=None, error=None):
        self.text, self.error = text, error
        self.model = "m"
        self._json_object_supported = None

    def enrich(self, messages, max_tokens=400, response_format=None, timeout=None):
        if self.error:
            raise self.error
        return self.text


class Delivery:
    def __init__(self):
        self.sent = []

    def send(self, envelope):
        self.sent.append(envelope)
        return True


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "a.db"))
    yield s
    s.close()


def make(store, llm, **kw):
    d = Delivery()
    e = Engine(store=store, llm=llm, delivery=d, budget_s=45.0, per_attempt_s=20.0,
               delivery_budget_s=3.0, clock=Clock(), **kw)
    return e, d


ALERT = {"host": "web-1", "service": "nginx", "state": "firing", "severity": "critical",
         "output": "upstream timed out", "source": "grafana", "category": "container",
         "tier": "p0"}
GOOD = "nginx on web-1 is timing out upstream.\nLikely caused by an exhausted worker pool.\nNext: check worker count."


def persist(store, key, alert, raw):
    store.persist(key, raw, mode="enriched", source=alert.get("source"), category=alert.get("category"),
                  severity=alert.get("severity"), fingerprint=fingerprint(alert),
                  host=alert.get("host"), service=alert.get("service"), tier=alert.get("tier"),
                  episode=alert.get("episode"))


def test_enriched_envelope_carries_presentation_fields(store):
    eng, d = make(store, LLM(GOOD), public_url="https://n.example.com/")
    key = "grafana:abc/firing/1"
    persist(store, key, ALERT, "raw")
    out = eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert out == "enriched"
    env = d.sent[0]
    assert env.tier == "p0" and env.state == "firing" and env.source == "grafana"
    assert env.group == "web-1"
    short_code = store.get_short_code(key)
    assert short_code is not None and len(short_code) == 6
    assert env.link == f"https://n.example.com/{short_code}"
    assert env.alert_id == fingerprint(ALERT)
    assert env.subtitle.startswith("P0 · firing · grafana")
    assert env.brief_title == "❗ web-1 — nginx"
    assert env.brief_subtitle == ""
    assert env.brief_text == (
        "Likely: an exhausted worker pool.\n"
        "Next: check worker count.")
    assert env.brief_md.startswith("**Issue:** nginx on web-1")
    assert "[Open alert](" in env.brief_md


def test_enriched_envelope_survives_short_code_lookup_failure(store, monkeypatch):
    eng, d = make(store, LLM(GOOD), public_url="https://n.example.com")
    key = "grafana:abc/firing/1"
    persist(store, key, ALERT, "raw")
    monkeypatch.setattr(
        store, "get_short_code",
        lambda _key: (_ for _ in ()).throw(RuntimeError("store hiccup")))
    out = eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert out == "enriched"
    assert d.sent[0].link == "https://n.example.com/alert/grafana%3Aabc%2Ffiring%2F1"


def test_enriched_envelope_without_public_url_has_no_link(store):
    eng, d = make(store, LLM(GOOD))
    persist(store, "k1", ALERT, "raw")
    eng.process("k1", dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].link == ""
    assert "Open alert" not in d.sent[0].brief_md


def test_raw_fallback_headline_uses_display_name_and_clean_summary(store):
    eng, d = make(store, LLM(error=LLMError("boom", retryable=False)), public_url="https://n.example.com")
    raw = "[FIRING] web-1 / nginx — upstream timed out"
    persist(store, "k2", ALERT, raw)
    eng.process("k2", dict(ALERT), raw, deadline=Deadline(45.0, clock=Clock()))
    env = d.sent[0]
    assert env.marker is True
    assert "web-1/nginx" in env.headline
    assert env.summary == "upstream timed out"
    assert env.tier == "p0"
    assert env.brief_title == "❗ web-1 — nginx"
    assert env.brief_text.splitlines()[0] == "[enrichment unavailable]"
    assert env.brief_md.splitlines()[0] == "_enrichment unavailable_"
    short_code = store.get_short_code("k2")
    assert short_code is not None and len(short_code) == 6
    assert env.link == f"https://n.example.com/{short_code}"


def test_raw_fallback_without_alert_reads_store_metadata(store):
    eng, d = make(store, LLM(GOOD))
    raw = "[TRIGGERED] web-1 / nginx — upstream timed out"
    persist(store, "k3", ALERT, raw)
    assert eng._deliver_raw("k3", raw) == "raw"
    env = d.sent[0]
    assert env.tier == "p0" and env.source == "grafana"
    assert env.host == "web-1" and env.service == "nginx"
    assert "web-1/nginx" in env.headline
    assert env.summary == "upstream timed out"
    assert env.group == "web-1"


def test_raw_fallback_never_shows_dash_host(store):
    eng, d = make(store, LLM(GOOD))
    alert = {"host": "-", "service": "backup-job", "severity": "warning", "source": "generic"}
    store.persist("k4", "[ok] - / backup-job — failed", mode="enriched", source="generic",
                  severity="warning", host=None, service="backup-job")
    eng._deliver_raw("k4", "[ok] - / backup-job — failed", alert=alert)
    env = d.sent[0]
    assert " - " not in env.headline.replace("—", "")
    assert "backup-job" in env.headline


def test_raw_fallback_store_failure_never_blocks_delivery(store):
    eng, d = make(store, LLM(GOOD))

    def boom(key):
        raise RuntimeError("db gone")
    store.get_meta = boom
    assert eng._deliver_raw("nokey", "some raw line") == "raw"
    assert d.sent and d.sent[0].marker is True


def test_raw_fallback_uses_next_line_when_first_is_a_pure_echo(store):
    eng, d = make(store, LLM(GOOD))
    alert = {"host": "10.0.0.20", "service": "Check_MK Discovery", "severity": "warning",
             "source": "checkmk", "state": "WARN"}
    raw = ("10.0.0.20/Check_MK Discovery \u2014 \u2705 10.0.0.20/Check_MK Discovery\n"
           "Services vanished: 1")
    persist(store, "k9", alert, raw)
    eng._deliver_raw("k9", raw, alert=alert)
    env = d.sent[0]
    assert env.summary == "Services vanished: 1"
    assert env.brief_md.splitlines() == ["_enrichment unavailable_", "Services vanished: 1"]


# --- rule-role title (service is a rule name) ---

import json as _json


def _rule_alert(**kw):
    a = {"host": "-", "service": "app-errors", "service_role": "rule", "unit": "web_1",
         "state": "firing", "severity": "warning", "output": "errors seen", "source": "openobserve",
         "value": "count=3", "threshold": ">= 5", "category": "container", "tier": "p1m",
         "episode": "app-errors/syslog"}
    a.update(kw)
    return a


def _structured(conf):
    return _json.dumps({"issue": "Reindex job failed three times.", "likely_cause": "a full queue",
                        "correlation": None, "checks": ["inspect the queue"], "confidence": conf})


class _StructLLM(LLM):
    def enrich(self, messages, max_tokens=400, response_format=None, timeout=None):
        return self.text, {"prompt_tokens": 1, "completion_tokens": 1}


def _run_rule(store, conf, **kw):
    eng, d = make(store, _StructLLM(_structured(conf)))
    alert = _rule_alert(**kw)
    key = "openobserve:app-errors/syslog/1"
    persist(store, key, alert, "raw")
    assert eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock())) == "enriched"
    return d.sent[0]


def test_rule_title_clause_when_confident(store):
    env = _run_rule(store, 0.9)
    assert env.brief_title.startswith("\U0001f7e1 web_1 \u2014 Reindex job failed three times")
    assert len(env.brief_title) <= 42
    assert env.episode == "app-errors/syslog"


def test_rule_title_no_clause_when_unsure(store):
    env = _run_rule(store, 0.3)
    assert env.brief_title == "\U0001f7e1 web_1 \u2014 app-errors \u00d73"


def test_rule_title_uses_recovery_model_line(store):
    env = _run_rule(store, 0.9, severity="ok", state="resolved")
    assert env.brief_title == "\u2705 web_1 \u2014 Reindex job failed three times"


def test_raw_path_uses_rule_title_without_clause(store):
    eng, d = make(store, LLM(error=RuntimeError("down")))
    alert = _rule_alert()
    key = "openobserve:app-errors/syslog/2"
    persist(store, key, alert, "raw")
    assert eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock())) == "raw"
    assert d.sent[0].brief_title == "\U0001f7e1 web_1 \u2014 app-errors"
    assert d.sent[0].episode == "app-errors/syslog"


def test_non_rule_alert_title_uses_confident_clause(store):
    eng, d = make(store, _StructLLM(_structured(0.9)), brief_title_clause=True)
    key = "grafana:abc/firing/9"
    persist(store, key, ALERT, "raw")
    eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2757 web-1 \u2014 Reindex job failed three times"
    assert d.sent[0].episode == ""


def test_non_rule_alert_title_legacy_by_default(store):
    eng, d = make(store, _StructLLM(_structured(0.9)))
    key = "grafana:abc/firing/12"
    persist(store, key, ALERT, "raw")
    eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2757 web-1 \u2014 nginx"


def test_non_rule_alert_title_uses_seed_when_unsure(store):
    eng, d = make(store, _StructLLM(_structured(0.3)), brief_title_clause=True)
    key = "grafana:abc/firing/10"
    persist(store, key, ALERT, "raw")
    eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2757 web-1 \u2014 Upstream timed out"


def test_non_rule_alert_title_uses_recovery_clause_when_enabled(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    eng, d = make(store, _StructLLM(_structured(0.9)), brief_title_clause=True)
    key = "grafana:abc/resolved/11"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2705 web-1 \u2014 Reindex job failed three times"


def test_non_rule_alert_title_keeps_legacy_on_recovery_when_disabled(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    eng, d = make(store, _StructLLM(_structured(0.9)), brief_title_clause=False)
    key = "grafana:abc/resolved/12"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2705 web-1 \u2014 nginx"


def test_generic_problem_title_uses_model_summary_at_zero_confidence(store):
    eng, d = make(store, LLM(GOOD), brief_title_clause=True,
                  brief_title_min_confidence=0.0)
    key = "grafana:abc/firing/15"
    persist(store, key, ALERT, "raw")
    eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title.startswith(
        "\u2757 web-1 \u2014 Nginx on web-1 is timing out")
    assert len(d.sent[0].brief_title) <= 42


def test_generic_recovery_title_strips_resolved_preamble(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    reply = _json.dumps({
        "issue": "Resolved at 12:21; 4th airtime saturation in 48h.",
        "likely_cause": "", "checks": [], "confidence": 0.9,
    })
    eng, d = make(store, _StructLLM(reply), brief_title_clause=True,
                  brief_title_min_confidence=0.0)
    key = "grafana:abc/resolved/16"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2705 web-1 \u2014 4th airtime saturation in 48h"


def test_generic_recovery_title_uses_seed_when_issue_is_meta(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    reply = _json.dumps({
        "issue": "Resolved at 07:37 after timeout/worker-pool exhaustion.",
        "likely_cause": "", "checks": [], "confidence": 0.9,
    })
    eng, d = make(store, _StructLLM(reply), brief_title_clause=True,
                  brief_title_min_confidence=0.0)
    key = "grafana:abc/resolved/17"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title.startswith(
        "\u2705 web-1 \u2014 Recovered: Upstream timed out")
    assert len(d.sent[0].brief_title) <= 42


def test_brief_title_entity_off_uses_summary_only(store):
    eng, d = make(store, LLM(GOOD), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_title_entity=False)
    key = "grafana:abc/firing/18"
    persist(store, key, ALERT, "raw")
    eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title.startswith("\u2757 Nginx on web-1 is timing out")
    assert not d.sent[0].brief_title.startswith("\u2757 web-1")
    assert len(d.sent[0].brief_title) <= 42


def test_recovery_rejects_recurrence_only_summary(store):
    """`3rd occurrence in 48h` is the subtitle, not a recovery summary; the
    raw issue is the title context instead of repeating the subtitle."""
    alert = dict(ALERT, severity="ok", state="resolved")
    reply = _json.dumps({
        "issue": "3rd occurrence in 48h.",
        "likely_cause": "", "checks": [], "confidence": 0.9,
    })
    eng, d = make(store, _StructLLM(reply), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_detail="issue")
    key = "grafana:abc/resolved/19"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    title = d.sent[0].brief_title
    assert "occurrence" not in title
    assert title.startswith("\u2705 web-1 \u2014 Recovered: Upstream timed out")
    assert len(title) <= 42


def test_brief_title_word_and_char_caps_are_configurable(store):
    eng, d = make(store, LLM(GOOD), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_title_entity=False,
                  brief_title_max_chars=80, brief_title_max_words=5)
    key = "grafana:abc/firing/20"
    persist(store, key, ALERT, "raw")
    eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2757 Nginx on web-1 is timing\u2026"


def test_brief_title_strip_before_and_after(store):
    eng, d = make(store, LLM("[stream] " + GOOD), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_title_entity=False,
                  brief_title_strip_before="[stream]",
                  brief_title_strip_after=" upstream")
    key = "grafana:abc/firing/21"
    persist(store, key, ALERT, "raw")
    eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2757 Nginx on web-1 is timing out"


def test_generic_brief_detail_both_includes_raw_issue(store):
    eng, d = make(store, LLM(GOOD), brief_detail="both")
    key = "grafana:abc/firing/13"
    persist(store, key, ALERT, "raw")
    eng.process(key, dict(ALERT), "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_text.startswith("upstream timed out\n")
    assert "nginx on web-1 is timing out upstream." in d.sent[0].brief_text


def test_generic_recovery_title_uses_raw_issue_when_detail_both(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    eng, d = make(store, LLM(GOOD), brief_detail="both")
    key = "grafana:abc/resolved/14"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title.startswith(
        "\u2705 web-1 \u2014 Recovered: upstream timed out")


def test_generic_recovery_title_uses_seed_when_body_detail_off(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    eng, d = make(store, LLM("Resolved at 12:00."), brief_detail="off",
                  brief_title_clause=True)
    key = "grafana:abc/resolved/22"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title.startswith(
        "\u2705 web-1 \u2014 Recovered: Upstream timed out")
    assert d.sent[0].brief_text == "Resolved at 12:00."


def test_generic_recovery_meta_summary_uses_raw_issue(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    reply = _json.dumps({
        "issue": "Resolved after repeated firing, 6th occurrence in 48h.",
        "likely_cause": "", "checks": [], "confidence": 0.9,
    })
    eng, d = make(store, _StructLLM(reply), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_detail="off")
    key = "grafana:abc/resolved/23"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title.startswith(
        "\u2705 web-1 \u2014 Recovered: Upstream timed out")
    assert d.sent[0].brief_text == "Resolved."


def test_generic_recovery_comma_meta_uses_raw_issue(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    reply = _json.dumps({
        "issue": "Recovered, repeated ok state amid recurring nginx upstream timeouts.",
        "likely_cause": "", "checks": [], "confidence": 0.9,
    })
    eng, d = make(store, _StructLLM(reply), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_detail="off")
    key = "grafana:abc/resolved/24"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title.startswith(
        "\u2705 web-1 \u2014 Recovered: Upstream timed out")


def test_model_title_field_is_used_for_a_recovery(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    reply = _json.dumps({
        "title": "Nginx upstream timeout recovered",
        "issue": "Resolved after repeated firing, 6th occurrence in 48h.",
        "likely_cause": "", "checks": [], "confidence": 0.9,
    })
    eng, d = make(store, _StructLLM(reply), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_title_entity=False,
                  brief_detail="off")
    key = "grafana:abc/resolved/25"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2705 Nginx upstream timeout recovered"


def test_hallucinated_model_title_falls_back_to_the_seed(store):
    alert = dict(ALERT, severity="ok", state="resolved")
    reply = _json.dumps({
        "title": "Kubernetes cluster on fire",
        "issue": "Resolved after repeated firing, 6th occurrence in 48h.",
        "likely_cause": "", "checks": [], "confidence": 0.9,
    })
    eng, d = make(store, _StructLLM(reply), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_title_entity=False,
                  brief_detail="off")
    key = "grafana:abc/resolved/26"
    persist(store, key, alert, "raw")
    eng.process(key, alert, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2705 Recovered: Upstream timed out"


def test_recovery_reuses_the_problem_title(store):
    problem = dict(ALERT, episode="ep-1")
    reply = _json.dumps({
        "title": "Nginx upstream timeout",
        "issue": "nginx upstream timed out; worker pool exhausted.",
        "likely_cause": "worker pool exhaustion", "checks": [], "confidence": 0.9,
    })
    eng, d = make(store, _StructLLM(reply), brief_title_clause=True,
                  brief_title_min_confidence=0.0, brief_recovery_reuse=True)
    key = "grafana:abc/firing/30"
    persist(store, key, problem, "raw")
    eng.process(key, problem, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d.sent[0].brief_title == "\u2757 web-1 \u2014 Nginx upstream timeout"

    recovery = dict(ALERT, severity="ok", state="resolved", episode="ep-1")
    recovery_reply = _json.dumps({
        "title": "Recovered", "issue": "Resolved after repeated firing.",
        "likely_cause": "", "checks": [], "confidence": 0.9,
    })
    eng2, d2 = make(store, _StructLLM(recovery_reply), brief_title_clause=True,
                    brief_title_min_confidence=0.0, brief_recovery_reuse=True)
    key2 = "grafana:abc/resolved/31"
    persist(store, key2, recovery, "raw")
    eng2.process(key2, recovery, "raw", deadline=Deadline(45.0, clock=Clock()))
    assert d2.sent[0].brief_title == "\u2705 web-1 \u2014 Nginx upstream timeout"

