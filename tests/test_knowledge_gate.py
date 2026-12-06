"""Knowledge-plane garnish gating: evidence (category or keyword) and the
private plane's own confidence decide whether the generic call is spent."""
import json

import pytest

from nuncio.engine import Engine
from nuncio.router import Router
from nuncio.store import Store

TABLE = {"container": "generic guidance for a crashed container: check logs and restart policy"}
RAW = "web_1 / CRIT / something happened"


class Clock:
    def __call__(self):
        return 1000.0


class Delivery:
    def __init__(self):
        self.sent = []

    def send(self, envelope):
        self.sent.append(envelope)
        return True


class Know:
    def __init__(self):
        self.calls = []

    def enrich(self, messages, max_tokens=400, response_format=None, timeout=None):
        self.calls.append(messages)
        return "Common cause: X. Standard fix: Y.", {}


class LLM:
    model = "private-model"
    _json_object_supported = None

    def __init__(self, confidence=None):
        self.confidence = confidence
        self.calls = 0

    def enrich(self, messages, max_tokens=400, response_format=None, timeout=None):
        self.calls += 1
        body = {"issue": "The service stopped responding.", "likely_cause": "an exhausted pool",
                "correlation": None, "checks": ["inspect the pool"]}
        if self.confidence is not None:
            body["confidence"] = self.confidence
        return json.dumps(body), {"prompt_tokens": 1, "completion_tokens": 1}


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "a.db"))
    yield s


def engine(store, know, llm=None):
    router = Router(private_alias="p", knowledge_alias="k", classification_table=TABLE,
                    knowledge_enabled=True, knowledge_redundant_with_private=False)
    return Engine(store=store, llm=llm or LLM(), delivery=Delivery(), budget_s=45.0,
                  per_attempt_s=20.0, delivery_budget_s=3.0, clock=Clock(), router=router,
                  knowledge_llm=know, depth="low")


def garnish(eng, alert, confidence=None):
    from nuncio.deadline import Deadline
    return eng._garnish_with_knowledge(alert, "Issue line.", Deadline(45.0, clock=Clock()),
                                       "low", confidence=confidence)


def test_unevidenced_alert_makes_no_call(store):
    know = Know()
    out = garnish(engine(store, know), {"host": "web_1", "service": "web_1", "severity": "critical"})
    assert know.calls == [] and out == "Issue line."


def test_category_hint_is_evidence(store):
    know = Know()
    out = garnish(engine(store, know), {"category": "container", "severity": "critical"})
    assert len(know.calls) == 1 and "General guidance" in out


def test_keyword_is_evidence(store):
    know = Know()
    garnish(engine(store, know), {"output": "container exited", "severity": "critical"})
    assert len(know.calls) == 1


def test_high_confidence_skips(store):
    know = Know()
    garnish(engine(store, know), {"category": "container", "severity": "critical"}, confidence=0.8)
    assert know.calls == []


def test_boundary_confidence_skips(store):
    know = Know()
    garnish(engine(store, know), {"category": "container", "severity": "critical"}, confidence=0.5)
    assert know.calls == []


def test_low_confidence_calls(store):
    know = Know()
    garnish(engine(store, know), {"category": "container", "severity": "critical"}, confidence=0.3)
    assert len(know.calls) == 1


def test_missing_confidence_calls(store):
    know = Know()
    garnish(engine(store, know), {"category": "container", "severity": "critical"}, confidence=None)
    assert len(know.calls) == 1


def test_rule_role_service_alone_is_no_evidence(store):
    know = Know()
    garnish(engine(store, know), {"service": "example-rule", "service_role": "rule",
                                   "severity": "critical"})
    assert know.calls == []


@pytest.mark.parametrize("conf,calls", [(0.9, 0), (0.3, 1), (None, 1)])
def test_process_threads_confidence(store, conf, calls):
    know = Know()
    store.persist("k1", RAW)
    eng = engine(store, know, LLM(conf))
    alert = {"host": "host01", "service": "web_1", "severity": "critical",
             "category": "container", "output": "boom"}
    assert eng.process("k1", alert, RAW) == "enriched"
    assert len(know.calls) == calls


def test_route_knowledge_literal_still_present():
    import nuncio.engine as e
    with open(e.__file__, encoding="utf-8") as f:
        assert "route_knowledge(alert_class)" in f.read()
