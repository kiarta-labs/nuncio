"""Enrichment canary: probes the private-plane call without delivery or
persistence, honours the circuit breaker, yields to real traffic, and is
exported as metrics."""
from nuncio.canary import CANARY_ALERT, Canary
from nuncio.engine import Engine
from nuncio.llm import LLMError
from nuncio.server import App, Metrics
from nuncio.store import Store

import pytest


class LLM:
    def __init__(self, script):
        self.script, self.calls = list(script), 0
        self.model = "m"
        self._json_object_supported = None

    def enrich(self, messages, max_tokens=400, response_format=None, timeout=None):
        self.calls += 1
        step = self.script[min(self.calls, len(self.script)) - 1]
        if isinstance(step, BaseException):
            raise step
        return step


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


def make(store, script, **kw):
    llm, d, m = LLM(script), Delivery(), Metrics()
    e = Engine(store=store, llm=llm, delivery=d, budget_s=30.0, per_attempt_s=5.0, **kw)
    return e, llm, d, m


def test_ok_probe_records_success_time_and_llm_ms(store):
    e, llm, d, m = make(store, ["All fine.\nNothing to do."])
    c = Canary(e, m, 3600, wall_clock=lambda: 1_700_000_000.0)
    assert c.run_once() == "ok"
    assert m.canary == {"ok": 1, "fail": 0}
    assert m.canary_last_success == 1_700_000_000.0
    assert m.canary_last_llm_ms >= 0
    text = m.render()
    assert 'nuncio_canary_total{outcome="ok"} 1' in text
    assert 'nuncio_canary_total{outcome="fail"} 0' in text
    assert "nuncio_canary_last_success_unixtime 1700000000" in text
    assert "nuncio_canary_last_llm_ms " in text


def test_probe_never_delivers_or_persists(store):
    e, llm, d, m = make(store, ["ok text"])
    Canary(e, m, 3600).run_once()
    assert d.sent == []
    assert store.recent_rows(limit=10) == []


def test_llm_failure_counts_fail_and_keeps_last_success(store):
    e, llm, d, m = make(store, ["fine", LLMError("boom", retryable=False)])
    c = Canary(e, m, 3600, wall_clock=lambda: 42.0)
    assert c.run_once() == "ok"
    assert c.run_once() == "fail"
    assert m.canary == {"ok": 1, "fail": 1}
    assert m.canary_last_success == 42.0


def test_empty_response_counts_as_fail(store):
    e, llm, d, m = make(store, ["   "])
    assert Canary(e, m, 3600).run_once() == "fail"


def test_open_breaker_counts_fail_without_calling_the_endpoint(store):
    e, llm, d, m = make(store, ["x"], cb_fails=1, cb_window_s=300, cb_cooldown_s=600)
    e.breaker.record_failure()
    assert e.breaker.state == "open"
    assert Canary(e, m, 3600).run_once() == "fail"
    assert llm.calls == 0
    assert m.canary["fail"] == 1


def test_probe_is_skipped_while_the_queue_is_busy(store):
    e, llm, d, m = make(store, ["x"])
    c = Canary(e, m, 3600, busy=lambda: True)
    assert c.run_once() == "skip"
    assert llm.calls == 0 and m.canary == {"ok": 0, "fail": 0}


def test_canary_alert_is_synthetic_and_generic():
    assert CANARY_ALERT["synthetic"] is True and CANARY_ALERT["source"] == "canary"


def test_no_canary_series_when_disabled():
    assert "nuncio_canary" not in Metrics().render()


def test_app_starts_canary_thread_only_when_interval_set(tmp_path):
    store = Store(str(tmp_path / "b.db"))
    try:
        e = Engine(store=store, llm=LLM(["x"]), delivery=Delivery(), budget_s=30.0, per_attempt_s=5.0)
        off = App(e, store, Metrics(), budget_s=30.0, concurrency=0, queue_max=2,
                  clock=lambda: 0.0, maint_interval=3600.0)
        assert len(off._threads) == 1  # maintenance only
        m = Metrics()
        on = App(e, store, m, budget_s=30.0, concurrency=0, queue_max=2,
                 clock=lambda: 0.0, maint_interval=3600.0, canary_interval_s=3600.0)
        assert len(on._threads) == 2 and m.canary_enabled is True
    finally:
        store.close()


def test_third_consecutive_busy_tick_runs_anyway(store):
    e, llm, d, m = make(store, ["fine"])
    c = Canary(e, m, 3600, busy=lambda: True)
    assert [c.run_once() for _ in range(3)] == ["skip", "skip", "ok"]
    assert llm.calls == 1
    # the skip budget resets after a probe ran
    assert [c.run_once() for _ in range(3)] == ["skip", "skip", "ok"]


def test_skip_budget_resets_when_the_queue_clears(store):
    e, llm, d, m = make(store, ["fine"])
    busy = {"v": True}
    c = Canary(e, m, 3600, busy=lambda: busy["v"])
    assert c.run_once() == "skip"
    busy["v"] = False
    assert c.run_once() == "ok"
    busy["v"] = True
    assert [c.run_once() for _ in range(3)] == ["skip", "skip", "ok"]
