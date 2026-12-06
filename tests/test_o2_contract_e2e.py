"""End to end: OpenObserve payloads through a real HTTP handler, App, Engine
and Store into a capturing delivery."""
import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from nuncio.deadline import Deadline
from nuncio.delivery.pushover import _episode_tag
from nuncio.engine import Engine
from nuncio.server import App, Metrics, _handler_factory
from nuncio.store import Store

TOKEN = "t0ken-for-tests"


class LLM:
    model = "m"
    _json_object_supported = None

    reply = None

    def enrich(self, *a, **k):
        if self.reply is None:
            raise AssertionError("no LLM call expected in bypass mode")
        return self.reply


class Capture:
    def __init__(self):
        self.sent = []

    def send(self, envelope):
        self.sent.append(envelope)
        return True


@pytest.fixture
def stack(tmp_path):
    now = [100_000.0]
    clock = lambda: now[0]  # noqa: E731
    store = Store(str(tmp_path / "e2e.db"), clock=clock)
    cap = Capture()
    engine = Engine(store=store, llm=LLM(), delivery=cap, mode="bypass",
                    budget_s=45.0, per_attempt_s=20.0, delivery_budget_s=3.0,
                    clock=clock, wall_clock=clock)
    app = App(engine, store, Metrics(), budget_s=45.0, concurrency=0, queue_max=32,
              clock=clock, wall_clock=clock, maint_interval=3600.0, token=TOKEN)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _handler_factory(app))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield app, engine, store, cap, now, srv.server_address[1]
    srv.shutdown()
    store.close()


def post(port, body, path="/ingest/openobserve"):
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.putrequest("POST", path)
    conn.putheader("Content-Length", str(len(body)))
    conn.putheader("X-Auth-Token", TOKEN)
    conn.endheaders()
    conn.send(body)
    resp = conn.getresponse()
    resp.read()
    conn.close()
    return resp.status


def drain(app, engine):
    """Process every queued item exactly as the worker would."""
    n = 0
    while not app.q.empty():
        (_p, _s, key, alert, raw, raw_full, deadline, mode, depth, trusted,
         provider) = app.q.get_nowait()
        engine.process(key, alert, raw, deadline=deadline, mode=mode, depth=depth,
                       trusted=trusted, raw_full=raw_full, provider_at_ingest=provider)
        n += 1
    return n


def o2(**over):
    body = {"alert_name": "example-rule", "stream": "app-errors", "status": "firing",
            "severity": "critical", "tier": "p1", "start_time": "1765000000000000",
            "message": "Reindex job failed", "condition": ">= 10", "count": "3",
            "unit": "web_1", "host": "host01"}
    body.update(over)
    return body


def test_firing_then_resolved_delivers_both_and_the_recovery_is_ok(stack):
    app, engine, store, cap, now, port = stack
    assert post(port, o2()) == 200
    now[0] += 120
    assert post(port, o2(status="resolved", severity="critical")) == 200
    assert drain(app, engine) == 2
    assert len(cap.sent) == 2
    first, second = cap.sent
    assert first.severity == "critical"
    assert second.severity == "ok"
    assert second.brief_title.startswith("✅")


def test_unescaped_quote_body_is_delivered_once_as_unparseable(stack):
    app, engine, store, cap, now, port = stack
    body = (b'{"alert_name":"example-rule","stream":"app-errors","status":"firing",'
            b'"severity":"critical","tier":"p1m","message":"he said "boom" loudly"}')
    assert post(port, body) == 200
    assert drain(app, engine) == 1
    assert len(cap.sent) == 1
    env = cap.sent[0]
    assert "[UNPARSEABLE]" in env.detail
    assert env.tier == "p1m"


def test_rows_are_visible_in_the_delivered_detail(stack):
    app, engine, store, cap, now, port = stack
    assert post(port, o2(rows=["row-one alpha", "row-two beta"])) == 200
    drain(app, engine)
    detail = cap.sent[0].detail
    assert "row-one alpha" in detail and "row-two beta" in detail


def test_title_shows_observed_count_not_the_threshold(stack):
    app, engine, store, cap, now, port = stack
    engine.mode = "enriched"
    engine.llm.reply = (
        "Reindex jobs are failing.\nLikely caused by a stalled worker.\nNext: restart the worker.")
    assert post(port, o2(condition=">= 10", count="3")) == 200
    drain(app, engine)
    title = cap.sent[0].brief_title
    assert "×3" in title
    assert "10" not in title


def test_recovery_without_host_keeps_the_pushover_episode_tag(stack):
    app, engine, store, cap, now, port = stack
    assert post(port, o2(host="host01")) == 200
    now[0] += 120
    resolved = o2(status="resolved")
    del resolved["host"]
    assert post(port, resolved) == 200
    drain(app, engine)
    f, r = cap.sent
    assert f.episode and f.episode == r.episode

    def tag(env):
        return _episode_tag(env.source, env.host, env.service, env.alert_id, episode=env.episode)
    assert tag(f) == tag(r)


def test_maintenance_path_raw_delivery_carries_the_episode(stack):
    app, engine, store, cap, now, port = stack
    assert post(port, o2()) == 200
    key = store.recent_rows(limit=1)[0]["key"]
    raw = store.get_payload(key)
    # No live alert dict: the drain/maintenance path reads store metadata.
    engine._deliver_raw(key, raw)
    assert cap.sent[-1].episode == "example-rule/app-errors"
