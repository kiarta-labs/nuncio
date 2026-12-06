"""A body no adapter can shape is delivered as a raw alert, never refused.

Covers the decode ladder (`ingest_fallback.lenient_loads`), the pure builder
(`malformed_parsed_alert`) and the HTTP / `App` wiring: status codes, metrics,
keys, salvage, redaction at rest and the bypass processing mode.
"""
import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from nuncio import ingest_fallback, sources as sources_mod
from nuncio.server import App, Metrics, _handler_factory
from nuncio.store import Store

TOKEN = "t0ken-for-tests"


class FakeEngine:
    mode = "enriched"

    def _deliver_raw(self, key, raw):
        return "raw"

    def process(self, *a, **k):
        return "enriched"

    def drain_raw(self):
        return 0


def _build(tmp_path, token=None):
    now = [60_000.0]
    clock = lambda: now[0]  # noqa: E731
    store = Store(str(tmp_path / "m.db"), clock=clock)
    eng = FakeEngine()
    app = App(eng, store, Metrics(), budget_s=45.0, concurrency=0, queue_max=16,
              clock=lambda: 500.0, wall_clock=clock, maint_interval=3600.0, token=token)
    return app, store, now


@pytest.fixture
def env(tmp_path):
    app, store, now = _build(tmp_path)
    yield app, store, now
    store.close()


@pytest.fixture
def server(tmp_path):
    app, store, now = _build(tmp_path, token=TOKEN)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _handler_factory(app))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield app, store, now, srv.server_address[1]
    srv.shutdown()
    store.close()


def post(port, path, body, token=TOKEN, length=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Content-Length": str(len(body) if length is None else length)}
    if token:
        headers["X-Auth-Token"] = token
    conn.putrequest("POST", path)
    for k, v in headers.items():
        conn.putheader(k, v)
    conn.endheaders()
    if body:
        conn.send(body)
    resp = conn.getresponse()
    status = resp.status
    resp.read()
    conn.close()
    return status


def keys(store):
    return [r[0] for r in store._conn.execute("SELECT key FROM alerts ORDER BY seq").fetchall()]


def row_payload(store, key):
    return store.get_payload(key)


# --- the decode ladder -------------------------------------------------------

def test_lenient_loads_strict_success():
    assert ingest_fallback.lenient_loads(b'{"a": 1}') == ({"a": 1}, False)


def test_lenient_loads_accepts_a_byte_order_mark():
    assert ingest_fallback.lenient_loads(b'\xef\xbb\xbf{"a": 1}') == ({"a": 1}, False)


def test_lenient_loads_raw_control_characters_are_lenient():
    assert ingest_fallback.lenient_loads(b'{"a": "x\ny\tz"}') == ({"a": "x\ny\tz"}, True)


def test_lenient_loads_invalid_json_and_invalid_utf8_fail():
    assert ingest_fallback.lenient_loads(b'{"a": "b" "c"}') == (None, False)
    assert ingest_fallback.lenient_loads(b'{"a": "\xff\xfe"}') == (None, False)


# --- HTTP behaviour ------------------------------------------------------------

def test_invalid_json_is_accepted_and_stored_as_a_malformed_row(server):
    app, store, _now, port = server
    assert post(port, "/ingest/generic", b"not valid json{{{") == 200
    ks = keys(store)
    assert len(ks) == 1 and ks[0].startswith("generic:malformed/")
    assert app.metrics.ingest_malformed[("generic", "json")] == 1
    assert 'nuncio_ingest_malformed_total{source="generic",reason="json"} 1' in app.metrics.render()


def test_o2_body_with_an_unescaped_quote_is_salvaged(server):
    app, store, _now, port = server
    body = (b'{"alert_name":"example-rule","stream":"app-errors","status":"firing",'
            b'"severity":"critical","tier":"p1m","message":"he said "boom" loudly"}')
    assert post(port, "/ingest/openobserve", body) == 200
    (key,) = keys(store)
    assert key.startswith("openobserve:malformed/")
    assert "[UNPARSEABLE] openobserve" in row_payload(store, key)
    alert = app.q.get_nowait()[3]
    assert alert["service"] == "example-rule"
    assert alert["tier"] == "p1m"
    assert alert["severity"] == "critical"
    assert alert["episode"] == "example-rule/app-errors"


def test_raw_newline_and_tab_in_a_string_is_ingested_normally(server):
    app, store, _now, port = server
    body = (b'{"alert_name":"example-rule","stream":"app-errors","start_time":"2026-12-01T00:00:00Z",'
            b'"severity":"warning","message":"line1\nline2\tx"}')
    assert post(port, "/ingest/openobserve", body) == 200
    (key,) = keys(store)
    assert key.startswith("openobserve:example-rule/app-errors")
    assert "malformed" not in key
    assert app.metrics.ingest_lenient == 1
    assert app.metrics.ingest_malformed == {}


def test_invalid_utf8_gives_a_malformed_row(server):
    _app, store, _now, port = server
    assert post(port, "/ingest/generic", b'{"message": "\xff\xfe"}') == 200
    assert keys(store)[0].startswith("generic:malformed/")


def test_wrong_or_missing_token_is_401_and_stores_nothing(server):
    _app, store, _now, port = server
    assert post(port, "/ingest/generic", b"junk{", token="wrong") == 401
    assert post(port, "/ingest/generic", b"junk{", token=None) == 401
    assert keys(store) == []


def test_unknown_source_is_404_and_stores_nothing(server):
    app, store, _now, port = server
    assert post(port, "/ingest/nosuch", b"junk{") == 404
    assert keys(store) == []
    assert app.metrics.ingest_malformed == {}


def test_empty_oversize_and_short_bodies_stay_400(server):
    _app, store, _now, port = server
    assert post(port, "/ingest/generic", b"") == 400
    assert post(port, "/ingest/generic", b"", length=1_000_001) == 400
    assert keys(store) == []


def test_unslugged_ingest_uses_the_payload_source_then_the_default(server):
    app, store, _now, port = server
    assert post(port, "/ingest", b'{"source": "nosuch", "x": 1}') == 404
    assert post(port, "/ingest", b"junk{") == 200  # default source
    assert keys(store)[0].startswith(f"{app.default_source}:malformed/")


def test_a_non_string_payload_source_is_404(server):
    _app, store, _now, port = server
    assert post(port, "/ingest", b'{"source": ["generic"], "x": 1}') == 404
    assert keys(store) == []


def test_same_junk_within_an_hour_is_one_row_next_hour_two(server):
    app, store, now, port = server
    now[0] = 7200.0  # an hour boundary, so +61 s stays in the same bucket
    assert post(port, "/ingest/generic", b"junk{") == 200
    assert post(port, "/ingest/generic", b"junk{") == 200
    assert len(keys(store)) == 1 and app.metrics.duplicates == 1
    now[0] += 61
    assert post(port, "/ingest/generic", b"junk{") == 200
    assert len(keys(store)) == 1 and app.metrics.duplicates == 2
    now[0] += 3600
    assert post(port, "/ingest/generic", b"junk{") == 200
    assert len(keys(store)) == 2


# --- App-level behaviour -------------------------------------------------------

def test_not_object_and_adapter_failure_are_delivered_raw(env, monkeypatch):
    app, store, _now = env
    assert app.ingest("checkmk", [1, 2, 3]) == 200
    assert app.metrics.ingest_malformed[("checkmk", "not_object")] == 1
    assert "not a JSON object" in row_payload(store, keys(store)[0])

    class Boom:
        def parse(self, payload, headers):
            raise ValueError("bad shape")

    monkeypatch.setattr(sources_mod, "get", lambda name: Boom())
    assert app.ingest("generic", {"a": 1}) == 200
    assert app.metrics.failures.get("parse") == 1
    assert app.metrics.ingest_malformed[("generic", "adapter")] == 1
    assert "rejected by the generic adapter" in row_payload(store, keys(store)[-1])


def test_persist_failure_is_500(env, monkeypatch):
    app, _store, _now = env
    monkeypatch.setattr(app.store, "persist",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    assert app.ingest("checkmk", [1]) == 500


def test_queue_processing_mode_is_bypass(env):
    app, _store, _now = env
    assert app.ingest("checkmk", [1, 2]) == 200
    item = app.q.get_nowait()
    assert item[7] == "bypass"


def test_a_secret_in_the_junk_body_is_redacted_at_rest(env):
    app, store, _now = env
    secret = "AKIAABCDEFGHIJKLMNOP"
    assert app.ingest_malformed("generic", f"oops {{ password=hunter2hunter2 key {secret}", "json") == 200
    stored = row_payload(store, keys(store)[0])
    assert secret not in stored and "hunter2hunter2" not in stored


def test_ingest_without_a_registered_source_is_404(env):
    app, store, _now = env
    assert app.ingest_malformed("nosuch", "junk", "json") == 404
    assert keys(store) == []


# --- the pure builder ------------------------------------------------------------

def build(body, source="generic", reason="json", now=120.0):
    return ingest_fallback.malformed_parsed_alert(source, body, reason, now)


def test_a_salvaged_placeholder_is_discarded():
    pa = build('{"alert_name":"{alert_name}", "x" "y"}')
    assert pa.alert["service"] == "unparseable payload"


def test_salvaged_resolved_status_gives_ok():
    pa = build('{"alert_name":"r","status":"resolved","severity":"critical" oops}')
    assert pa.alert["severity"] == "ok"


def test_no_salvage_gives_unknown_severity_and_dash_host():
    pa = build("totally not json")
    assert pa.alert["severity"] == "unknown" and pa.alert["host"] == "-"
    assert pa.identity == ""
    assert pa.raw_text.startswith("[UNPARSEABLE] generic payload (invalid JSON) — delivered verbatim\n")


def test_excerpt_is_capped_and_controls_removed():
    pa = build("a\x07b" + "x" * 5000)
    assert "\x07" not in pa.raw_text
    assert pa.raw_text.endswith(f"…[truncated, {len('ab' + 'x' * 5000)} chars]")
    assert len(pa.alert["output"]) < 4100


def test_salvage_priority_follows_key_order_not_body_position():
    pa = build('{"title":"later-key","alert_name":"first-key" broken')
    assert pa.alert["service"] == "first-key"


def test_salvaged_values_lose_control_and_bidi_characters():
    pa = build('{"host":"web\\u202e01" broken}'.replace("\\u202e", "\u202e"))
    assert pa.alert["host"] == "web01"


def test_salvage_reads_only_the_first_64_kb():
    pa = build("x" * 70000 + '{"alert_name":"late"')
    assert pa.alert["service"] == "unparseable payload"


def test_identity_only_for_openobserve_with_rule_and_stream():
    body = '{"alert_name":"r1","stream_name":"s1" broken'
    assert build(body, source="openobserve").identity == "r1/s1"
    assert build(body, source="generic").identity == ""
    assert build('{"alert_name":"r1" broken', source="openobserve").identity == ""


def test_key_is_content_and_hour_addressed():
    a, b = build("junk", now=3599.0), build("junk", now=3600.0)
    assert a.key != b.key and a.key.startswith("generic:malformed/")
    assert build("junk", now=3599.0).key == a.key
    assert build("junk", now=120.0).key == build("junk", now=3000.0).key
