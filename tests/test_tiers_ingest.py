"""Routing-tier intake: source adapters, the `?tier=` ingest parameter,
precedence, validation, persistence, and the config keys that drive them."""
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from nuncio import config
from nuncio.server import App, Metrics, _handler_factory
from nuncio.sources import get as get_source
from nuncio.store import Store


class FakeEngine:
    mode = "enriched"

    def _deliver_raw(self, key, raw):
        return "raw"

    def process(self, *a, **k):
        return "enriched"

    def drain_raw(self):
        return 0


def make_app(tmp_path, **kw):
    store = Store(str(tmp_path / "t.db"))
    app = App(FakeEngine(), store, Metrics(), budget_s=30.0, concurrency=0, queue_max=10,
              clock=lambda: 1000.0, maint_interval=3600.0, **kw)
    return app, store


def queued_alert(app):
    return app.q.get_nowait()[3]


# --- source adapters ---

def test_generic_reads_payload_tier():
    pa = get_source("generic").parse({"host": "web-1", "message": "m", "tier": "P0"}, {})[0]
    assert pa.alert["tier"] == "P0"  # raw; normalized at ingest
    assert "tier" not in get_source("generic").parse({"host": "web-1", "message": "m"}, {})[0].alert


def test_grafana_and_alertmanager_read_per_alert_label():
    payload = {"alerts": [
        {"status": "firing", "labels": {"alertname": "A", "instance": "h1", "tier": "p0"}, "fingerprint": "1"},
        {"status": "firing", "labels": {"alertname": "B", "instance": "h2"}, "fingerprint": "2"},
    ]}
    for name in ("grafana", "alertmanager"):
        a, b = get_source(name).parse(payload, {})
        assert a.alert["tier"] == "p0"
        assert "tier" not in b.alert


def test_openobserve_reads_top_level_tier_field():
    pa = get_source("openobserve").parse({"alert_name": "x", "stream": "s", "tier": "p1"}, {})[0]
    assert pa.alert["tier"] == "p1"


def test_checkmk_never_reads_a_tier_from_the_payload():
    payload = {"NOTIFY_WHAT": "SERVICE", "NOTIFY_NOTIFICATIONTYPE": "PROBLEM", "NOTIFY_HOSTNAME": "h",
               "NOTIFY_SERVICEDESC": "s", "NOTIFY_SERVICESTATE": "CRIT", "NOTIFY_SERVICEOUTPUT": "o",
               "NOTIFY_SERVICEPROBLEMID": "1", "tier": "p0"}
    assert "tier" not in get_source("checkmk").parse(payload, {})[0].alert


# --- ingest ---

def test_url_tier_applies_and_is_persisted(tmp_path):
    app, store = make_app(tmp_path)
    assert app.ingest("generic", {"host": "web-1", "message": "m"}, default_tier="P1") == 200
    assert queued_alert(app)["tier"] == "p1"
    row = store.recent_rows(limit=1)[0]
    assert row["tier"] == "p1"
    assert store.get_tier(row["key"]) == "p1"
    store.close()


def test_payload_tier_wins_over_url_tier(tmp_path):
    app, store = make_app(tmp_path)
    app.ingest("generic", {"host": "web-1", "message": "m", "tier": "p0"}, default_tier="p2")
    assert queued_alert(app)["tier"] == "p0"
    store.close()


def test_invalid_payload_tier_is_missing_and_counted_then_url_applies(tmp_path):
    app, store = make_app(tmp_path)
    app.ingest("generic", {"host": "web-1", "message": "m", "tier": "BAD TIER!"}, default_tier="p2")
    assert queued_alert(app)["tier"] == "p2"
    assert app.metrics.tier_invalid == 1
    assert "nuncio_tier_invalid_total 1" in app.metrics.render()
    store.close()


def test_invalid_url_tier_is_missing_and_counted(tmp_path):
    app, store = make_app(tmp_path)
    app.ingest("generic", {"host": "web-1", "message": "m"}, default_tier="x" * 40)
    assert queued_alert(app)["tier"] == ""
    assert app.metrics.tier_invalid == 1
    assert store.recent_rows(limit=1)[0]["tier"] in (None, "")
    store.close()


def test_missing_tier_takes_configured_default(tmp_path):
    app, store = make_app(tmp_path, tier_default="p2")
    app.ingest("generic", {"host": "web-1", "message": "m"})
    assert queued_alert(app)["tier"] == "p2"
    store.close()


def test_recovery_tier_overrides_presentation_only(tmp_path):
    app, store = make_app(tmp_path, tier_recovery="digest")
    app.ingest("generic", {"host": "web-1", "message": "up again", "severity": "ok", "tier": "p0"})
    app.ingest("generic", {"host": "web-2", "message": "down", "severity": "critical", "tier": "p0"})
    alerts = (queued_alert(app), queued_alert(app))
    tiers = {a["host"]: a["tier"] for a in alerts}
    displays = {a["host"]: a.get("display_tier") for a in alerts}
    # The source tier still drives NUNCIO_TIER_CHANNELS (so a p0 recovery
    # reaches email + Pushover); only the presentation tier becomes `ok`.
    assert tiers == {"web-1": "p0", "web-2": "p0"}
    assert displays == {"web-1": "digest", "web-2": "p0"}
    store.close()


def test_no_tier_anywhere_leaves_tier_empty(tmp_path):
    app, store = make_app(tmp_path)
    app.ingest("generic", {"host": "web-1", "message": "m"})
    assert queued_alert(app)["tier"] == ""
    assert app.metrics.tier_invalid == 0
    store.close()


def test_store_migration_adds_tier_column_to_an_old_db(tmp_path):
    import sqlite3
    path = str(tmp_path / "old.db")
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE alerts (key TEXT PRIMARY KEY, payload TEXT NOT NULL, status TEXT NOT NULL, "
              "seq INTEGER, created_at REAL, bundle TEXT, delivery_mode TEXT, raw_first_fired INTEGER DEFAULT 0)")
    c.execute("INSERT INTO alerts (key, payload, status, seq, created_at) VALUES ('k','p','received',1,1.0)")
    c.commit()
    c.close()
    s = Store(path)
    assert s.get_tier("k") is None
    assert s.persist("k2", "p", tier="p0") is True
    assert s.get_tier("k2") == "p0"
    s.close()


def test_delivery_metric_series_render_with_labels():
    m = Metrics()
    m.record_delivery("apprise", "p0", True)
    m.record_delivery("apprise", "", False)
    text = m.render()
    assert 'nuncio_delivery_total{channel="apprise",tier="p0",outcome="ok"} 1' in text
    assert 'nuncio_delivery_total{channel="apprise",tier="",outcome="fail"} 1' in text
    assert "nuncio_tier_fallback_total 0" in text and "nuncio_tier_policy_empty_total 0" in text


# --- HTTP layer ---

def test_http_tier_query_param_reaches_ingest(tmp_path):
    app, store = make_app(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_factory(app))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}/ingest/generic?tier=P0",
            data=json.dumps({"host": "web-1", "message": "m"}).encode(), method="POST")
        assert urllib.request.urlopen(req).status == 200
        assert queued_alert(app)["tier"] == "p0"
    finally:
        server.shutdown()
        store.close()


# --- config ---

BASE = {"NUNCIO_LLM_URL": "http://llm.example.com:11434"}


def test_new_settings_default_off():
    s = config.load_settings(dict(BASE))
    assert s.NUNCIO_TIER_DEFAULT == "" and s.NUNCIO_TIER_RECOVERY == ""
    assert s.tier_channels is None and s.public_url == ""
    assert s.apprise_format == "" and s.apprise_tier_tag is False and s.apprise_template is False
    assert s.NUNCIO_CANARY_INTERVAL_S == 0


def test_tier_settings_parse_and_normalize():
    s = config.load_settings({**BASE, "NUNCIO_TIER_DEFAULT": "P2", "NUNCIO_TIER_RECOVERY": "digest",
                              "NUNCIO_PUBLIC_URL": "https://nuncio.example.com/",
                              "NUNCIO_TIER_CHANNELS": '{"P0": ["apprise", "stdout"], "*": ["stdout"]}',
                              "NUNCIO_APPRISE_FORMAT": "Markdown", "NUNCIO_APPRISE_TIER_TAG": "true",
                              "NUNCIO_APPRISE_TEMPLATE": "1", "NUNCIO_CANARY_INTERVAL_S": "3600"})
    assert s.NUNCIO_TIER_DEFAULT == "p2" and s.public_url == "https://nuncio.example.com"
    assert s.tier_channels == {"p0": ["apprise", "stdout"], "*": ["stdout"]}
    assert s.apprise_format == "markdown" and s.apprise_tier_tag and s.apprise_template
    assert s.NUNCIO_CANARY_INTERVAL_S == 3600


@pytest.mark.parametrize("env", [
    {"NUNCIO_TIER_DEFAULT": "Bad Tier"}, {"NUNCIO_TIER_RECOVERY": "-x"},
    {"NUNCIO_TIER_CHANNELS": "not json"}, {"NUNCIO_TIER_CHANNELS": '["a"]'},
    {"NUNCIO_TIER_CHANNELS": '{"p0": "apprise"}'}, {"NUNCIO_TIER_CHANNELS": '{"B@D": ["a"]}'},
    {"NUNCIO_APPRISE_FORMAT": "rtf"}, {"NUNCIO_PUBLIC_URL": "ftp://x"},
    {"NUNCIO_CANARY_INTERVAL_S": "-5"},
])
def test_invalid_tier_settings_are_config_errors(env):
    with pytest.raises(config.ConfigError):
        config.load_settings({**BASE, **env})


def test_build_delivery_wires_policy_and_apprise_options_and_metrics():
    s = config.load_settings({**BASE, "NUNCIO_DELIVERY": "apprise,stdout",
                              "NUNCIO_APPRISE_URL": "http://apprise:8000/notify/k?tag=alerts",
                              "NUNCIO_APPRISE_FORMAT": "markdown", "NUNCIO_APPRISE_TIER_TAG": "true",
                              "NUNCIO_APPRISE_FALLBACK_TAG": "catchall", "NUNCIO_APPRISE_TEMPLATE": "true",
                              "NUNCIO_TIER_CHANNELS": '{"p0": ["apprise"]}'})
    m = Metrics()
    d = config.build_delivery(s, metrics=m)
    assert d.tier_channels == {"p0": ["apprise"]}
    apprise = dict((n, a) for n, a, _v in d.channels)["apprise"]
    inner = apprise.adapter
    assert inner.format == "markdown" and inner.tier_tag and inner.template
    assert inner.fallback_tag == "catchall" and apprise.supports_markdown is True
    inner._on_fallback()
    assert m.tier_fallback == 1


def test_unconfigured_channel_in_policy_warns_at_build(caplog):
    s = config.load_settings({**BASE, "NUNCIO_DELIVERY": "stdout",
                              "NUNCIO_TIER_CHANNELS": '{"p0": ["pushover", "stdout"]}'})
    with caplog.at_level("WARNING", logger="nuncio.config"):
        config.build_delivery(s)
    assert any("pushover" in r.getMessage() for r in caplog.records)


def test_unset_policy_and_options_leave_dispatch_legacy():
    s = config.load_settings({**BASE, "NUNCIO_DELIVERY": "apprise",
                              "NUNCIO_APPRISE_URL": "http://apprise:8000/notify/k"})
    d = config.build_delivery(s)
    assert d.tier_channels is None
    inner = d.channels[0][1].adapter
    assert inner.format is None and not inner.tier_tag and not inner.template
    assert inner.supports_markdown is False


def test_build_app_threads_tier_settings(tmp_path):
    s = config.load_settings({**BASE, "NUNCIO_DATA_DIR": str(tmp_path), "NUNCIO_TIER_DEFAULT": "p2",
                              "NUNCIO_TIER_RECOVERY": "digest", "NUNCIO_PUBLIC_URL": "https://n.example.com"})
    app, _ = config.build_app(s)
    assert app.tier_default == "p2" and app.tier_recovery == "digest"
    assert app.engine.public_url == "https://n.example.com"
    assert app.engine.delivery._on_result is not None
    app.store.close()


def test_dashboard_alerts_json_and_detail_show_tier(tmp_path):
    from nuncio.web import dashboard
    app, store = make_app(tmp_path)
    app.ingest("generic", {"host": "web-1", "message": "m"}, default_tier="p0")
    rows = json.loads(dashboard.render_alerts_json(app))["alerts"]
    assert rows[0]["tier"] == "p0"
    html = dashboard.render_alert_detail_html(app, rows[0]["key"]).decode()
    assert "Tier" in html and "p0" in html
    store.close()


# --- digest / fan-out summaries inherit the folded alerts' tier ---

def _drain_alerts(app):
    out = []
    while True:
        try:
            out.append(app.q.get_nowait()[3])
        except Exception:
            return out


def test_digest_summary_inherits_the_folded_alerts_tier(tmp_path):
    store = Store(str(tmp_path / "dg.db"))
    now = [1000.0]
    app = App(FakeEngine(), store, Metrics(), budget_s=45.0, concurrency=0, queue_max=50,
              clock=lambda: 1000.0, wall_clock=lambda: now[0], maint_interval=3600.0,
              digest_window_s=600.0, tier_default="p2")
    try:
        for i in range(3):
            app.ingest("generic", {"host": "web-1", "service": f"s{i}", "message": "m",
                                   "severity": "info", "tier": "digest"})
        _drain_alerts(app)
        now[0] += 700.0
        app._sweep_digests()
        summary = [a for a in _drain_alerts(app) if "coalesced" in a["output"]]
        assert len(summary) == 1
        assert summary[0]["tier"] == "digest"
    finally:
        store.close()


def test_fanout_summary_inherits_the_folded_alerts_tier(tmp_path):
    store = Store(str(tmp_path / "fo.db"))
    now = [1000.0]
    app = App(FakeEngine(), store, Metrics(), budget_s=45.0, concurrency=0, queue_max=100,
              clock=lambda: 1000.0, wall_clock=lambda: now[0], maint_interval=3600.0,
              fanout_window_s=120.0, fanout_k=2)
    try:
        for i in range(5):
            app.ingest("grafana", {"alerts": [{
                "status": "firing", "fingerprint": f"fp{i}", "startsAt": "2026-10-18T10:52:53Z",
                "labels": {"alertname": "ContainerRestarts", "instance": f"web-{i}",
                           "severity": "warning", "tier": "p1"},
                "annotations": {"summary": "restarting"}}]})
        _drain_alerts(app)
        now[0] += 200.0
        app._sweep_fanouts()
        summary = [a for a in _drain_alerts(app) if " x5 " in a["output"]]
        assert len(summary) == 1
        assert summary[0]["tier"] == "p1"
    finally:
        store.close()
