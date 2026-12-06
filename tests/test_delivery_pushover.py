"""Native Pushover adapter: emergency fields, receipt store, ack polling,
resolve cancellation, and the never-ring-twice posture."""
import json

from nuncio.delivery import Dispatch, Retrying
from nuncio.delivery.pushover import Pushover, _episode_tag


class Fake:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, fields, timeout):
        self.calls.append((method, url, dict(fields)))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def adapter(transport, **overrides):
    cfg = {
        "token": "tok", "user": "usr", "device": "", "sound": "siren",
        "retry": 60, "expire": 3600, "state_path": "",
    }
    cfg.update(overrides)
    return Pushover(cfg, transport=transport)


def ok(receipt=None):
    body = {"status": 1, "request": "r"}
    if receipt:
        body["receipt"] = receipt
    return (200, json.dumps(body))


KW = {"source": "grafana", "host": "photon", "service": "NodeDown",
      "state": "firing", "tier": "p0", "alert_id": "abc123",
      "link": "https://nuncio.example.com/abc"}


def test_unconfigured_returns_false_and_sends_nothing():
    t = Fake([])
    a = adapter(t, token="", user="")
    assert a.send("t", "b", "critical", **KW) is False
    assert t.calls == []


def test_p0_firing_is_emergency_and_stores_the_receipt():
    t = Fake([ok("rcpt-1")])
    a = adapter(t)
    assert a.send("photon \u2014 DOWN", "issue\nnext", "critical", **KW) is True
    method, url, fields = t.calls[0]
    assert method == "POST" and url.endswith("/1/messages.json")
    assert fields["priority"] == "2"
    assert fields["retry"] == "60" and fields["expire"] == "3600"
    assert fields["sound"] == "siren"
    assert fields["html"] == "1"
    assert fields["url"] == "https://nuncio.example.com/abc"
    assert fields["url_title"] == "Open alert"
    assert fields["tags"] == _episode_tag("grafana", "photon", "NodeDown")
    assert "issue<br>next" in fields["message"]
    assert a._receipts[fields["tags"]]["receipt"] == "rcpt-1"


def test_episode_tag_is_state_independent_and_alert_id_independent():
    assert (_episode_tag("grafana", "photon", "NodeDown", "a")
            == _episode_tag("grafana", "photon", "NodeDown", "b"))


def test_non_p0_firing_is_high_not_emergency():
    t = Fake([ok()])
    a = adapter(t)
    kw = dict(KW, tier="p1m")
    assert a.send("t", "b", "warning", **kw) is True
    fields = t.calls[0][2]
    assert fields["priority"] == "1"
    assert "retry" not in fields and "expire" not in fields
    assert a._receipts == {}


def test_resolve_cancels_the_stored_receipt_before_sending():
    t = Fake([ok("rcpt-1"), (200, '{"status":1}'), ok()])
    a = adapter(t)
    assert a.send("DOWN", "b", "critical", **KW) is True
    resolved = dict(KW, state="resolved")
    assert a.send("recovered", "b", "ok", **resolved) is True
    assert t.calls[1][0] == "POST"
    assert "/1/receipts/rcpt-1/cancel.json" in t.calls[1][1]
    assert t.calls[2][1].endswith("/1/messages.json")
    assert t.calls[2][2]["priority"] == "0"
    assert a._receipts == {}


def test_resolve_without_receipt_falls_back_to_cancel_by_tag():
    t = Fake([(200, '{"status":1}'), ok()])
    a = adapter(t)
    kw = dict(KW, state="resolved")
    assert a.send("recovered", "b", "ok", **kw) is True
    assert "/1/receipts/cancel_by_tag/" in t.calls[0][1]
    assert t.calls[1][1].endswith("/1/messages.json")


def test_refire_cancels_the_previous_receipt_without_tag_fallback():
    t = Fake([ok("r1"), (200, '{"status":1}'), ok("r2")])
    a = adapter(t)
    assert a.send("DOWN", "b", "critical", **KW) is True
    assert a.send("DOWN again", "b", "critical", **KW) is True
    assert "/1/receipts/r1/cancel.json" in t.calls[1][1]
    assert a._receipts[list(a._receipts)[0]]["receipt"] == "r2"


def test_maintain_polls_acknowledged_and_expired_receipts():
    seen = []
    t = Fake([(200, json.dumps({"status": 1, "acknowledged": 1})),
              (200, json.dumps({"status": 1, "expired": 1}))])
    a = adapter(t, on_ack=seen.append)
    a._receipts = {
        "nuncio-a": {"receipt": "r1", "created_at": 100, "checked_at": 0},
        "nuncio-b": {"receipt": "r2", "created_at": 100, "checked_at": 0},
    }
    a._clock = lambda: 110
    a.maintain()
    assert a._receipts == {}
    assert seen == ["acknowledged", "expired"]
    assert all(c[0] == "GET" and "/1/receipts/" in c[1] for c in t.calls)


def test_maintain_respects_the_five_second_floor_and_prunes_old_rows():
    t = Fake([(200, json.dumps({"status": 1, "acknowledged": 0, "expired": 0}))])
    a = adapter(t)
    a._receipts = {
        "nuncio-a": {"receipt": "r1", "created_at": 4900, "checked_at": 0},
        "nuncio-old": {"receipt": "r9", "created_at": 0, "checked_at": 0},
    }
    a._clock = lambda: 5000
    a.maintain()
    assert t.calls and "r1" in t.calls[0][1]
    assert "nuncio-old" not in a._receipts
    assert a._receipts["nuncio-a"]["checked_at"] == 5000
    # 4 s later: below the 5 s floor, no second poll.
    a._clock = lambda: 5004
    a.maintain()
    assert len(t.calls) == 1


def test_unparseable_2xx_is_treated_as_delivered_no_retry():
    a = adapter(Fake([(200, "not json")]))
    assert a.send("t", "b", "critical", **KW) is True
    assert a._receipts == {}


def test_http_error_is_a_failure():
    a = adapter(Fake([(500, "boom")]))
    assert a.send("t", "b", "critical", **KW) is False
    assert a._receipts == {}


def test_headers_are_single_line_and_html_is_escaped():
    t = Fake([ok()])
    a = adapter(t)
    assert a.send("evil\r\nBcc: x", "<b>hi</b>\nnext", "critical", **KW) is True
    fields = t.calls[0][2]
    assert "\r" not in fields["title"] and "\n" not in fields["title"]
    assert "&lt;b&gt;hi&lt;/b&gt;" in fields["message"]
    assert "<b>" not in fields["message"]


def test_state_path_persists_receipts_across_instances(tmp_path):
    path = str(tmp_path / "pushover-receipts.json")
    a = adapter(Fake([ok("rcpt-9")]), state_path=path)
    assert a.send("t", "b", "critical", **KW) is True
    b = adapter(Fake([]), state_path=path)
    assert list(b._receipts.values())[0]["receipt"] == "rcpt-9"


def test_resolve_removes_the_receipt_from_the_state_file(tmp_path):
    path = str(tmp_path / "pushover-receipts.json")
    t = Fake([ok("rcpt-1"), (200, '{"status":1}'), ok()])
    a = adapter(t, state_path=path)
    assert a.send("DOWN", "b", "critical", **KW) is True
    resolved = dict(KW, state="resolved")
    assert a.send("recovered", "b", "ok", **resolved) is True
    assert json.load(open(path)) == {}


def test_failed_cancel_is_retried_by_maintain():
    t = Fake([ok("r1"), (500, "boom"), ok(),
              (200, '{"status":1}')])
    a = adapter(t)
    assert a.send("DOWN", "b", "critical", **KW) is True
    resolved = dict(KW, state="resolved")
    assert a.send("recovered", "b", "ok", **resolved) is True
    tag = _episode_tag("grafana", "photon", "NodeDown")
    assert a._receipts[tag]["cancel"] is True
    a._clock = lambda: a._receipts[tag]["created_at"] + 10
    a.maintain()
    assert tag not in a._receipts
    assert "/1/receipts/r1/cancel.json" in t.calls[-1][1]


def test_retrying_and_dispatch_forward_maintain():
    calls = []

    class Sink:
        name = "sink"
        durable = True

        def send(self, *a, **k):
            return True

        def maintain(self):
            calls.append("maintained")

    d = Dispatch([("sink", Retrying(Sink(), retries=0), "full")])
    d.maintain()
    assert calls == ["maintained"]


def test_episode_tag_uses_source_and_episode_when_set():
    a = _episode_tag("openobserve", "web01", "app-errors", "", episode="app-errors/syslog")
    b = _episode_tag("openobserve", "-", "other", "x", episode="app-errors/syslog")
    assert a == b
    assert a != _episode_tag("openobserve", "web01", "app-errors", "")
    assert a != _episode_tag("grafana", "web01", "app-errors", "", episode="app-errors/syslog")


def test_episode_tag_without_episode_is_unchanged():
    assert _episode_tag("s", "h", "v", "f") == _episode_tag("s", "h", "v", "f", episode="")


def test_resolve_with_different_host_cancels_via_episode():
    t = Fake([ok("rcpt-9"), (200, '{"status":1}'), ok()])
    a = adapter(t)
    fire = dict(KW, source="openobserve", host="web01", service="app-errors",
                episode="app-errors/syslog")
    assert a.send("DOWN", "b", "critical", **fire) is True
    res = dict(fire, host="-", state="resolved")
    assert a.send("ok", "b", "ok", **res) is True
    assert "/1/receipts/rcpt-9/cancel.json" in t.calls[1][1]
    assert a._receipts == {}


def test_dispatch_passes_episode_to_adapters():
    from nuncio.envelope import Envelope
    seen = {}

    class A:
        def send(self, title, body, severity="unknown", **kw):
            seen.update(kw)
            return True
    d = Dispatch([("x", A(), "full")])
    d.send(Envelope(severity="critical", host="h", service="s", headline="h", summary="s",
                    detail="d", episode="ep/1"))
    assert seen.get("episode") == "ep/1"
