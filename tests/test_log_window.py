"""N7: the log window is anchored to the alert's own start time."""
from datetime import datetime, timedelta, timezone

from nuncio.collectors import alert_window_s, collect_kernel, collect_recent_logs

NOW = 1_800_000_000.0


def _us(ago_s):
    return str(int((NOW - ago_s) * 1_000_000))


def _iso(ago_s, tz=timezone.utc, z=False):
    dt = datetime.fromtimestamp(NOW - ago_s, tz)
    s = dt.isoformat()
    if z:
        s = s.replace("+00:00", "Z")
    return s


def test_epoch_micros_30_min_ago_adds_pad():
    assert alert_window_s({"timestamp": _us(1800)}, NOW) == 1920


def test_epoch_millis_and_seconds_and_nanos():
    assert alert_window_s({"timestamp": str(int((NOW - 1800) * 1000))}, NOW) == 1920
    assert alert_window_s({"timestamp": str(int(NOW - 1800))}, NOW) == 1920
    assert alert_window_s({"timestamp": str(int((NOW - 1800) * 1e9))}, NOW) == 1920


def test_naive_iso_gets_default_window():
    naive = datetime.fromtimestamp(NOW - 600, timezone.utc).replace(tzinfo=None).isoformat()
    assert alert_window_s({"timestamp": naive}, NOW) == 900
    # a CheckMK style timestamp is naive too
    assert alert_window_s({"timestamp": "2026-12-07 10:00:00"}, NOW) == 900


def test_iso_with_z_and_offset():
    assert alert_window_s({"timestamp": _iso(1800, z=True)}, NOW) == 1920
    tz = timezone(timedelta(hours=2))
    assert alert_window_s({"timestamp": _iso(1800, tz=tz)}, NOW) == 1920


def test_fractional_seconds_iso():
    base = datetime.fromtimestamp(NOW - 1800, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    assert alert_window_s({"timestamp": base + ".250000Z"}, NOW) in (1919, 1920)
    assert alert_window_s({"timestamp": base + ".123456789+00:00"}, NOW) in (1919, 1920)


def test_cap_at_two_hours():
    assert alert_window_s({"timestamp": _us(5 * 3600)}, NOW) == 7200


def test_recent_alert_keeps_floor():
    assert alert_window_s({"timestamp": _us(60)}, NOW) == 900


def test_future_start_gets_default():
    assert alert_window_s({"timestamp": _us(-3600)}, NOW) == 900


def test_garbage_and_missing_get_default():
    for ts in ("nope", "", None, 12345, "12", "99999999999999999999999", {"a": 1}):
        assert alert_window_s({"timestamp": ts}, NOW) == 900
    assert alert_window_s({}, NOW) == 900
    assert alert_window_s(None, NOW) == 900
    assert alert_window_s({"timestamp": _us(1800)}, "bad") == 900


def test_end_before_start_is_ignored():
    a = {"timestamp": _us(1800), "end_time": _us(3600)}
    assert alert_window_s(a, NOW) == 1920


def test_custom_bounds():
    assert alert_window_s({"timestamp": _us(1800)}, NOW, default_s=600, max_s=1000, pad_s=0) == 1000


def test_recent_logs_header_reflects_window():
    seen = {}

    def q(host, unit, w):
        seen["w"] = w
        return ["line"]

    out = collect_recent_logs(q, {"host": "h1", "service": "svc", "timestamp": _us(1800)}, now=NOW)
    assert seen["w"] == 1920
    assert "last 32m" in out


def test_kernel_header_reflects_window():
    seen = {}

    def q(host, unit, w):
        seen["w"] = w
        return ["k"]

    out = collect_kernel(q, {"host": "h1", "timestamp": _us(1800)}, now=NOW)
    assert seen["w"] == 1920 and "last 32m" in out


def test_now_none_is_unchanged():
    seen = {}

    def q(host, unit, w):
        seen["w"] = w
        return ["line"]

    out = collect_recent_logs(q, {"host": "h1", "service": "svc", "timestamp": _us(1800)})
    assert seen["w"] == 900 and "last 15m" in out
    out = collect_recent_logs(q, {"host": "h1", "service": "svc", "timestamp": _us(1800)}, window_s=300, now=None)
    assert seen["w"] == 300


def test_explicit_window_only_widens():
    seen = {}

    def q(host, unit, w):
        seen["w"] = w
        return ["line"]

    collect_recent_logs(q, {"host": "h", "service": "s", "timestamp": _us(60)}, window_s=3000, now=NOW)
    assert seen["w"] == 3000
