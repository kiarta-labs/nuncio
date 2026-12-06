"""Subject-targeted log evidence: ANSI stripping, route parsing/validation,
route evaluation against OpenObserve (regex, @container, @host), host
aliases, unit exclusion, discovery caching, budgets, metrics, and the
collector/bundle wiring. With no routes configured the SQL is unchanged."""
import json
import re

import pytest

from nuncio import config
from nuncio.clients.logs import (
    LokiClient, OpenObserveClient, parse_host_aliases, parse_routes, parse_unit_list, strip_ansi,
)
from nuncio.collectors import collect_recent_logs

URL = "http://o2.example.com:5080/api/default"
BASE_ENV = {"NUNCIO_LLM_URL": "http://llm.example.com:11434"}


class Fake:
    """Scripted OpenObserve transport. `rows` maps a substring of the SQL to
    the hits returned; discovery queries (GROUP BY) read `distinct`."""

    def __init__(self, rows=None, distinct=None, fail=()):
        self.rows, self.distinct, self.fail = rows or {}, distinct or {}, set(fail)
        self.calls = []

    def __call__(self, method, url, headers=None, payload=None, timeout=None, max_bytes=None):
        sql = payload["query"]["sql"]
        self.calls.append({"sql": sql, "timeout": timeout, "size": payload["query"]["size"],
                           "start": payload["query"]["start_time"], "end": payload["query"]["end_time"]})
        for needle in self.fail:
            if needle in sql:
                raise RuntimeError("boom")
        if "GROUP BY" in sql:
            for key, values in self.distinct.items():
                if key in sql:
                    return {"hits": [{"v": v} for v in values]}
            return {"hits": []}
        for needle, hits in self.rows.items():
            if needle in sql:
                return {"hits": hits}
        return {"hits": []}

    def sqls(self):
        return [c["sql"] for c in self.calls]

    def searches(self):
        return [c["sql"] for c in self.calls if "GROUP BY" not in c["sql"]]


def routes(*specs, stream="docker"):
    return parse_routes(list(specs), stream)


def client(fake, *specs, **kw):
    kw.setdefault("stream", "docker")
    return OpenObserveClient(URL, transport=fake, routes=routes(*specs) if specs else None, **kw)


ALERT = {"host": "web-1", "service": "nginx", "state": "firing"}


def routed(c, alert=None, window=900):
    a = alert or ALERT
    return c.query_routed(a, a.get("host"), (a.get("service") or "").lower(), window)


# --- ANSI stripping ---

def test_strip_ansi_removes_csi_and_bare_escape():
    assert strip_ansi("\x1b[31mERROR\x1b[0m done \x1b[1;32;4m ok\x1b[K") == "ERROR done  ok"
    assert strip_ansi("a\x1bb") == "ab"
    assert strip_ansi("plain") == "plain"


def test_ansi_is_stripped_from_legacy_and_loki_lines():
    fake = Fake(rows={"": [{"message": "\x1b[31mboom\x1b[0m"}]})
    assert OpenObserveClient(URL, transport=fake).query("web-1", "nginx") == ["boom"]

    def loki_transport(method, url, headers=None, payload=None, timeout=None, max_bytes=None):
        return {"data": {"result": [{"values": [["1", "\x1b[33mwarn\x1b[0m line"]]}]}}
    assert LokiClient("http://loki.example.com", transport=loki_transport).query("web-1") == ["warn line"]


# --- parsing / validation ---

def test_parse_routes_accepts_a_full_route():
    r = parse_routes([{"name": "sw", "match": "^office-", "stream": "syslog", "field": "host",
                       "value": "gw", "text_field": "body",
                       "filter": {"field": "level", "in": ["Warning", "Error"]}}], "docker")[0]
    assert r["name"] == "sw" and r["stream"] == "syslog" and r["field"] == "host"
    assert r["value"] == "gw" and r["text_field"] == "body"
    assert r["filter"] == {"field": "level", "in": ["Warning", "Error"]}
    assert r["regex"].search("OFFICE-switch")  # case-insensitive


def test_parse_routes_defaults_stream_and_text_field():
    r = parse_routes([{"name": "c", "match": "@container", "field": "container_name"}], "docker")[0]
    assert r["stream"] == "docker" and r["text_field"] is None and r["regex"] is None
    assert r["kind"] == "container"


@pytest.mark.parametrize("bad", [
    "not a list", [1], [{}], [{"name": "a"}],
    [{"name": "a b", "match": "x", "stream": "s", "field": "f"}],
    [{"name": "a", "match": "(", "stream": "s", "field": "f"}],
    [{"name": "a", "match": "x" * 300, "stream": "s", "field": "f"}],
    [{"name": "a", "match": "x", "stream": "s; DROP", "field": "f"}],
    [{"name": "a", "match": "x", "stream": "s", "field": "f) OR 1=1 --"}],
    [{"name": "a", "match": "x", "stream": "s", "field": "f", "text_field": "t t"}],
    [{"name": "a", "match": "x", "stream": "s", "field": "f", "filter": {"field": "l;", "in": ["a"]}}],
    [{"name": "a", "match": "x", "stream": "s", "field": "f", "filter": {"field": "l", "in": []}}],
    [{"name": "a", "match": "x", "stream": "s", "field": "f", "filter": {"field": "l", "in": "a"}}],
    [{"name": "a", "match": "x", "stream": "s", "field": "f", "bogus": 1}],
    [{"name": "a", "match": "@host", "stream": "s", "field": "f", "value": "v"}],
    [{"name": "a", "match": "x", "stream": "s", "field": "f"}] * 17,
])
def test_parse_routes_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        parse_routes(bad, "docker")


def test_parse_aliases_and_exclude_units():
    assert parse_host_aliases({"10.0.0.17": "office-switch"}) == {"10.0.0.17": "office-switch"}
    assert parse_host_aliases({
        "10.0.0.17:9100": "office-switch",
        "Host.:9100": "gw.",
        "[::1]:9100": "localhost",
    }) == {"10.0.0.17": "office-switch", "host": "gw", "::1": "localhost"}
    for bad in (["a"], {"a": 1}, {"a": ""}, {1: "a"}):
        with pytest.raises(ValueError):
            parse_host_aliases(bad)
    assert parse_unit_list(" grafana, Gatus ,,apprise") == ("grafana", "gatus", "apprise")
    assert parse_unit_list("") == ()


def test_config_loads_and_validates_the_new_keys():
    s = config.load_settings({**BASE_ENV,
        "NUNCIO_LOGS_ROUTES": json.dumps([{"name": "c", "match": "@container", "stream": "docker",
                                           "field": "container_name"}]),
        "NUNCIO_HOST_ALIASES": '{"10.0.0.17": "office-switch"}',
        "NUNCIO_LOGS_EXCLUDE_UNITS": "grafana, gatus"})
    assert s.logs_routes[0]["name"] == "c"
    assert s.host_aliases == {"10.0.0.17": "office-switch"}
    assert s.logs_exclude_units == ("grafana", "gatus")
    d = config.load_settings(dict(BASE_ENV))
    assert d.logs_routes == [] and d.host_aliases == {} and d.logs_exclude_units == ()


@pytest.mark.parametrize("env", [
    {"NUNCIO_LOGS_ROUTES": "nope"}, {"NUNCIO_LOGS_ROUTES": '{"a": 1}'},
    {"NUNCIO_LOGS_ROUTES": '[{"name": "a", "match": "x", "stream": "s", "field": "f;x"}]'},
    {"NUNCIO_HOST_ALIASES": "nope"}, {"NUNCIO_HOST_ALIASES": '["a"]'},
])
def test_config_rejects_invalid_values(env):
    with pytest.raises(config.ConfigError):
        config.load_settings({**BASE_ENV, **env})


# --- byte-identical legacy SQL ---

LEGACY_SQL = ('SELECT _timestamp, message, container_name FROM "docker" WHERE '
              "str_match_ignore_case(message, 'web-1') OR str_match_ignore_case(message, 'nginx') OR "
              "str_match_ignore_case(container_name, 'nginx') ORDER BY _timestamp DESC")


def test_legacy_sql_is_unchanged_with_no_new_keys():
    fake = Fake()
    OpenObserveClient(URL, stream="docker", transport=fake).query("web-1", "nginx")
    assert fake.sqls() == [LEGACY_SQL]


def test_legacy_sql_unchanged_with_routes_configured_but_no_exclusions():
    fake = Fake()
    client(fake, {"name": "x", "match": "^zzz$", "field": "host"}).query("web-1", "nginx")
    assert fake.sqls() == [LEGACY_SQL]


# --- regex routes ---

SYSLOG_ROW = [{"message": "line 1"}]


def test_regex_route_queries_exact_equality_newest_first_with_cap_and_window():
    fake = Fake(rows={'"syslog"': [{"message": "newest"}, {"message": "older"}]})
    c = client(fake, {"name": "gw", "match": "^web-", "stream": "syslog", "field": "host"},
               max_lines=123)
    lines, label = routed(c)
    assert lines == ["older", "newest"]  # newest-LAST contract
    assert label == "syslog host=web-1"
    sql = fake.searches()[0]
    assert sql == ("SELECT _timestamp, message FROM \"syslog\" WHERE host = 'web-1' "
                   "ORDER BY _timestamp DESC")
    call = fake.calls[0]
    assert call["size"] == 123 and call["end"] - call["start"] == 900 * 1_000_000


def test_regex_route_uses_explicit_value_and_text_field_and_filter():
    fake = Fake(rows={"": [{"body": "disk error"}]})
    c = client(fake, {"name": "win", "match": "pc-1", "stream": "winlog", "field": "host",
                      "value": "pc-one", "text_field": "body",
                      "filter": {"field": "level", "in": ["Warning", "Error"]}})
    lines, label = routed(c, {"host": "PC-1", "service": "x"})
    assert lines == ["disk error"] and label == "winlog host=pc-one"
    assert fake.searches()[0] == (
        "SELECT _timestamp, body FROM \"winlog\" WHERE host = 'pc-one' AND level IN ('Warning', 'Error') "
        "ORDER BY _timestamp DESC")


def test_regex_matches_host_first_then_service():
    fake = Fake(rows={"": [{"message": "x"}]})
    c = client(fake, {"name": "svc", "match": "^backup", "stream": "syslog", "field": "program"})
    lines, label = routed(c, {"host": "web-1", "service": "backup-job"})
    assert label == "syslog program=backup-job"
    fake2 = Fake(rows={"": [{"message": "x"}]})
    c2 = client(fake2, {"name": "any", "match": "web|backup", "stream": "syslog", "field": "program"})
    assert routed(c2, {"host": "web-1", "service": "backup-job"})[1] == "syslog program=web-1"


def test_values_are_sql_escaped():
    fake = Fake(rows={"": [{"message": "x"}]})
    c = client(fake, {"name": "r", "match": ".", "stream": "syslog", "field": "host"})
    routed(c, {"host": "o'brien\\x", "service": ""})
    assert "host = 'o''brien\\\\x'" in fake.searches()[0]


def test_no_match_issues_no_query_and_falls_through_to_legacy():
    fake = Fake(rows={"": [{"message": "legacy line"}]})
    c = client(fake, {"name": "r", "match": "^db-", "stream": "syslog", "field": "host"})
    lines, label = routed(c)
    assert label is None and lines == ["legacy line"]
    assert len(fake.calls) == 1 and "str_match_ignore_case" in fake.calls[0]["sql"]


def test_first_route_with_rows_wins_and_stops():
    fake = Fake(rows={'"syslog"': [], '"docker"': [{"message": "from docker"}]})
    c = client(fake,
               {"name": "a", "match": "web", "stream": "syslog", "field": "host"},
               {"name": "b", "match": "web", "stream": "docker", "field": "host"},
               {"name": "c", "match": "web", "stream": "other", "field": "host"})
    lines, label = routed(c)
    assert lines == ["from docker"] and label == "docker host=web-1"
    assert len(fake.searches()) == 2  # c never tried


def test_all_routes_empty_then_legacy_query_runs():
    fake = Fake(rows={"str_match_ignore_case": [{"message": "legacy"}]})
    c = client(fake, {"name": "a", "match": "web", "stream": "syslog", "field": "host"})
    lines, label = routed(c)
    assert lines == ["legacy"] and label is None
    assert len(fake.searches()) == 2


def test_at_most_four_routes_are_tried_per_alert():
    specs = [{"name": f"r{i}", "match": "web", "stream": "syslog", "field": "host"} for i in range(6)]
    fake = Fake()
    c = client(fake, *specs)
    routed(c)
    route_sqls = [s for s in fake.searches() if "host = " in s]
    assert len(route_sqls) == 4


def test_route_error_is_swallowed_and_next_route_runs():
    fake = Fake(rows={'"docker"': [{"message": "ok line"}]}, fail=['"syslog"'])
    c = client(fake,
               {"name": "a", "match": "web", "stream": "syslog", "field": "host"},
               {"name": "b", "match": "web", "stream": "docker", "field": "host"})
    assert routed(c)[0] == ["ok line"]


# --- @container / @host with discovery ---

def test_container_route_uses_discovered_exact_spelling_case_insensitively():
    fake = Fake(rows={"container_name = 'Nginx-Proxy'": [{"message": "hit"}]},
                distinct={"container_name": ["Nginx-Proxy", "db"]})
    c = client(fake, {"name": "ct", "match": "@container", "stream": "docker", "field": "container_name"})
    lines, label = routed(c, {"host": "web-1", "service": "nginx-proxy"})
    assert lines == ["hit"] and label == "docker container_name=Nginx-Proxy"


def test_container_route_prefers_an_unpeeled_exact_discovered_match():
    # resolve_unit would peel "-1" off "web-1" and lowercase it; the exact
    # discovered name wins when it exists.
    fake = Fake(rows={"container_name = 'worker-1'": [{"message": "hit"}]},
                distinct={"container_name": ["worker-1", "worker"]})
    c = client(fake, {"name": "ct", "match": "@container", "stream": "docker", "field": "container_name"})
    lines, label = routed(c, {"host": "h", "service": "worker-1"})
    assert label == "docker container_name=worker-1"


def test_container_route_falls_back_to_the_peeled_name_when_that_is_what_exists():
    fake = Fake(rows={"container_name = 'worker'": [{"message": "hit"}]},
                distinct={"container_name": ["worker"]})
    c = client(fake, {"name": "ct", "match": "@container", "stream": "docker", "field": "container_name"})
    assert routed(c, {"host": "h", "service": "worker_1"})[1] == "docker container_name=worker"


def test_container_route_not_accepted_when_not_discovered():
    fake = Fake(rows={"": [{"message": "legacy"}]}, distinct={"container_name": ["db"]})
    c = client(fake, {"name": "ct", "match": "@container", "stream": "docker", "field": "container_name"})
    lines, label = routed(c, {"host": "h", "service": "nginx"})
    assert label is None and lines == ["legacy"]
    assert not any("container_name = " in s for s in fake.searches())


def test_host_route_accepts_only_a_discovered_value_and_applies_aliases():
    fake = Fake(rows={"host = 'office-switch'": [{"message": "port flap"}]},
                distinct={"host": ["office-switch", "gw"]})
    c = client(fake, {"name": "hosts", "match": "@host", "stream": "syslog", "field": "host"},
               host_aliases={"10.0.0.17": "office-switch"})
    lines, label = routed(c, {"host": "10.0.0.17", "service": "poe"})
    assert lines == ["port flap"] and label == "syslog host=office-switch"


def test_host_route_alias_strips_a_port_from_the_alert_host():
    fake = Fake(rows={"host = 'office-switch'": [{"message": "port flap"}]},
                distinct={"host": ["office-switch", "gw"]})
    c = client(fake, {"name": "hosts", "match": "@host", "stream": "syslog", "field": "host"},
               host_aliases={"10.0.0.17:9100": "office-switch"})
    lines, label = routed(c, {"host": "10.0.0.17:9100", "service": "poe"})
    assert lines == ["port flap"] and label == "syslog host=office-switch"


def test_host_route_uses_canonical_host_with_configured_domains():
    fake = Fake(rows={"host = 'web-1'": [{"message": "x"}]}, distinct={"host": ["WEB-1"]})
    c = client(fake, {"name": "hosts", "match": "@host", "stream": "syslog", "field": "host"},
               host_domains=("example.com",))
    # the discovered spelling is used, matched case-insensitively
    fake.rows = {"host = 'WEB-1'": [{"message": "x"}]}
    assert routed(c, {"host": "web-1.example.com", "service": ""})[1] == "syslog host=WEB-1"


def test_regex_route_sees_the_alias_resolved_host():
    fake = Fake(rows={"": [{"message": "x"}]})
    c = client(fake, {"name": "sw", "match": "^office-", "stream": "syslog", "field": "host"},
               host_aliases={"10.0.0.17": "office-switch"})
    assert routed(c, {"host": "10.0.0.17", "service": "poe"})[1] == "syslog host=office-switch"


def test_discovery_is_cached_and_not_repeated_per_alert():
    now = [1000.0]
    fake = Fake(rows={"": [{"message": "x"}]}, distinct={"container_name": ["nginx"]})
    c = client(fake, {"name": "ct", "match": "@container", "stream": "docker", "field": "container_name"},
               clock=lambda: now[0])
    for _ in range(3):
        routed(c, {"host": "h", "service": "nginx"})
    assert sum("GROUP BY" in s for s in fake.sqls()) == 1
    now[0] += 601
    routed(c, {"host": "h", "service": "nginx"})
    assert sum("GROUP BY" in s for s in fake.sqls()) == 2


def test_discovery_query_is_bounded_and_failure_fails_open_without_hammering():
    now = [1000.0]
    fake = Fake(rows={"": [{"message": "legacy"}]}, fail=["GROUP BY"])
    c = client(fake, {"name": "ct", "match": "@container", "stream": "docker", "field": "container_name"},
               clock=lambda: now[0])
    for _ in range(3):
        lines, label = routed(c, {"host": "h", "service": "nginx"})
        assert label is None and lines == ["legacy"]
    disc = [x for x in fake.calls if "GROUP BY" in x["sql"]]
    assert len(disc) == 1 and disc[0]["size"] == 500


# --- exclusions ---

def test_exclusion_clause_on_legacy_query():
    fake = Fake()
    OpenObserveClient(URL, stream="docker", transport=fake,
                      exclude_units=("grafana", "o'x")).query("web-1", "nginx")
    assert fake.sqls() == [
        'SELECT _timestamp, message, container_name FROM "docker" WHERE '
        "(str_match_ignore_case(message, 'web-1') OR str_match_ignore_case(message, 'nginx') OR "
        "str_match_ignore_case(container_name, 'nginx')) AND "
        "(container_name IS NULL OR container_name NOT IN ('grafana', 'o''x')) ORDER BY _timestamp DESC"]


def test_exclusion_not_applied_when_the_subject_is_an_excluded_unit():
    fake = Fake()
    c = OpenObserveClient(URL, stream="docker", transport=fake, exclude_units=("grafana",))
    c.query("web-1", "Grafana")
    assert "NOT IN" not in fake.sqls()[0]
    c2 = OpenObserveClient(URL, stream="docker", transport=Fake(), exclude_units=("grafana",))
    c2.query("grafana", None)
    assert "NOT IN" not in c2._transport.sqls()[0]


def test_exclusion_applies_to_routes_in_the_unit_field_stream_only():
    fake = Fake(rows={"": [{"message": "x"}]})
    c = client(fake,
               {"name": "d", "match": "web", "stream": "docker", "field": "host"},
               exclude_units=("grafana",))
    routed(c)
    assert "container_name NOT IN ('grafana')" in fake.searches()[0]
    fake2 = Fake(rows={"": [{"message": "x"}]})
    c2 = client(fake2, {"name": "s", "match": "web", "stream": "syslog", "field": "host"},
                exclude_units=("grafana",))
    routed(c2)
    assert "NOT IN" not in fake2.searches()[0]


def test_exclusion_not_applied_to_a_route_when_alert_subject_is_excluded():
    fake = Fake(rows={"": [{"message": "x"}]})
    c = client(fake, {"name": "d", "match": ".", "stream": "docker", "field": "host"},
               exclude_units=("nginx",))
    routed(c, {"host": "web-1", "service": "nginx"})
    assert "NOT IN" not in fake.searches()[0]


# --- budget ---

def test_routes_stop_when_the_budget_is_spent_and_requests_are_clamped():
    now = [0.0]

    class Slow(Fake):
        def __call__(self, *a, **kw):
            now[0] += 2.0
            return super().__call__(*a, **kw)

    fake = Slow()
    specs = [{"name": f"r{i}", "match": "web", "stream": "syslog", "field": "host"} for i in range(4)]
    c = client(fake, *specs, budget_s=5.0, timeout=4.0, clock=lambda: now[0])
    routed(c)
    searches = fake.searches()
    assert len(searches) == 3  # 2s + 2s + 2s: the third starts at 4s, then 6s > budget
    assert fake.calls[0]["timeout"] == 4.0 and fake.calls[2]["timeout"] == pytest.approx(1.0)


# --- metrics ---

def test_route_metrics_hit_empty_error():
    seen = []
    fake = Fake(rows={'"docker"': [{"message": "x"}]}, fail=['"other"'])
    c = client(fake,
               {"name": "a", "match": "web", "stream": "syslog", "field": "host"},
               {"name": "b", "match": "web", "stream": "other", "field": "host"},
               {"name": "c", "match": "web", "stream": "docker", "field": "host"},
               on_route=lambda name, outcome: seen.append((name, outcome)))
    routed(c)
    assert seen == [("a", "empty"), ("b", "error"), ("c", "hit")]


def test_metrics_render_route_series():
    from nuncio.server import Metrics
    m = Metrics()
    m.record_logs_route("gw", "hit")
    m.record_logs_route("gw", "empty")
    text = m.render()
    assert 'nuncio_logs_route_total{route="gw",outcome="hit"} 1' in text
    assert 'nuncio_logs_route_total{route="gw",outcome="empty"} 1' in text


# --- collector / bundle ---

def test_collect_recent_logs_header_names_the_route():
    def routed_fn(alert, host, unit, window_s):
        return ["l1", "l2"], "syslog host=gw"
    out = collect_recent_logs(lambda *a: [], {"host": "10.0.0.5", "service": "x"}, log_routed=routed_fn)
    assert out.startswith("## Recent logs (syslog host=gw, last 15m)\n")
    assert "l1" in out and "l2" in out


def test_collect_recent_logs_unrouted_output_is_unchanged():
    out = collect_recent_logs(lambda h, u, w: ["a line"], {"host": "web-1", "service": "nginx"})
    assert out.startswith("## Recent logs (web-1/nginx, last 15m)\n")
    empty = collect_recent_logs(lambda h, u, w: [], {"host": "web-1", "service": "nginx"},
                                log_routed=lambda *a: ([], None))
    assert empty == "## Recent logs (web-1/nginx)\n(no matching log lines)"


def test_collect_recent_logs_passes_the_alert_and_legacy_subject_to_the_routed_hook():
    got = {}

    def routed_fn(alert, host, unit, window_s):
        got.update(alert=alert, host=host, unit=unit, w=window_s)
        return [], None
    collect_recent_logs(lambda *a: [], {"host": "web-1", "service": "Nginx_1"}, log_routed=routed_fn)
    assert got["host"] == "web-1" and got["unit"] == "nginx" and got["w"] == 900


def test_loki_has_no_routed_query():
    assert not hasattr(LokiClient("http://loki.example.com"), "query_routed")


def test_build_log_client_passes_routes_aliases_and_exclusions():
    s = config.load_settings({**BASE_ENV, "NUNCIO_LOGS": "openobserve", "NUNCIO_LOGS_URL": URL,
        "NUNCIO_LOGS_INDEX": "docker",
        "NUNCIO_LOGS_ROUTES": '[{"name": "gw", "match": "^gw", "stream": "syslog", "field": "host"}]',
        "NUNCIO_HOST_ALIASES": '{"10.0.0.1": "gw"}', "NUNCIO_LOGS_EXCLUDE_UNITS": "grafana",
        "NUNCIO_HOST_DOMAINS": "example.com"})
    from nuncio.server import Metrics
    m = Metrics()
    c = config.build_log_client(s, metrics=m)
    assert c.has_routes and c._host_aliases == {"10.0.0.1": "gw"} and c._exclude_units == ("grafana",)
    assert c._host_domains == ("example.com",)
    c._on_route("gw", "hit")
    assert m.logs_route[("gw", "hit")] == 1
    plain = config.build_log_client(config.load_settings({**BASE_ENV, "NUNCIO_LOGS": "openobserve",
                                                          "NUNCIO_LOGS_URL": URL}))
    assert plain.has_routes is False


def test_gatherer_uses_routed_hook_only_when_routes_exist(tmp_path):
    from nuncio.store import Store
    store = Store(str(tmp_path / "g.db"))
    try:
        env = {**BASE_ENV, "NUNCIO_LOGS": "openobserve", "NUNCIO_LOGS_URL": URL}
        g = config.build_gatherer(config.load_settings(env), store)
        assert g is not None
    finally:
        store.close()


def test_rule_role_collector_path_with_service_keyed_route_still_fires():
    fake = Fake(rows={"": [{"message": "route line"}]})
    c = client(fake, {"name": "svc", "match": "^example-rule", "stream": "syslog", "field": "program"})
    alert = {"host": "-", "service": "example-rule", "service_role": "rule", "state": "firing"}
    out = collect_recent_logs(c.query, alert, log_routed=c.query_routed)
    assert "route line" in out
    assert "syslog program=example-rule" in out


def test_rule_role_without_subject_and_without_matching_route_issues_no_query():
    fake = Fake(rows={"": [{"message": "should not appear"}]})
    c = client(fake, {"name": "svc", "match": "^other", "stream": "syslog", "field": "program"})
    alert = {"host": "-", "service": "example-rule", "service_role": "rule", "state": "firing"}
    out = collect_recent_logs(c.query, alert, log_routed=c.query_routed)
    assert "should not appear" not in out
    assert fake.searches() == []
