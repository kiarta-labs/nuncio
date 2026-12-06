"""Real `LogClient` implementations: OpenObserve and Loki.

Both speak their target's native read-only search HTTP API -- OpenObserve's
`_search` endpoint, Loki's `query_range` endpoint -- and never touch a
write/ingest/admin endpoint. Every public call is wrapped in a broad
`except Exception`: a timeout, connection failure, bad auth, malformed JSON,
or unexpected response shape all degrade to an empty result rather than
raising into the collector, so a misconfigured or unreachable log backend
never blocks or breaks alert enrichment -- the "Recent logs" section just
reads "no matching log lines" instead.

Exact field/label names in either backend are deployment-specific (nobody
agrees on what the message field or the host label is called), so both
clients make a best-effort, broadly-matching query rather than assuming one
particular schema.
"""
import logging
import re
import threading
import time
import urllib.parse

from nuncio.clients.http import basic_or_bearer_auth, request_json
from nuncio.model import canonical_host, real_host
from nuncio.resolver import resolve_unit

log = logging.getLogger("nuncio.clients.logs")


_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# Terminal colour/cursor sequences some containers write into their logs: they
# carry no information for the model and cost tokens (and can break rendering).
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def strip_ansi(text):
    """`text` without ANSI escape sequences (CSI sequences, then any bare
    escape character left over)."""
    return _ANSI_RE.sub("", str(text)).replace("\x1b", "")


def _escape_sql(value):
    # Backslash BEFORE quote -- same ordering rationale as _escape_logql
    # below: the escaper's own backslashes must be doubled first, or a
    # value containing a backslash immediately before a quote could
    # re-combine after quote-escaping in a way that breaks back out of the
    # string literal.
    s = str(value).replace("\\", "\\\\")
    return s.replace("'", "''")


def _escape_logql_re(value):
    # For the `{label=~".*host.*"}` LogQL stream-selector matcher: a REGEX
    # context, same treatment as _escape_promql (see clients/metrics.py) --
    # re.escape() neutralizes the value as a regex first, then the quote is
    # string-literal-escaped. Backslash BEFORE quote, same ordering
    # rationale: the escaper's own backslashes must be string-escaped too or
    # a value containing a backslash would double-escape and the
    # literal-closing quote could still break out.
    return re.escape(str(value)).replace("\\", "\\\\").replace('"', '\\"')


def _escape_logql(value):
    # For the `|= "unit"` line filter: a plain SUBSTRING match, NOT a regex
    # matcher -- re.escape() here would be wrong (it would make the operator
    # search for the literal regex-metacharacter-escaped text, which isn't
    # what a substring filter means). Only the string-literal escaping
    # applies: backslash before quote, same ordering rationale as above.
    s = str(value)
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _line_text(hit):
    if isinstance(hit, str):
        return hit
    if isinstance(hit, dict):
        for key in ("message", "log", "_raw", "line", "msg"):
            v = hit.get(key)
            if v:
                return str(v)
        return str(hit)
    return str(hit)


def _select_newest(newest_first_raws, max_lines, max_bytes, text_fn=None):
    """`newest_first_raws` must already be ordered newest-first. Returns
    extracted text, still newest-first, capped both by count and by
    cumulative byte budget -- when trimming for size, this keeps the most
    recent lines and drops the older ones, not the other way round."""
    lines = []
    total = 0
    for raw in newest_first_raws[:max_lines]:
        text = strip_ansi((text_fn or _line_text)(raw)).strip()
        if not text:
            continue
        total += len(text) + 1
        if total > max_bytes:
            break
        lines.append(text)
    return lines


_ROUTE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_ROUTE_KEYS = frozenset({"name", "match", "stream", "field", "value", "text_field", "filter"})
_MAX_ROUTES = 16
_MAX_ROUTES_PER_ALERT = 4
_MAX_MATCH_LEN = 200
_MAX_VALUE_LEN = 200
_MAX_FILTER_VALUES = 20
_MAX_ALIASES = 200
_DISCOVERY_TTL_S = 600.0
_DISCOVERY_FAIL_TTL_S = 60.0
_DISCOVERY_SIZE = 500
_DISCOVERY_WINDOW_S = 86400


def _ident(value, what):
    if not isinstance(value, str) or not _FIELD_NAME_RE.match(value):
        raise ValueError(f"{what} must be a plain identifier ([A-Za-z_][A-Za-z0-9_]*), got {value!r}")
    return value


def parse_routes(raw, default_stream):
    """Validate a `NUNCIO_LOGS_ROUTES` list and return normalized route dicts:
    {name, kind ("regex"|"container"|"host"), regex (compiled, case-
    insensitive, or None), stream, field, value, text_field, filter}.
    Identifiers (stream/field/text_field/filter field) must be plain
    identifiers and are the only things interpolated unquoted into SQL;
    regexes are compiled here (length-capped) so a bad one fails at config
    load, never at alert time. Raises ValueError with a precise message."""
    if not isinstance(raw, list):
        raise ValueError("must be a JSON list of route objects")
    if len(raw) > _MAX_ROUTES:
        raise ValueError(f"holds {len(raw)} routes; at most {_MAX_ROUTES} are allowed")
    out = []
    for i, r in enumerate(raw):
        where = f"route #{i + 1}"
        if not isinstance(r, dict):
            raise ValueError(f"{where} must be an object")
        unknown = set(r) - _ROUTE_KEYS
        if unknown:
            raise ValueError(f"{where} has unknown field(s) {sorted(unknown)}")
        name = r.get("name")
        if not isinstance(name, str) or not _ROUTE_NAME_RE.match(name):
            raise ValueError(f"{where}: name must match [A-Za-z0-9_-]{{1,32}}")
        where = f"route {name!r}"
        match = r.get("match")
        if not isinstance(match, str) or not match:
            raise ValueError(f"{where}: match is required (a regex, \"@container\" or \"@host\")")
        regex, kind = None, "regex"
        if match == "@container":
            kind = "container"
        elif match == "@host":
            kind = "host"
        else:
            if len(match) > _MAX_MATCH_LEN:
                raise ValueError(f"{where}: match regex is longer than {_MAX_MATCH_LEN} characters")
            try:
                regex = re.compile(match, re.I)
            except re.error as e:
                raise ValueError(f"{where}: match is not a valid regex: {e}")
        stream = _ident(r.get("stream", default_stream), f"{where}: stream")
        field = _ident(r.get("field"), f"{where}: field")
        value = r.get("value")
        if value is not None:
            if kind != "regex":
                raise ValueError(f"{where}: value is not allowed with match {match!r}")
            if not isinstance(value, str) or not value or len(value) > _MAX_VALUE_LEN:
                raise ValueError(f"{where}: value must be a non-empty string of at most {_MAX_VALUE_LEN} characters")
        text_field = r.get("text_field")
        if text_field is not None:
            text_field = _ident(text_field, f"{where}: text_field")
        flt = r.get("filter")
        if flt is not None:
            if not isinstance(flt, dict) or set(flt) - {"field", "in"}:
                raise ValueError(f"{where}: filter must be {{\"field\": ..., \"in\": [...]}}")
            values = flt.get("in")
            if (not isinstance(values, list) or not values or len(values) > _MAX_FILTER_VALUES
                    or not all(isinstance(v, str) and v and len(v) <= 100 for v in values)):
                raise ValueError(f"{where}: filter.in must be a list of 1-{_MAX_FILTER_VALUES} non-empty strings")
            flt = {"field": _ident(flt.get("field"), f"{where}: filter.field"), "in": list(values)}
        out.append({"name": name, "kind": kind, "regex": regex, "stream": stream, "field": field,
                    "value": value, "text_field": text_field, "filter": flt})
    return out


def _normalize_alias_host(value):
    """Strip a trailing dot and a `:port` suffix for alias matching. IPv6 is
    handled when bracketed; a bare IPv6 address is returned unchanged. Never
    raises."""
    text = str(value or "").strip().rstrip(".")
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            return text[1:end]
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if host and port.isdigit():
            return host.rstrip(".")
    return text


def parse_host_aliases(raw):
    """Validate `NUNCIO_HOST_ALIASES` ({"10.0.0.17": "office-switch"}).
    Keys are lower-cased and a `:port`/trailing dot is stripped, so a Grafana
    `instance` like `10.13.37.4:19999` matches `10.13.37.4`. Raises ValueError."""
    if not isinstance(raw, dict):
        raise ValueError("must be a JSON object of host -> log host name")
    if len(raw) > _MAX_ALIASES:
        raise ValueError(f"holds {len(raw)} aliases; at most {_MAX_ALIASES} are allowed")
    out = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError("every alias must map a non-empty string to a non-empty string")
        key = _normalize_alias_host(k).lower()
        value = _normalize_alias_host(v)
        if not key or not value or len(key) > _MAX_VALUE_LEN or len(value) > _MAX_VALUE_LEN:
            raise ValueError("every alias must map a non-empty string to a non-empty string")
        out[key] = value
    return out


def parse_unit_list(raw):
    """`NUNCIO_LOGS_EXCLUDE_UNITS`: comma list -> lowercased tuple."""
    return tuple(u.strip().lower() for u in str(raw or "").split(",") if u.strip())


class OpenObserveClient:
    """Queries an OpenObserve `_search` endpoint via HTTP POST.

    `base_url` is the API base up to and including the org segment (e.g.
    `http://openobserve.example:5080/api/default`) -- this client appends
    `/_search` and names the stream in the SQL query. `stream` is the
    OpenObserve stream to query (configured via `NUNCIO_LOGS_INDEX`).
    `field` is the stream's text/message column to match against (configured
    via `NUNCIO_LOGS_FIELD`, default `message`) -- OpenObserve schemas vary
    by stream (Vector's `docker` stream uses `message`, some setups use
    `log`), so this is deployment-specific, not a fixed name.

    `unit_field` (configured via `NUNCIO_LOGS_UNIT_FIELD`, default
    `container_name` -- verified against the live Vector-shipped `docker`
    stream schema) is a structured label column to filter `unit` against
    directly, in addition to the message-text substring match: far more
    precise than only matching the unit name as a substring of the message
    text, which also matches any line that merely MENTIONS the service
    name. Pass `""` to disable it and fall back to the original
    message-only matching for both host and unit."""

    def __init__(self, base_url, user="", token="", stream="", field="message",
                 unit_field="container_name", timeout=4.0,
                 max_lines=200, max_bytes=100_000, transport=None,
                 routes=None, host_aliases=None, exclude_units=(), host_domains=(),
                 budget_s=None, on_route=None, clock=time.monotonic):
        self._base_url = (base_url or "").rstrip("/")
        self._headers = basic_or_bearer_auth(user, token)
        self._stream = stream or "default"
        # The field name is interpolated directly into the SQL below (it
        # names a column, so it can't be a bind parameter) -- an unvalidated
        # value would be a SQL-injection vector via config, not just a
        # malformed query. Anything that isn't a plain identifier falls back
        # to the safe default rather than being sent to OpenObserve.
        self._field = field if field and _FIELD_NAME_RE.match(field) else "message"
        # unit_field has no equally-safe default to fall back to (unlike
        # `field`, whose "message" default is virtually always a real
        # column) -- an explicit "" disables it, and an invalid non-empty
        # value ALSO disables it (rather than guessing a fallback column
        # name that may not exist in this stream) instead of being
        # interpolated unvalidated.
        if unit_field and _FIELD_NAME_RE.match(unit_field):
            self._unit_field = unit_field
        else:
            self._unit_field = ""
        self._timeout = timeout
        self._max_lines = max_lines
        self._max_bytes = max_bytes
        self._transport = transport or request_json
        # Subject-targeted routes (see query_routed). All optional: with none
        # configured nothing below changes the generated SQL.
        self._routes = list(routes or [])
        self._host_aliases = {
            _normalize_alias_host(k).lower(): _normalize_alias_host(v)
            for k, v in dict(host_aliases or {}).items()
            if isinstance(k, str) and isinstance(v, str)
        }
        self._exclude_units = tuple(u.lower() for u in (exclude_units or ()))
        self._host_domains = tuple(host_domains or ())
        self._budget_s = float(budget_s) if budget_s else None
        self._on_route = on_route
        self._clock = clock
        self._discovered = {}  # (stream, field) -> (expires_at, {lower: exact})
        self._discovery_lock = threading.Lock()

    @property
    def has_routes(self):
        return bool(self._routes)

    def query(self, host, unit=None, window_s=900):
        if not self._base_url:
            return []
        # Q3: placeholder hosts ("-", empty, non-alnum) are missing hosts --
        # real_host() is the codebase-wide guard for exactly this (see
        # nuncio.model). Without it a "-" host adds a str_match(field,'-')
        # clause matching nearly every line, drowning ranking in garbage.
        # Unit-only queries then run on the unit clause alone, same as a
        # genuinely missing host.
        try:
            return self._query(real_host(host), unit, window_s)
        except Exception as e:
            log.warning("openobserve log query failed: %r", e)
            return []

    def _excluded_clause(self, subjects):
        """`(unit_field IS NULL OR unit_field NOT IN (...))` for the
        configured exclusion list, or "" when there is none, the unit field
        is disabled, or the alert's own subject is one of the excluded units
        (an alert about an excluded unit must still see its own logs). The
        IS NULL arm keeps rows without the field: SQL `NOT IN` alone would
        drop them."""
        if not (self._exclude_units and self._unit_field):
            return ""
        wanted = {str(x).strip().lower() for x in subjects if x}
        if wanted & set(self._exclude_units):
            return ""
        vals = ", ".join(f"'{_escape_sql(u)}'" for u in self._exclude_units)
        return f"({self._unit_field} IS NULL OR {self._unit_field} NOT IN ({vals}))"

    def _query(self, host, unit, window_s, timeout=None):
        if not host and not unit:
            # Nothing to filter on: an unfiltered query would return the
            # whole stream's newest lines, which is evidence about nothing.
            return []
        now_us = int(time.time() * 1_000_000)
        start_us = now_us - int(max(0, window_s) * 1_000_000)
        use_unit_field = bool(self._unit_field and unit)
        clauses = []
        if host:
            clauses.append(f"str_match_ignore_case({self._field}, '{_escape_sql(host)}')")
        if unit:
            clauses.append(f"str_match_ignore_case({self._field}, '{_escape_sql(unit)}')")
            if use_unit_field:
                # ADDITIONAL (OR'd) clause against the structured label
                # column -- never replaces the message-text match above, so
                # this can only broaden recall, never narrow it below the
                # pre-existing behavior.
                clauses.append(f"str_match_ignore_case({self._unit_field}, '{_escape_sql(unit)}')")
        where = f" WHERE {' OR '.join(clauses)}" if clauses else ""
        excl = self._excluded_clause((host, unit)) if clauses else ""
        if excl:
            where = f" WHERE ({' OR '.join(clauses)}) AND {excl}"
        select_cols = f"_timestamp, {self._field}"
        if use_unit_field:
            select_cols += f", {self._unit_field}"
        sql = f'SELECT {select_cols} FROM "{self._stream}"{where} ORDER BY _timestamp DESC'
        payload = {
            "query": {
                "sql": sql,
                "start_time": start_us,
                "end_time": now_us,
                "from": 0,
                "size": self._max_lines,
            },
        }
        url = f"{self._base_url}/_search"
        data = self._transport("POST", url, headers=self._headers, payload=payload,
                                timeout=timeout if timeout is not None else self._timeout,
                                max_bytes=2_000_000)
        hits = (data or {}).get("hits") or []
        # OpenObserve returns newest-first (ORDER BY _timestamp DESC above);
        # the LogClient contract wants newest-LAST.
        newest_first = _select_newest(hits, self._max_lines, self._max_bytes)
        return list(reversed(newest_first))

    # --- subject-targeted routes ---

    def _search(self, sql, window_s, size, timeout):
        now_us = int(time.time() * 1_000_000)
        payload = {"query": {"sql": sql, "start_time": now_us - int(max(0, window_s) * 1_000_000),
                              "end_time": now_us, "from": 0, "size": size}}
        data = self._transport("POST", f"{self._base_url}/_search", headers=self._headers,
                                payload=payload, timeout=timeout, max_bytes=2_000_000)
        return (data or {}).get("hits") or []

    def _distinct_values(self, stream, field, remaining):
        """{lowercased: exact spelling} of the distinct values of `field` in
        `stream`, cached for 10 minutes (one bounded query, at most 500
        values, last 24h). A failed discovery is cached briefly as empty --
        "not accepted" -- so an outage is neither retried per alert nor
        allowed to fail an alert."""
        key = (stream, field)
        now = self._clock()
        with self._discovery_lock:
            hit = self._discovered.get(key)
            if hit and hit[0] > now:
                return hit[1]
        values, ttl = {}, _DISCOVERY_TTL_S
        try:
            sql = f'SELECT {field} AS v FROM "{stream}" GROUP BY {field}'
            for h in self._search(sql, _DISCOVERY_WINDOW_S, _DISCOVERY_SIZE,
                                  max(0.1, min(self._timeout, remaining))):
                v = h.get("v") if isinstance(h, dict) else None
                if v not in (None, ""):
                    values.setdefault(str(v).lower(), str(v))
        except Exception as e:
            log.warning("openobserve log discovery failed for %s.%s: %r", stream, field, e)
            values, ttl = {}, _DISCOVERY_FAIL_TTL_S
        with self._discovery_lock:
            self._discovered[key] = (now + ttl, values)
        return values

    @staticmethod
    def _pick(discovered, candidates):
        """The discovered spelling for the first candidate present: an exact
        (case-sensitive) hit beats a case-insensitive one."""
        exact = set(discovered.values())
        for c in candidates:
            if c in exact:
                return c
        for c in candidates:
            v = discovered.get(str(c).lower())
            if v:
                return v
        return None

    def _alias(self, host):
        h = _normalize_alias_host(real_host(host))
        if not h:
            return None
        return self._host_aliases.get(h.lower()) or h

    def query_routed(self, alert, host, unit, window_s=900):
        """(lines newest-last, label) for the alert. Routes are tried in
        order, each as ONE bounded `_search`; the first with rows wins and its
        label (e.g. "syslog host=gw") names it in the bundle. At most four
        routes are queried per alert and the whole call -- discovery, routes
        and the legacy fallback -- stays inside the gather budget. When no
        route yields rows the legacy text query runs and the label is None.
        Never raises."""
        if not self._base_url:
            return [], None
        if not self._routes:
            return self.query(host, unit, window_s), None
        started = self._clock()
        budget = self._budget_s if self._budget_s else self._timeout

        def remaining():
            return budget - (self._clock() - started)

        try:
            lines, label = self._run_routes(alert, host, unit, window_s, remaining)
            if lines:
                return lines, label
        except Exception as e:
            log.warning("openobserve routed log query failed: %r", e)
        if remaining() <= 0:
            return [], None
        try:
            return self._query(real_host(host), unit, window_s,
                               timeout=max(0.1, min(self._timeout, remaining()))), None
        except Exception as e:
            log.warning("openobserve log query failed: %r", e)
            return [], None

    def _run_routes(self, alert, host, unit, window_s, remaining):
        a = alert if isinstance(alert, dict) else {}
        h = self._alias(host)
        service = str(a.get("service") or "").strip()
        raw_unit = str(a.get("unit") or a.get("service") or a.get("host") or "").strip()
        if "/" in raw_unit:
            raw_unit = raw_unit.rsplit("/", 1)[-1].strip()
        resolved = resolve_unit(a) or unit
        tried = 0
        for route in self._routes:
            if tried >= _MAX_ROUTES_PER_ALERT or remaining() <= 0:
                break
            subject = self._route_subject(route, h, service, raw_unit, resolved, remaining)
            if subject is None:
                continue
            tried += 1
            stream, field = route["stream"], route["field"]
            value = route["value"] or subject
            text_field = route["text_field"] or self._field
            sql = (f'SELECT _timestamp, {text_field} FROM "{stream}" '
                   f"WHERE {field} = '{_escape_sql(value)}'")
            if route["filter"]:
                vals = ", ".join(f"'{_escape_sql(v)}'" for v in route["filter"]["in"])
                sql += f" AND {route['filter']['field']} IN ({vals})"
            if stream == self._stream:
                excl = self._excluded_clause((h, service, raw_unit, resolved, value))
                if excl:
                    sql += f" AND {excl}"
            sql += " ORDER BY _timestamp DESC"
            try:
                hits = self._search(sql, window_s, self._max_lines,
                                    max(0.1, min(self._timeout, remaining())))
            except Exception as e:
                log.warning("openobserve log route %r failed: %r", route["name"], e)
                self._note_route(route["name"], "error")
                continue
            newest_first = _select_newest(
                hits, self._max_lines, self._max_bytes,
                text_fn=lambda hit, tf=text_field: str(hit.get(tf)) if isinstance(hit, dict) and hit.get(tf)
                else _line_text(hit))
            if newest_first:
                self._note_route(route["name"], "hit")
                return list(reversed(newest_first)), f"{stream} {field}={value}"
            self._note_route(route["name"], "empty")
        return [], None

    def _route_subject(self, route, host, service, raw_unit, resolved_unit, remaining):
        """The value this route would query for this alert, or None when the
        route does not apply (no regex match, or a discovery-gated subject
        that is not a discovered value)."""
        kind = route["kind"]
        if kind == "regex":
            for subj in (host, service):
                if subj and route["regex"].search(subj):
                    return subj
            return None
        if kind == "container":
            cands = [c for c in (raw_unit, resolved_unit) if c]
            if not cands:
                return None
            found = self._pick(self._distinct_values(route["stream"], route["field"], remaining()), cands)
            return found
        # "@host"
        if not host:
            return None
        cands = [host]
        canon = canonical_host(host, self._host_domains)
        if canon and canon not in cands:
            cands.append(canon)
        return self._pick(self._distinct_values(route["stream"], route["field"], remaining()), cands)

    def _note_route(self, name, outcome):
        if self._on_route:
            try:
                self._on_route(name, outcome)
            except Exception:
                pass


class LokiClient:
    """Queries Loki's `query_range` API via HTTP GET.

    Builds a best-effort LogQL stream selector `{<label>=~".*<host>.*"}`
    (label name configurable, default `host`) and narrows further with a
    `|= "<unit>"` line filter when a unit is given. The exact label schema
    is deployment-specific -- this is a reasonable generic default, not a
    guarantee of an exact match against any particular Loki setup."""

    def __init__(self, base_url, user="", token="", label="host", timeout=4.0,
                 max_lines=200, max_bytes=100_000, transport=None):
        self._base_url = (base_url or "").rstrip("/")
        self._headers = basic_or_bearer_auth(user, token)
        self._label = label or "host"
        self._timeout = timeout
        self._max_lines = max_lines
        self._max_bytes = max_bytes
        self._transport = transport or request_json

    def query(self, host, unit=None, window_s=900):
        # Q3: same placeholder guard as OpenObserve above -- "-" must behave
        # exactly like a missing host (selector requires a real host).
        if not self._base_url or not real_host(host):
            return []
        try:
            return self._query(host, unit, window_s)
        except Exception as e:
            log.warning("loki log query failed: %r", e)
            return []

    def _query(self, host, unit, window_s):
        now_ns = int(time.time() * 1_000_000_000)
        start_ns = now_ns - int(max(0, window_s) * 1_000_000_000)
        logql = f'{{{self._label}=~".*{_escape_logql_re(host)}.*"}}'
        if unit:
            logql += f' |= "{_escape_logql(unit)}"'
        query_string = urllib.parse.urlencode({
            "query": logql,
            "start": str(start_ns),
            "end": str(now_ns),
            "limit": str(self._max_lines),
            "direction": "backward",
        })
        url = f"{self._base_url}/loki/api/v1/query_range?{query_string}"
        data = self._transport("GET", url, headers=self._headers, payload=None,
                                timeout=self._timeout, max_bytes=2_000_000)
        results = ((data or {}).get("data") or {}).get("result") or []
        entries = []
        for stream in results:
            for pair in stream.get("values") or []:
                if len(pair) != 2:
                    continue
                ts, line = pair
                try:
                    entries.append((int(ts), line))
                except (TypeError, ValueError):
                    continue
        entries.sort(key=lambda item: item[0], reverse=True)  # newest-first
        newest_first = _select_newest([line for _, line in entries], self._max_lines, self._max_bytes)
        return list(reversed(newest_first))  # newest-LAST, per the LogClient contract
