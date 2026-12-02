"""Apprise delivery adapter. A single best-effort send attempt; retry is
handled separately by `delivery/retrying.py`, which wraps every adapter.

Speaks Apprise's `/notify/<key>` webhook contract: `{"body", "title",
"type"}` (`type` = failure/warning/success/info from the severity).
Apprise returns 204 when the configured key has NO destination configured —
nothing was actually pushed — so a 204 counts as FAILURE here (never trust it
as success, or a mis-keyed config silently black-holes every alert).

Optional, all off by default: `format` (text|markdown|html -- sent as the
payload `format`; `markdown` also makes `supports_markdown` true so Dispatch
hands this channel the markdown brief), `tier_tag` (send the alert's routing
tier as the payload `tag`, which Apprise API prefers over a `?tag=` in the
URL, and drop `tag` from the URL query), `template` (send
`{group, subtitle, click, id}` from the envelope), `fallback_tag`.

Never-lose: a tier-tagged send that is DEFINITELY not delivered -- a non-2xx
status or HTTP error (Apprise answers 424 when no configured URL carries the
tag), or 204 -- is retried once with the fallback tag (`fallback_tag`, else
the URL's own `?tag=`, else untagged). A timeout is never retried (the far end
may have delivered; see SendTimeout), and a connection failure is left to
Retrying: nothing reached the server, so a different tag cannot help.

`cfg`: `url` (e.g. http://apprise:8000/notify/<key>, optionally `?tag=<tag>`),
optional `user`/`password` -- sent as HTTP Basic auth, for an Apprise API
that requires a login (APPRISE_AUTH_REQUIRED, or a key with its own access
mode). The URL itself must not carry credentials.
"""
import base64
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

from nuncio.delivery import DeliveryAdapter, SendTimeout, register, require_http_url


def _urllib_transport(url, payload, headers, timeout=10):
    require_http_url(url)
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json", **headers}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


def _is_timeout(exc):
    if isinstance(exc, socket.timeout):  # TimeoutError alias, 3.10+
        return True
    if isinstance(exc, urllib.error.URLError):
        return isinstance(exc.reason, (socket.timeout, TimeoutError))
    return False


# Apprise API rejects the WHOLE notify (HTTP 400) when a template value holds a
# control character or exceeds 1024 characters; blank values are dropped.
_TEMPLATE_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029\x85]")
_TEMPLATE_VALUE_MAX = 1024


def _template_value(value):
    """`value` as a safe template value: control characters (incl. newline,
    tab, U+2028/U+2029) become spaces, whitespace runs collapse, capped at
    1024 chars. "" when nothing is left (the caller omits it)."""
    try:
        text = _TEMPLATE_CTRL_RE.sub(" ", str(value or ""))
        return re.sub(r"\s+", " ", text).strip()[:_TEMPLATE_VALUE_MAX].strip()
    except Exception:
        return ""


_TYPE_BY_SEVERITY = {"critical": "failure", "warning": "warning", "ok": "success"}
_VALID_FORMATS = ("text", "markdown", "html")


def _query_tags(url):
    """The values of every `tag` query parameter in `url` (comma lists kept as
    one string), in order."""
    query = urllib.parse.urlsplit(url).query
    return [urllib.parse.unquote_plus(p.split("=", 1)[1]) if "=" in p else ""
            for p in query.split("&")
            if p and urllib.parse.unquote_plus(p.split("=", 1)[0]) == "tag"]


def _without_tag(url):
    """`url` with every `tag` query parameter removed; other parameters keep
    their original encoding and order."""
    parts = urllib.parse.urlsplit(url)
    kept = [p for p in parts.query.split("&")
            if p and urllib.parse.unquote_plus(p.split("=", 1)[0]) != "tag"]
    return urllib.parse.urlunsplit(parts._replace(query="&".join(kept)))


@register
class Apprise(DeliveryAdapter):
    name = "apprise"

    def __init__(self, cfg=None, transport=None, timeout=10):
        cfg = cfg or {}
        self.url = cfg.get("url") or None
        user = cfg.get("user") or ""
        password = cfg.get("password") or ""
        self._headers = {}
        if user or password:
            # RFC 7617: user-pass is UTF-8 encoded, then base64.
            token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
            self._headers["Authorization"] = f"Basic {token}"
        self._transport = transport or _urllib_transport
        self.timeout = cfg.get("timeout", timeout)
        fmt = str(cfg.get("format") or "").strip().lower()
        self.format = fmt if fmt in _VALID_FORMATS else None
        self.supports_markdown = self.format == "markdown"
        self.tier_tag = bool(cfg.get("tier_tag"))
        self.template = bool(cfg.get("template"))
        self.fallback_tag = str(cfg.get("fallback_tag") or "").strip()
        self._on_fallback = cfg.get("on_fallback")  # () -> None, telemetry only

    def _post(self, url, payload):
        """One POST. Returns (accepted, status): `accepted` is True only for
        a 2xx other than 204; an HTTP error response is (False, its code)
        rather than an exception, because the server definitively answered."""
        try:
            status = self._transport(url, payload, self._headers, self.timeout)
        except urllib.error.HTTPError as e:
            return False, e.code
        except Exception as e:
            # A timeout is reclassified to a typed, distinct exception --
            # see SendTimeout's docstring for why Retrying must not treat it
            # like an ordinary transient failure. Anything else (connection
            # refused, DNS failure) propagates unchanged.
            if _is_timeout(e):
                raise SendTimeout(str(e)) from e
            raise
        # 204 = Apprise accepted but had NO destination -> nothing pushed;
        # treat as failure so a mis-keyed config can't black-hole alerts.
        return (200 <= status < 300 and status != 204), status

    def send(self, title, body, severity="unknown", **kw):
        if not self.url:
            return False
        payload = {"body": body, "title": title,
                   "type": _TYPE_BY_SEVERITY.get(severity, "info")}
        if self.format:
            payload["format"] = self.format
        if self.template:
            tpl = {}
            for name, value in (("group", kw.get("group")), ("subtitle", kw.get("subtitle")),
                                ("click", kw.get("link")), ("id", kw.get("alert_id"))):
                clean = _template_value(value)
                if clean:
                    tpl[name] = clean
            if tpl:
                payload["template"] = tpl
        bare = {k: v for k, v in payload.items() if k != "template"}  # same message, no template
        tier = str(kw.get("display_tier") or kw.get("tier") or "")
        if not (self.tier_tag and tier):
            ok, status = self._post(self.url, payload)
            if not ok and status == 400 and "template" in payload:
                # A template the API refused must not cost the alert: one
                # retry of the same message without it.
                ok, _ = self._post(self.url, bare)
            return ok
        tagged = {**payload, "tag": tier}
        ok, status = self._post(_without_tag(self.url), tagged)
        if ok:
            return True
        # Definitely not delivered (HTTP answer or 204): one retry with the
        # fallback tag so a tier that matches no Apprise URL never loses the
        # alert; the retry carries no template. Same tag as the one just
        # tried = nothing new to try, unless a refused template (400) may
        # have been the cause -- then retry that tag once without it.
        url_tags = _query_tags(self.url)
        fb = self.fallback_tag or (url_tags[0] if url_tags else "")
        if fb == tier:
            if status == 400 and "template" in payload:
                ok, _ = self._post(_without_tag(self.url), {**bare, "tag": tier})
                return ok
            return False
        if self._on_fallback:
            try:
                self._on_fallback()
            except Exception:
                pass
        if self.fallback_tag:
            ok, _ = self._post(_without_tag(self.url), {**bare, "tag": self.fallback_tag})
        else:
            ok, _ = self._post(self.url, bare)
        return ok
