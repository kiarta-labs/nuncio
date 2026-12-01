"""Routing tiers on the delivery side: Dispatch channel policy, markdown
brief selection, the per-channel result callback, and the Apprise adapter's
type/format/tag/template options with its never-lose tag fallback."""
import io
import socket
import urllib.error
from dataclasses import replace

import pytest

from nuncio.delivery import BRIEF, FULL, Dispatch, SendTimeout
from nuncio.delivery.apprise import Apprise
from nuncio.delivery.retrying import Retrying
from nuncio.envelope import Envelope


def env(tier="", brief_md="**Issue:** x", summary="short summary", marker=False):
    return Envelope(
        severity="critical", host="web-1", service="db", headline="H", summary=summary,
        detail="D", detail_html=None, notify_type="5", marker=marker,
        tier=tier, state="firing", source="grafana", group="web-1",
        link="https://n.example.com/alert/k", alert_id="abc", subtitle="P0 · firing",
        brief_md=brief_md,
    )


class Rec:
    def __init__(self, name, result=True, markdown=False, raises=False):
        self.name, self.result, self.supports_markdown, self.raises = name, result, markdown, raises
        self.calls = []

    def send(self, title, body, severity="unknown", **kw):
        self.calls.append({"title": title, "body": body, "severity": severity, **kw})
        if self.raises:
            raise RuntimeError("x")
        return self.result


# --- Dispatch: markdown brief + forwarded presentation kwargs ---

def test_brief_uses_markdown_brief_only_for_markdown_adapters():
    md, plain = Rec("apprise", markdown=True), Rec("ntfy")
    Dispatch([("apprise", md, BRIEF), ("ntfy", plain, BRIEF)]).send(env())
    assert md.calls[0]["body"] == "**Issue:** x"
    assert plain.calls[0]["body"] == "short summary"


def test_markdown_adapter_with_empty_brief_md_keeps_plain_brief():
    md = Rec("apprise", markdown=True)
    Dispatch([("apprise", md, BRIEF)]).send(env(brief_md=""))
    assert md.calls[0]["body"] == "short summary"


def test_plain_brief_uses_brief_title_text_and_subtitle():
    plain = Rec("apprise")
    e = replace(
        env(), brief_title="🟡 web-1 — db 106.7°C",
        brief_subtitle="2nd in 48h",
        brief_text="Likely: cooling under load.\nNext: check fan RPM.")
    Dispatch([("apprise", plain, BRIEF)]).send(e)
    call = plain.calls[0]
    assert call["title"] == "🟡 web-1 — db 106.7°C"
    assert call["body"] == "Likely: cooling under load.\nNext: check fan RPM."
    assert call["subtitle"] == "2nd in 48h"


def test_markdown_adapter_keeps_brief_md_but_uses_brief_title():
    md = Rec("apprise", markdown=True)
    e = replace(env(), brief_title="T", brief_text="plain")
    Dispatch([("apprise", md, BRIEF)]).send(e)
    assert md.calls[0]["title"] == "T"
    assert md.calls[0]["body"] == "**Issue:** x"


def test_empty_brief_text_falls_back_to_the_summary():
    plain = Rec("apprise")
    e = replace(env(), brief_title="T", brief_text="")
    Dispatch([("apprise", plain, BRIEF)]).send(e)
    assert plain.calls[0]["body"] == "short summary"


def test_full_verbosity_ignores_brief_md():
    md = Rec("apprise", markdown=True)
    Dispatch([("apprise", md, FULL)]).send(env())
    assert md.calls[0]["body"] == "D"


def test_presentation_kwargs_forwarded_through_retrying():
    inner = Rec("apprise")
    Dispatch([("apprise", Retrying(inner, retries=0), BRIEF)]).send(env(tier="p0"))
    c = inner.calls[0]
    assert (c["tier"], c["state"], c["source"], c["group"]) == ("p0", "firing", "grafana", "web-1")
    assert (c["link"], c["alert_id"], c["subtitle"]) == ("https://n.example.com/alert/k", "abc", "")


def test_brief_adapter_does_not_fall_back_to_the_rich_subtitle():
    plain = Rec("apprise")
    Dispatch([("apprise", plain, BRIEF)]).send(env())
    assert plain.calls[0]["subtitle"] == ""


def test_full_adapter_keeps_the_rich_subtitle():
    full = Rec("email")
    Dispatch([("email", full, FULL)]).send(env())
    assert full.calls[0]["subtitle"] == "P0 · firing"


def test_retrying_proxies_supports_markdown():
    assert Retrying(Rec("a", markdown=True)).supports_markdown is True
    assert Retrying(Rec("a")).supports_markdown is False
    assert Retrying(object()).supports_markdown is False


# --- Dispatch: channel policy ---

def chans():
    return {n: Rec(n) for n in ("apprise", "ntfy", "stdout")}


def build(policy, **kw):
    c = chans()
    d = Dispatch([(n, a, BRIEF) for n, a in c.items()], tier_channels=policy, **kw)
    return d, c


def sent(c):
    return sorted(n for n, a in c.items() if a.calls)


def test_no_policy_sends_everywhere():
    d, c = build(None)
    d.send(env(tier="p0"))
    assert sent(c) == ["apprise", "ntfy", "stdout"]


def test_policy_selects_channels_for_tier():
    d, c = build({"p0": ["apprise", "ntfy"], "canary": ["stdout"]})
    d.send(env(tier="p0"))
    assert sent(c) == ["apprise", "ntfy"]


def test_star_is_default_for_empty_and_unknown_tiers():
    d, c = build({"p0": ["apprise"], "*": ["stdout"]})
    d.send(env(tier=""))
    d.send(env(tier="zzz"))
    assert sent(c) == ["stdout"]
    assert len(c["stdout"].calls) == 2


def test_unknown_tier_without_star_goes_everywhere():
    d, c = build({"p0": ["apprise"]})
    d.send(env(tier="zzz"))
    assert sent(c) == ["apprise", "ntfy", "stdout"]


def test_policy_matching_no_configured_channel_falls_back_to_all_and_counts():
    empties = []
    d, c = build({"p0": ["pushover"]}, on_policy_empty=lambda tier: empties.append(tier))
    d.send(env(tier="p0"))
    assert sent(c) == ["apprise", "ntfy", "stdout"]
    assert empties == ["p0"]


def test_policy_applies_before_verbosity_filter():
    a, e = Rec("apprise"), Rec("email")
    d = Dispatch([("apprise", a, BRIEF), ("email", e, FULL)], tier_channels={"p0": ["email"]})
    assert d.send_brief(env(tier="p0")) is False  # nothing brief selected
    assert not a.calls and not e.calls
    assert d.send_full(env(tier="p0")) is True
    assert e.calls


# --- Dispatch: result callback ---

def test_on_result_called_per_channel_with_tier_and_outcome():
    results = []
    good, bad, boom = Rec("a"), Rec("b", result=False), Rec("c", raises=True)
    d = Dispatch([("a", good, BRIEF), ("b", bad, BRIEF), ("c", boom, BRIEF)],
                 on_result=lambda ch, tier, ok: results.append((ch, tier, ok)))
    d.send(env(tier="p1"))
    assert results == [("a", "p1", True), ("b", "p1", False), ("c", "p1", False)]


def test_on_result_exception_never_breaks_delivery():
    def bad(*a):
        raise RuntimeError("metrics down")
    d = Dispatch([("a", Rec("a"), BRIEF)], on_result=bad)
    assert d.send(env()) is True


# --- Apprise adapter ---

class Transport:
    def __init__(self, script):
        self.script, self.calls = list(script), []

    def __call__(self, url, payload, headers, timeout=10):
        self.calls.append((url, payload, headers))
        step = self.script[len(self.calls) - 1]
        if isinstance(step, BaseException):
            raise step
        return step


def http_error(code):
    return urllib.error.HTTPError("http://x", code, "err", {}, io.BytesIO(b""))


def apprise(script, url="http://apprise:8000/notify/alerts", **cfg):
    t = Transport(script)
    return Apprise({"url": url, **cfg}, transport=t), t


def test_default_payload_is_title_body_type_only():
    a, t = apprise([200])
    a.send("T", "B", "critical", tier="p0", subtitle="s", link="l", alert_id="i", group="g")
    assert t.calls[0][1] == {"body": "B", "title": "T", "type": "failure"}
    assert t.calls[0][0] == "http://apprise:8000/notify/alerts"


@pytest.mark.parametrize("sev,typ", [("critical", "failure"), ("warning", "warning"),
                                      ("ok", "success"), ("info", "info"), ("unknown", "info"), ("zz", "info")])
def test_type_mapping(sev, typ):
    a, t = apprise([200])
    a.send("T", "B", sev)
    assert t.calls[0][1]["type"] == typ


def test_format_option_adds_format_and_markdown_flag():
    a, t = apprise([200], format="markdown")
    a.send("T", "B")
    assert t.calls[0][1]["format"] == "markdown"
    assert a.supports_markdown is True
    b, _ = apprise([200], format="html")
    assert b.supports_markdown is False
    c, t2 = apprise([200])
    c.send("T", "B")
    assert "format" not in t2.calls[0][1] and c.supports_markdown is False


def test_template_option_sends_group_subtitle_click_and_id():
    a, t = apprise([200], template=True)
    a.send("T", "B", group="web-1", subtitle="P0", link="https://n/a", alert_id="abc")
    assert t.calls[0][1]["template"] == {"group": "web-1", "subtitle": "P0", "click": "https://n/a", "id": "abc"}


def test_template_omits_empty_values_and_is_dropped_when_all_empty():
    a, t = apprise([200], template=True)
    a.send("T", "B", group="web-1")
    assert t.calls[0][1]["template"] == {"group": "web-1"}
    b, t2 = apprise([200], template=True)
    b.send("T", "B")
    assert "template" not in t2.calls[0][1]


def test_tier_tag_in_body_and_removed_from_url_keeping_other_params():
    a, t = apprise([200], url="http://apprise:8000/notify/alerts?tag=old&foo=bar&tag=x", tier_tag=True)
    assert a.send("T", "B", tier="p0") is True
    url, payload, _ = t.calls[0]
    assert payload["tag"] == "p0"
    assert url == "http://apprise:8000/notify/alerts?foo=bar"


def test_tier_tag_without_tier_leaves_url_untouched():
    a, t = apprise([200], url="http://apprise:8000/notify/alerts?tag=old", tier_tag=True)
    a.send("T", "B", tier="")
    assert t.calls[0][0].endswith("?tag=old") and "tag" not in t.calls[0][1]


def test_basic_auth_header_unchanged_with_tier_tag():
    a, t = apprise([200], tier_tag=True, user="u", password="p")
    a.send("T", "B", tier="p0")
    assert t.calls[0][2]["Authorization"].startswith("Basic ")


# never-lose fallback
# Apprise API: a JSON-body `tag` takes precedence over the URL ?tag=; a tag
# matching no configured URL returns 424; 204 means the key has no config.

@pytest.mark.parametrize("first", [204, http_error(424), http_error(500), 302])
def test_definite_non_delivery_retries_once_with_fallback_tag_from_url(first):
    counted = []
    a, t = apprise([first, 200], url="http://apprise:8000/notify/alerts?tag=default",
                   tier_tag=True, on_fallback=lambda: counted.append(1))
    assert a.send("T", "B", tier="p0") is True
    assert len(t.calls) == 2
    assert t.calls[0][1]["tag"] == "p0"
    # fallback keeps the URL's own ?tag=default and sends no body tag
    assert t.calls[1][0].endswith("?tag=default")
    assert "tag" not in t.calls[1][1]
    assert counted == [1]


def test_explicit_fallback_tag_goes_in_body_and_url_tag_removed():
    a, t = apprise([http_error(424), 200], url="http://apprise:8000/notify/alerts?tag=default&x=1",
                   tier_tag=True, fallback_tag="catchall")
    assert a.send("T", "B", tier="p0") is True
    url, payload, _ = t.calls[1]
    assert payload["tag"] == "catchall" and url.endswith("?x=1")


def test_fallback_without_any_tag_sends_untagged():
    a, t = apprise([204, 200], tier_tag=True)
    assert a.send("T", "B", tier="p0") is True
    assert "tag" not in t.calls[1][1] and t.calls[1][0] == "http://apprise:8000/notify/alerts"


def test_fallback_failure_returns_false_after_exactly_two_attempts():
    a, t = apprise([204, 204], tier_tag=True)
    assert a.send("T", "B", tier="p0") is False
    assert len(t.calls) == 2


def test_timeout_on_tagged_attempt_is_not_retried_with_fallback():
    counted = []
    a, t = apprise([socket.timeout("slow"), 200], tier_tag=True, on_fallback=lambda: counted.append(1))
    with pytest.raises(SendTimeout):
        a.send("T", "B", tier="p0")
    assert len(t.calls) == 1 and counted == []


def test_timeout_on_fallback_attempt_raises_send_timeout():
    a, t = apprise([204, socket.timeout("slow")], tier_tag=True)
    with pytest.raises(SendTimeout):
        a.send("T", "B", tier="p0")
    assert len(t.calls) == 2


def test_connection_refused_is_not_treated_as_a_tag_miss():
    a, t = apprise([urllib.error.URLError(ConnectionRefusedError())], tier_tag=True)
    with pytest.raises(urllib.error.URLError):
        a.send("T", "B", tier="p0")
    assert len(t.calls) == 1


def test_no_fallback_when_fallback_equals_the_tier_tag():
    a, t = apprise([204], url="http://apprise:8000/notify/alerts?tag=p0", tier_tag=True)
    assert a.send("T", "B", tier="p0") is False
    assert len(t.calls) == 1


def test_untiered_send_keeps_single_attempt_204_failure_rule():
    a, t = apprise([204], tier_tag=True)
    assert a.send("T", "B") is False
    assert len(t.calls) == 1


def test_retrying_does_not_double_send_after_a_successful_fallback():
    a, t = apprise([204, 200], tier_tag=True)
    r = Retrying(a, retries=3, sleep=lambda s: None)
    assert r.send("T", "B", "critical", tier="p0") is True
    assert len(t.calls) == 2


def test_retrying_stops_after_timeout_without_fallback_resend():
    a, t = apprise([socket.timeout("slow"), 200, 200], tier_tag=True)
    r = Retrying(a, retries=3, sleep=lambda s: None)
    assert r.send("T", "B", "critical", tier="p0") is False
    assert len(t.calls) == 1


# --- template sanitising and never-lose without template ---

def test_template_values_are_sanitised():
    a, t = apprise([200], template=True)
    a.send("T", "B", group="web\u20281\n\tx", subtitle="P0 \x00 firing\r\n\r\n grafana\x7f",
           link="https://n/a?x=1&y=2#f", alert_id="i" * 2000)
    tpl = t.calls[0][1]["template"]
    assert tpl["group"] == "web 1 x"
    assert tpl["subtitle"] == "P0 firing grafana"
    assert tpl["click"] == "https://n/a?x=1&y=2#f"
    assert len(tpl["id"]) == 1024


def test_template_value_that_sanitises_to_empty_is_omitted():
    a, t = apprise([200], template=True)
    a.send("T", "B", group="\n\t \u2028", subtitle="ok")
    assert t.calls[0][1]["template"] == {"subtitle": "ok"}


def test_http_400_with_template_retries_once_without_template():
    a, t = apprise([http_error(400), 200], template=True)
    assert a.send("T", "B", subtitle="s") is True
    assert "template" in t.calls[0][1] and "template" not in t.calls[1][1]
    assert len(t.calls) == 2


def test_non_400_failure_with_template_is_not_retried_without_template():
    a, t = apprise([http_error(500), 200], template=True)
    assert a.send("T", "B", subtitle="s") is False
    assert len(t.calls) == 1


def test_400_without_a_template_is_not_retried():
    a, t = apprise([http_error(400), 200])
    assert a.send("T", "B", subtitle="s") is False
    assert len(t.calls) == 1


def test_timeout_with_template_gets_no_retry():
    a, t = apprise([socket.timeout("slow"), 200], template=True)
    with pytest.raises(SendTimeout):
        a.send("T", "B", subtitle="s")
    assert len(t.calls) == 1


def test_tier_424_fallback_retry_goes_without_template():
    a, t = apprise([http_error(424), 200], url="http://apprise:8000/notify/k?tag=default",
                   tier_tag=True, template=True)
    assert a.send("T", "B", tier="p0", subtitle="s") is True
    assert "template" in t.calls[0][1] and t.calls[0][1]["tag"] == "p0"
    assert "template" not in t.calls[1][1] and t.calls[1][0].endswith("?tag=default")


def test_tier_204_explicit_fallback_tag_retry_goes_without_template():
    a, t = apprise([204, 200], tier_tag=True, template=True, fallback_tag="catchall")
    assert a.send("T", "B", tier="p0", subtitle="s") is True
    assert t.calls[1][1]["tag"] == "catchall" and "template" not in t.calls[1][1]


def test_tier_timeout_with_template_gets_no_retry():
    a, t = apprise([socket.timeout("slow"), 200], tier_tag=True, template=True)
    with pytest.raises(SendTimeout):
        a.send("T", "B", tier="p0", subtitle="s")
    assert len(t.calls) == 1


def test_tier_400_with_template_and_same_tag_fallback_retries_without_template():
    a, t = apprise([http_error(400), 200], url="http://apprise:8000/notify/k?tag=p0",
                   tier_tag=True, template=True)
    assert a.send("T", "B", tier="p0", subtitle="s") is True
    assert t.calls[1][1]["tag"] == "p0" and "template" not in t.calls[1][1]
