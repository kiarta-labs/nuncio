"""Per-provider `extra_body`: validation, merging into every chat-completion
request, reserved-key protection, and the unchanged-body guarantee."""
import json

import pytest

from nuncio import config
from nuncio.canary import Canary
from nuncio.engine import Engine
from nuncio.llm import LLMClient
from nuncio.server import Metrics
from nuncio.store import Store

BASE = {"NUNCIO_LLM_URL": "http://llm.example.com:11434"}
RESERVED = ["model", "messages", "max_tokens", "response_format", "stream", "tools", "tool_choice"]


def providers(entry, pid="p"):
    return json.dumps({pid: {"base_url": "http://gw.example.com/v1", **entry}})


def load(env):
    return config.load_settings({**BASE, **env})


# --- LLMClient request body ---

class Capture:
    def __init__(self):
        self.bodies = []

    def __call__(self, url, headers, body, timeout):
        self.bodies.append(body)
        return 200, {"choices": [{"message": {"content": "ok"}}], "usage": {}}


def client(extra=None, cap=None):
    cap = cap or Capture()
    return LLMClient("http://x.example.com", "", "m", transport=cap, extra_body=extra), cap


def test_extra_body_fields_are_merged_into_the_request():
    c, cap = client({"reasoning": {"enabled": False}, "thinking": {"type": "disabled"}})
    c.enrich([{"role": "user", "content": "hi"}], max_tokens=50)
    body = cap.bodies[0]
    assert body["reasoning"] == {"enabled": False}
    assert body["thinking"] == {"type": "disabled"}
    assert body["model"] == "m" and body["max_tokens"] == 50


@pytest.mark.parametrize("key", RESERVED)
def test_reserved_keys_cannot_override_the_request(key):
    c, cap = client({key: "HIJACK", "extra": 1})
    c.enrich([{"role": "user", "content": "hi"}], max_tokens=50, response_format={"type": "json_object"})
    body = cap.bodies[0]
    assert body["extra"] == 1
    assert body.get(key) != "HIJACK"
    assert body["model"] == "m" and body["max_tokens"] == 50 and body["messages"][0]["content"] == "hi"
    assert body["response_format"] == {"type": "json_object"}


def test_no_extra_body_leaves_the_body_byte_identical_to_0_8_0():
    msgs = [{"role": "user", "content": "hi"}]
    plain, cap_a = client(None)
    empty, cap_b = client({})
    plain.enrich(msgs, max_tokens=77)
    empty.enrich(msgs, max_tokens=77)
    expected = {"model": "m", "messages": msgs, "max_tokens": 77}
    assert json.dumps(cap_a.bodies[0]) == json.dumps(expected) == json.dumps(cap_b.bodies[0])
    plain.enrich(msgs, max_tokens=77, response_format={"type": "json_object"})
    assert json.dumps(cap_a.bodies[1]) == json.dumps({**expected, "response_format": {"type": "json_object"}})


def test_extra_body_does_not_mutate_the_configured_dict_between_calls():
    extra = {"reasoning": {"enabled": False}}
    c, cap = client(extra)
    c.enrich([{"role": "user", "content": "a"}])
    c.enrich([{"role": "user", "content": "b"}])
    assert extra == {"reasoning": {"enabled": False}}
    assert cap.bodies[0] is not cap.bodies[1]


# --- validation ---

def test_registry_entry_accepts_extra_body_and_defaults_to_empty():
    s = load({"NUNCIO_PROVIDERS_JSON": providers({"extra_body": {"reasoning": {"enabled": False}}})})
    assert s.provider_registry["p"]["extra_body"] == {"reasoning": {"enabled": False}}
    s2 = load({"NUNCIO_PROVIDERS_JSON": providers({})})
    assert s2.provider_registry["p"]["extra_body"] == {}


@pytest.mark.parametrize("bad", [["a"], "text", 5, True])
def test_extra_body_must_be_an_object(bad):
    with pytest.raises(config.ConfigError, match="extra_body"):
        load({"NUNCIO_PROVIDERS_JSON": providers({"extra_body": bad})})


def test_extra_body_size_limit_is_4kb_serialized():
    ok = {"k": "x" * 4000}
    load({"NUNCIO_PROVIDERS_JSON": providers({"extra_body": ok})})
    with pytest.raises(config.ConfigError, match="4096|4 KB|too large"):
        load({"NUNCIO_PROVIDERS_JSON": providers({"extra_body": {"k": "x" * 5000}})})


@pytest.mark.parametrize("key", RESERVED)
def test_reserved_key_is_a_config_error_naming_the_key(key):
    with pytest.raises(config.ConfigError, match=key):
        load({"NUNCIO_PROVIDERS_JSON": providers({"extra_body": {key: 1}})})
    with pytest.raises(config.ConfigError, match=key):
        load({"NUNCIO_LLM_EXTRA_BODY": json.dumps({key: 1})})


def test_legacy_env_extra_body_validation():
    assert load({}).llm_extra_body == {}
    assert load({"NUNCIO_LLM_EXTRA_BODY": '{"reasoning": {"enabled": false}}'}).llm_extra_body == \
        {"reasoning": {"enabled": False}}
    for bad in ("not json", "[1]", '"s"', json.dumps({"k": "x" * 5000})):
        with pytest.raises(config.ConfigError, match="NUNCIO_LLM_EXTRA_BODY"):
            load({"NUNCIO_LLM_EXTRA_BODY": bad})


# --- resolution: registry vs legacy, not inherited ---

def test_private_plane_uses_selected_entry_not_the_legacy_env():
    s = load({"NUNCIO_LLM_EXTRA_BODY": '{"legacy": 1}', "NUNCIO_LLM_PROVIDER": "p",
              "NUNCIO_PROVIDERS_JSON": providers({"extra_body": {"thinking": {"type": "disabled"}}})})
    assert s.private_extra_body == {"thinking": {"type": "disabled"}}


def test_selected_entry_without_extra_body_does_not_inherit_the_legacy_env():
    s = load({"NUNCIO_LLM_EXTRA_BODY": '{"legacy": 1}', "NUNCIO_LLM_PROVIDER": "p",
              "NUNCIO_PROVIDERS_JSON": providers({})})
    assert s.private_extra_body == {}


def test_legacy_env_applies_only_when_no_provider_is_selected():
    s = load({"NUNCIO_LLM_EXTRA_BODY": '{"legacy": 1}'})
    assert s.private_extra_body == {"legacy": 1}
    # the knowledge plane never inherits it (same rule as NUNCIO_LLM_HEADERS)
    assert s.knowledge_extra_body == {} and s.assist_extra_body == {}


def test_knowledge_and_assist_use_their_own_entries():
    reg = json.dumps({
        "a": {"base_url": "http://gw.example.com/v1", "extra_body": {"a": 1}},
        "k": {"base_url": "http://gw.example.com/v1", "extra_body": {"k": 2}},
        "s": {"base_url": "http://gw.example.com/v1"},
    })
    s = load({"NUNCIO_PROVIDERS_JSON": reg, "NUNCIO_LLM_PROVIDER": "a",
              "NUNCIO_KNOWLEDGE_PROVIDER": "k", "NUNCIO_ASSIST_PROVIDER": "s"})
    assert (s.private_extra_body, s.knowledge_extra_body, s.assist_extra_body) == ({"a": 1}, {"k": 2}, {})


# --- built clients carry it ---

def test_built_clients_carry_extra_body(tmp_path):
    reg = json.dumps({
        "a": {"base_url": "http://gw.example.com/v1", "extra_body": {"a": 1}},
        "k": {"base_url": "http://gw.example.com/v1", "extra_body": {"k": 2}},
        "s": {"base_url": "http://gw.example.com/v1", "extra_body": {"s": 3}},
    })
    s = load({"NUNCIO_PROVIDERS_JSON": reg, "NUNCIO_LLM_PROVIDER": "a", "NUNCIO_KNOWLEDGE_PROVIDER": "k",
              "NUNCIO_ASSIST_PROVIDER": "s", "NUNCIO_ASSIST_ENABLED": "true",
              "NUNCIO_DATA_DIR": str(tmp_path)})
    app, _ = config.build_app(s)
    try:
        assert app.engine.llm.extra_body == {"a": 1}
        assert app.engine.knowledge_llm.extra_body == {"k": 2}
        assert app.engine.assist.client._llm.extra_body == {"s": 3}
    finally:
        app.store.close()


def test_provider_probe_helper_returns_the_entry_extra_body():
    s = load({"NUNCIO_PROVIDERS_JSON": providers({"extra_body": {"x": 1}}),
              "NUNCIO_LLM_EXTRA_BODY": '{"legacy": 1}'})
    assert config.provider_extra_body_for_test(s, "p") == {"x": 1}
    assert config.provider_extra_body_for_test(s, "private") == {"legacy": 1}
    assert config.provider_extra_body_for_test(s, "nope") == {}


# --- canary inherits it through the engine's bounded call ---

def test_canary_probe_request_carries_the_private_plane_extra_body(tmp_path):
    cap = Capture()
    llm = LLMClient("http://x.example.com", "", "m", transport=cap,
                    extra_body={"reasoning": {"enabled": False}})
    store = Store(str(tmp_path / "c.db"))
    try:
        eng = Engine(store=store, llm=llm, delivery=type("D", (), {"send": lambda s, e: True})(),
                     budget_s=30.0, per_attempt_s=5.0)
        assert Canary(eng, Metrics(), 3600).run_once() == "ok"
        assert cap.bodies[0]["reasoning"] == {"enabled": False}
    finally:
        store.close()


# --- config view ---

def test_masked_views_show_extra_body_with_nested_values_redacted():
    secret = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    s = load({"NUNCIO_PROVIDERS_JSON": providers(
        {"extra_body": {"reasoning": {"enabled": False}, "note": f"Bearer {secret}"}})})
    view = config.masked_config_dict(s)["NUNCIO_PROVIDERS_JSON"]["p"]
    assert view["extra_body"]["reasoning"] == {"enabled": False}
    assert secret not in json.dumps(view)
    listed = config.providers_list_view(s)[0]
    assert listed["extra_body"]["reasoning"] == {"enabled": False}
