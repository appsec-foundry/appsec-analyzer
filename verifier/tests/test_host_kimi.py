"""`kimi` profile (VER-015, VER-016, VER-023, VER-032, VER-060): Moonshot's
Chat Completions API, tool-less, priced from data/kimi-model-catalog.yaml.
HTTP is faked; nothing leaves the machine."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest
import yaml

from appsec_verifier.agent import HostPlanner, HostUnavailable
from appsec_verifier.agent.host_kimi import BASE_URLS, KimiHost
from appsec_verifier.agent.profiles import PROFILES, resolve
from appsec_verifier.agent.steps import STEP_SCHEMA, parse_step
from appsec_verifier.auth.program import MODEL_CREDENTIALS
from appsec_verifier.cli import _build_planner_factory
from appsec_verifier.limits import Limits, RunBudget
from appsec_verifier.version_info import resource_root

SECRET = "sk-moonshot-SECRET"
ENV = {"MOONSHOT_API_KEY": SECRET}
PRICES = {"input_usd_per_million": 0.6, "cache_read_usd_per_million": 0.1, "output_usd_per_million": 3.0}
K3 = {"input_usd_per_million": 3.0, "output_usd_per_million": 15.0, "cache_read_usd_per_million": 0.3,
      "cache_write_usd_per_million": 6.0}
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 8


def _budget():
    return RunBudget(Limits())


def _wire(action, **args):
    return {"action": action, "args_json": json.dumps(args)}


def _response(content=None, *, finish="stop", usage=None, **message):
    content = json.dumps(_wire("http_request", path="/x")) if content is None else content
    return json.dumps({"id": "c", "object": "chat.completion", "model": "kimi-k3",
                       "choices": [{"index": 0, "finish_reason": finish,
                                    "message": {"role": "assistant", "content": content, **message}}],
                       "usage": usage or {"prompt_tokens": 1000, "completion_tokens": 200,
                                          "total_tokens": 1200}}).encode()


def _host(post=None, get=None, **kw):
    return KimiHost(model="kimi-k3", prices=PRICES, api_key=SECRET,
                    post=post or (lambda *a: (200, _response())), get=get or (lambda *a: 200), **kw)


def test_request_is_tool_less_structured_and_priced():
    sent = []

    def post(url, headers, body, timeout):
        sent.append((url, headers, body, timeout))
        return 200, _response()

    host = KimiHost.resolve(model=None, environ=ENV, post=post)
    reply = host.call("system", "prompt", 10, _budget())
    assert reply.error is None and parse_step(reply.step)["tool"] == "http_request"
    assert reply.usd == pytest.approx((1000 * 3.0 + 200 * 15.0) / 1_000_000)
    url, headers, body, timeout = sent[0]
    assert url == "https://api.moonshot.ai/v1/chat/completions" and timeout == 10
    assert headers == {"Authorization": f"Bearer {SECRET}"}
    assert body["model"] == "kimi-k3" and "tools" not in body and "max_tokens" not in body
    assert body["max_completion_tokens"] == 16_000
    assert body["messages"] == [{"role": "system", "content": "system"}, {"role": "user", "content": "prompt"}]
    assert body["response_format"] == {"type": "json_schema", "json_schema": {
        "name": "verification_step", "strict": True, "schema": STEP_SCHEMA}}


def test_the_finding_schema_is_sent_when_given():
    sent = []
    schema = {**STEP_SCHEMA, "properties": {**STEP_SCHEMA["properties"], "action": {"type": "string",
                                                                                   "enum": ["http_request"]}}}
    _host(post=lambda u, h, body, t: (sent.append(body), (200, _response()))[1]).call(
        "s", "p", 10, _budget(), schema=schema)
    assert sent[0]["response_format"]["json_schema"]["schema"] is schema


def test_images_go_as_data_urls():
    sent = []
    _host(post=lambda u, h, body, t: (sent.append(body), (200, _response()))[1]).call(
        "s", "p", 10, _budget(), images=(PNG,))
    content = sent[0]["messages"][1]["content"]
    assert content[0] == {"type": "text", "text": "p"}
    assert content[1]["type"] == "image_url" and content[1]["image_url"]["url"].startswith("data:image/png;base64,")


@pytest.mark.parametrize("usage, expected", [
    ({"prompt_tokens": 1000, "completion_tokens": 200, "cached_tokens": 800}, 200 * .6 + 800 * .1 + 200 * 3),
    ({"prompt_tokens": 1000, "completion_tokens": 200, "prompt_tokens_details": {"cached_tokens": 300}},
     700 * .6 + 300 * .1 + 200 * 3),
    # K2 prices list no write charge: written tokens cost the input rate
    ({"prompt_tokens": 1000, "completion_tokens": 200, "prompt_tokens_details": {"cache_write_tokens": 256}},
     1000 * .6 + 200 * 3),
])
def test_cache_hits_are_priced_without_double_counting(usage, expected):
    reply = _host(post=lambda *a: (200, _response(usage=usage))).call("s", "p", 10, _budget())
    assert reply.error is None and reply.usd == pytest.approx(expected / 1e6)
    keys = ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
    assert sum(reply.usage[k] for k in keys) == 1000


def test_cache_writes_are_charged_at_the_write_rate():
    usage = {"prompt_tokens": 1000, "completion_tokens": 200,
             "prompt_tokens_details": {"cached_tokens": 300, "cache_write_tokens": 500}}
    host = KimiHost(model="kimi-k3", prices=K3, api_key=SECRET, post=lambda *a: (200, _response(usage=usage)))
    reply = host.call("s", "p", 10, _budget())
    assert reply.usd == pytest.approx((200 * 3 + 300 * .3 + 500 * 6 + 200 * 15) / 1e6)
    assert reply.usage == {"input_tokens": 200, "output_tokens": 200, "cache_read_input_tokens": 300,
                           "cache_creation_input_tokens": 500}


@pytest.mark.parametrize("usage", [{"prompt_tokens": 10, "completion_tokens": 1, "cached_tokens": 11},
                                   {"prompt_tokens": 10, "completion_tokens": 1,
                                    "prompt_tokens_details": {"cached_tokens": 6, "cache_write_tokens": 5}},
                                   {"prompt_tokens": 10, "completion_tokens": 1, "prompt_tokens_details": []},
                                   {"prompt_tokens": -1, "completion_tokens": 1},
                                   {"prompt_tokens": 1.0, "completion_tokens": 1},
                                   {"prompt_tokens": True, "completion_tokens": 1},
                                   {"completion_tokens": 1}])
def test_invalid_usage_is_an_invalid_response(usage):
    assert _host(post=lambda *a: (200, _response(usage=usage))).call("s", "p", 10, _budget()).error == \
        "invalid_response"


@pytest.mark.parametrize("finish, error", [("length", "output_truncated"), ("content_filter", "model_refused")])
def test_a_stop_is_named_as_on_the_other_hosts_and_still_charged(finish, error):
    reply = _host(post=lambda *a: (200, _response("PRIVATE prose", finish=finish))).call("s", "p", 10, _budget())
    assert reply.error == error and reply.usd > 0 and "PRIVATE" not in repr(reply)


@pytest.mark.parametrize("post", [
    lambda *a: (401, b"{}"),
    lambda *a: (429, b"{}"),
    lambda *a: (500, b"{}"),
    lambda *a: (200, b"not json"),
    lambda *a: (200, _response("not json either")),
    lambda *a: (200, _response(finish="tool_calls")),
    lambda *a: (200, _response(refusal="no")),
    lambda *a: (_ for _ in ()).throw(httpx.ConnectError(SECRET)),
    lambda *a: (_ for _ in ()).throw(httpx.ReadTimeout("slow")),
])
def test_failures_are_errors_without_provider_text(post):
    reply = _host(post=post).call("s", "p", 10, _budget())
    assert reply.error and reply.step is None and SECRET not in reply.error


def test_http_errors_get_fixed_reason_codes():
    assert _host(post=lambda *a: (401, b"{}")).call("s", "p", 10, _budget()).error == \
        "authentication_failed (HTTP 401)"
    assert _host(post=lambda *a: (_ for _ in ()).throw(httpx.ReadTimeout("x"))).call(
        "s", "p", 10, _budget()).error == "timeout"


def test_resolve_needs_key_known_region_and_priced_model():
    with pytest.raises(HostUnavailable, match="MOONSHOT_API_KEY"):
        KimiHost.resolve(model=None, environ={})
    with pytest.raises(HostUnavailable, match="MOONSHOT_REGION"):
        KimiHost.resolve(model=None, environ={**ENV, "MOONSHOT_REGION": "https://evil.example"})
    with pytest.raises(HostUnavailable, match="no price"):
        KimiHost.resolve(model="kimi-unknown", environ=ENV)
    assert KimiHost.resolve(model="kimi", environ=ENV).model == "kimi-k3"
    assert KimiHost.resolve(model=None, environ=ENV).model == "kimi-k3"
    with pytest.raises(HostUnavailable, match="no price"):
        KimiHost.resolve(model="kimi-k2.5", environ=ENV)   # no longer offered by Moonshot


def test_region_cn_uses_the_china_endpoint_only():
    sent = []
    host = KimiHost.resolve(model=None, environ={**ENV, "MOONSHOT_REGION": "cn"},
                            post=lambda url, *a: (sent.append(url), (200, _response()))[1])
    host.call("s", "p", 10, _budget())
    assert sent == [f"{BASE_URLS['cn']}/chat/completions"] == ["https://api.moonshot.cn/v1/chat/completions"]


def test_access_check_sends_the_key_only_to_the_models_endpoint():
    seen = []
    _host(get=lambda url, headers, timeout: (seen.append((url, headers, timeout)), 200)[1]).check_access(30)
    assert seen == [("https://api.moonshot.ai/v1/models/kimi-k3", {"Authorization": f"Bearer {SECRET}"}, 30)]


@pytest.mark.parametrize("outcome, reason", [(401, "authentication_failed (HTTP 401)"),
                                             (404, "model_unavailable (HTTP 404)"),
                                             (httpx.ConnectTimeout("x"), "timeout"),
                                             (httpx.ConnectError(SECRET), "connection_failed")])
def test_access_check_fails_with_a_fixed_reason(outcome, reason):
    def get(url, headers, timeout):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    with pytest.raises(HostUnavailable) as err:
        _host(get=get).check_access(30)
    assert reason in str(err.value) and SECRET not in str(err.value)


def test_profile_is_selectable_and_billed_by_the_api():
    assert "kimi" in PROFILES
    factory, info = resolve("kimi", environ=ENV)
    assert info["profile"] == "kimi" and info["model"] == "kimi-k3" and info["api_billing"] is True
    assert isinstance(factory(), HostPlanner)
    args = SimpleNamespace(profile="kimi", model=None, non_interactive=True, cost_limit=2.0)
    assert _build_planner_factory(args, environ=ENV, check_access=False)[1]["profile"] == "kimi"


def test_login_programs_never_get_the_moonshot_key():
    assert "MOONSHOT_API_KEY" in MODEL_CREDENTIALS


def test_catalog_lists_only_complete_price_cards():
    catalog = yaml.safe_load((resource_root() / "data" / "kimi-model-catalog.yaml").read_text())
    for alias, model in (catalog.get("aliases") or {}).items():
        assert model in catalog["models"], alias
    for entry in catalog["models"].values():
        assert set(PRICES) <= set(entry) and all(entry[k] >= 0 for k in entry)


def test_report_schema_accepts_the_profile():
    schema = yaml.safe_load((resource_root() / "schemas" / "verification.schema.yaml").read_text())
    assert "kimi" in json.dumps(schema)


def test_every_listed_model_is_selectable():
    catalog = yaml.safe_load((resource_root() / "data" / "kimi-model-catalog.yaml").read_text())
    for name in [*catalog["models"], *catalog["aliases"]]:
        assert KimiHost.resolve(model=name, environ=ENV).model in catalog["models"]


def test_an_own_catalog_adds_models_and_replaces_prices(tmp_path):
    own = tmp_path / "kimi.yaml"
    own.write_text("aliases: {next: kimi-k4}\nmodels:\n"
                   "  kimi-k4: {input_usd_per_million: 5, output_usd_per_million: 25,"
                   " cache_read_usd_per_million: 0.5}\n"
                   "  kimi-k3: {input_usd_per_million: 1, output_usd_per_million: 2,"
                   " cache_read_usd_per_million: 0.1}\n")
    env = {**ENV, "KIMI_MODEL_CATALOG": str(own)}
    assert KimiHost.resolve(model="next", environ=env).model == "kimi-k4"
    assert KimiHost.resolve(model="kimi-k3", environ=env).prices["output_usd_per_million"] == 2
    assert KimiHost.resolve(model="kimi-k2.6", environ=env).model == "kimi-k2.6"   # built-in models stay
    with pytest.raises(HostUnavailable, match="no price"):
        KimiHost.resolve(model="kimi-k4", environ=ENV)                           # only with the own catalog


@pytest.mark.parametrize("text", [
    "models: {kimi-x: {input_usd_per_million: 1, output_usd_per_million: 1}}",            # price missing
    "models: {kimi-x: {input_usd_per_million: -1, output_usd_per_million: 1, cache_read_usd_per_million: 0}}",
    "models: {kimi-x: {input_usd_per_million: '1', output_usd_per_million: 1, cache_read_usd_per_million: 0}}",
    "models: {kimi-x: {input_usd_per_million: .nan, output_usd_per_million: 1, cache_read_usd_per_million: 0}}",
    "models: {kimi-x: {input_usd_per_million: 1, output_usd_per_million: 1, cache_read_usd_per_million: 0,"
    " cache_write_usd_per_million: -2}}",
    "models: {'../x': {input_usd_per_million: 1, output_usd_per_million: 1, cache_read_usd_per_million: 0}}",
    "models: [1, 2]",
    "- not a mapping",
    "{unclosed",
])
def test_an_invalid_own_catalog_blocks_the_profile(tmp_path, text):
    own = tmp_path / "kimi.yaml"
    own.write_text(text)
    with pytest.raises(HostUnavailable):
        KimiHost.resolve(model="kimi-x", environ={**ENV, "KIMI_MODEL_CATALOG": str(own)})


def test_a_missing_own_catalog_blocks_the_profile(tmp_path):
    with pytest.raises(HostUnavailable, match="KIMI_MODEL_CATALOG"):
        KimiHost.resolve(model=None, environ={**ENV, "KIMI_MODEL_CATALOG": str(tmp_path / "none.yaml")})
