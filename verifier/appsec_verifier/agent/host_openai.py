"""`codex` profile: the OpenAI Responses API with OPENAI_API_KEY, tool-less, as
AppSec Analyzer's codex profile (VER-023, VER-060).

Each step is one POST to the fixed Responses endpoint with no tools, strict
structured output for the step schema, and `store: false`. Redirects are not
followed, so the key only ever goes to that endpoint. The cost is computed from
the reported token usage at the installed catalog prices (data/model-catalog.yaml)
and charged against the USD ceiling (VER-015). `check_access` reads the model's
metadata once, without generating, for the pre-flight check (VER-032).
"""

from __future__ import annotations

from urllib.parse import quote, urlsplit

import httpx
import yaml

from ..version_info import resource_root
from .hosts import STOP_FAILURES, HostReply, HostUnavailable, check_model_name, png_base64
from .steps import STEP_SCHEMA, strict_json

ENDPOINT = "https://api.openai.com/v1/responses"
MODELS_ENDPOINT = "https://api.openai.com/v1/models"
DEFAULT_MODEL = "gpt-sol"
REASONING_EFFORT = "medium"
MAX_OUTPUT_TOKENS = 16_000


def catalog_model(name: str) -> tuple[str, dict]:
    """Resolve an alias or model id from the installed catalog."""
    check_model_name(name)
    with open(resource_root() / "data" / "model-catalog.yaml", encoding="utf-8") as fh:
        catalog = yaml.safe_load(fh) or {}
    model = (catalog.get("aliases") or {}).get(name, name)
    entry = (catalog.get("models") or {}).get(model)
    if not isinstance(entry, dict):
        known = sorted({*(catalog.get("aliases") or {}), *(catalog.get("models") or {})})
        raise HostUnavailable(f"model {name!r} is not in the installed catalog ({', '.join(known)})")
    return model, entry


def _post(url: str, headers: dict, body: dict, timeout: float) -> tuple[int, bytes]:
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        resp = client.post(url, headers=headers, json=body)
        return resp.status_code, resp.content


def _get(url: str, headers: dict, timeout: float) -> int:
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        return client.get(url, headers=headers).status_code


def _status_reason(status: int) -> str:
    return {401: "authentication_failed", 403: "authentication_failed", 404: "model_unavailable",
            429: "rate_limit"}.get(status, "server_error" if status >= 500 else "invalid_request")


class OpenAIHost:
    label = "OpenAI API"
    profile = "codex"
    api_billing = True      # costs are shown without --show-costs
    effort = REASONING_EFFORT   # fixed, not chosen per run; shown and recorded as for the agent CLIs

    def egress_hosts(self) -> tuple[str, ...]:
        """The API host this profile sends to (VER-001)."""
        host = urlsplit(ENDPOINT).hostname
        return (host,) if host else ()

    def __init__(self, *, model: str, prices: dict, api_key: str, post=_post, get=_get):
        self.model, self.prices, self._key, self._post, self._get = model, prices, api_key, post, get
        self.version, self.auth = "", "API key"
        self.broken: str | None = None

    @classmethod
    def resolve(cls, *, model: str | None, environ, post=_post, get=_get) -> OpenAIHost:
        key = environ.get("OPENAI_API_KEY")
        if not key:
            raise HostUnavailable("the codex profile needs OPENAI_API_KEY")
        model_id, entry = catalog_model(model or DEFAULT_MODEL)
        return cls(model=model_id, prices=entry, api_key=key, post=post, get=get)

    def check_access(self, timeout: float) -> None:
        """One model metadata request: the API accepts the key and offers the model.
        Generates nothing (VER-032). Raises HostUnavailable with a fixed reason code."""
        try:
            status = self._get(f"{MODELS_ENDPOINT}/{quote(self.model, safe='')}",
                               {"Authorization": f"Bearer {self._key}"}, timeout)
        except httpx.TimeoutException:
            raise HostUnavailable(f"model {self.model}: timeout") from None
        except httpx.HTTPError:
            raise HostUnavailable(f"model {self.model}: connection_failed") from None
        if status != 200:
            raise HostUnavailable(f"model {self.model}: {_status_reason(status)} (HTTP {status})")

    supports_images = True   # PNG screenshots of an evidence review (VER-042)

    def _cost(self, usage: dict) -> tuple[float, dict]:
        """Normalize non-overlapping input counts; unknown write lifetimes use the higher rate."""
        tokens_in, tokens_out = usage["input_tokens"], usage["output_tokens"]
        if not all(type(n) is int and n >= 0 for n in (tokens_in, tokens_out)):
            raise ValueError("invalid usage")
        details = usage.get("input_tokens_details", {})
        read, written = details.get("cached_tokens", 0), details.get("cache_write_tokens", 0)
        if not all(type(n) is int and n >= 0 for n in (read, written)) or read + written > tokens_in:
            raise ValueError("invalid cache usage")
        short, long = 0, written
        lifetimes = details.get("cache_write_tokens_details")
        if lifetimes is not None:
            short, long = lifetimes["ttl_30m_tokens"], lifetimes["ttl_12h_tokens"]
            if not all(type(n) is int and n >= 0 for n in (short, long)) or short + long != written:
                raise ValueError("invalid cache usage")
        ordinary = tokens_in - read - written
        prices = self.prices.get("cache_pricing")
        if prices is not None and "input_tokens_details" in usage:
            input_cost = (ordinary * prices["input_usd_per_million"]
                          + read * prices["cache_read_usd_per_million"]
                          + short * prices["cache_write_30m_usd_per_million"]
                          + long * prices["cache_write_12h_usd_per_million"])
        elif read or written:
            raise ValueError("missing cache prices")
        else:
            input_cost = tokens_in * self.prices["input_usd_per_million"]
        output_cost = tokens_out * self.prices["output_usd_per_million"]
        if prices is not None and tokens_in > prices["long_prompt_threshold_tokens"]:
            input_cost *= 2
            output_cost *= 1.5
        return (input_cost + output_cost) / 1_000_000, {
            "input_tokens": ordinary, "output_tokens": tokens_out,
            "cache_read_input_tokens": read, "cache_creation_input_tokens": written,
        }

    def call(self, system: str, prompt: str, timeout: float, budget, *, schema=None, images=()) -> HostReply:
        body = {
            "model": self.model,
            "instructions": system,
            "input": prompt if not images else [{"role": "user", "content": [
                {"type": "input_text", "text": prompt},
                *({"type": "input_image", "image_url": "data:image/png;base64," + png_base64(image)}
                  for image in images)]}],
            "store": False,
            "max_output_tokens": MAX_OUTPUT_TOKENS,
            "reasoning": {"effort": self.effort},
            "text": {"format": {"type": "json_schema", "name": "verification_step", "strict": True,
                                "schema": schema if schema is not None else STEP_SCHEMA}},
        }
        try:
            status, data = self._post(ENDPOINT, {"Authorization": f"Bearer {self._key}"}, body, timeout)
        except httpx.TimeoutException:
            return HostReply(error="timeout")
        except httpx.HTTPError:
            return HostReply(error="connection_failed")
        if status != 200:
            return HostReply(error=f"{_status_reason(status)} (HTTP {status})")
        try:
            response = strict_json(data.decode("utf-8"))
            usd, usage = self._cost(response["usage"])
        except (ValueError, KeyError, TypeError, UnicodeError, AttributeError):
            return HostReply(error="invalid_response")
        try:
            if response.get("status") != "completed":
                raise ValueError("incomplete")
            content = [part for item in response.get("output") or [] if isinstance(item, dict)
                       and item.get("type") == "message" for part in item.get("content") or []
                       if isinstance(part, dict)]
            if any(part.get("type") == "refusal" for part in content):
                # A refusal is named as on the other hosts and not repeated (VER-015); its text never is.
                return HostReply(usd=usd, error=STOP_FAILURES["refusal"], usage=usage)
            if len(content) != 1 or content[0].get("type") != "output_text":
                raise ValueError("ambiguous output")
            step = strict_json(content[0]["text"])
        except (ValueError, KeyError, TypeError, AttributeError):
            return HostReply(usd=usd, error="invalid_response", usage=usage)
        return HostReply(step=step, usd=usd, usage=usage)
