"""A lone surrogate in the content under judgment still reaches the judge (#966).

httpx serialises ``json=`` with ``ensure_ascii=False`` and encodes it strictly,
so these route through a MockTransport: the real encode runs, and what would
have gone on the wire is what is checked.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from trentina.errors import QuarantineAgentError
from trentina.quarantine import agent
from trentina.quarantine.providers.anthropic import AnthropicProvider
from trentina.quarantine.providers.base import Provider, well_formed
from trentina.quarantine.providers.gemini import GeminiProvider
from trentina.quarantine.providers.ollama import OllamaProvider
from trentina.quarantine.providers.openai import OpenAIProvider

_REAL_CLIENT = httpx.AsyncClient
LONE = "cut emoji \ud83d here"

ANSWERS: dict[type[Provider], dict[str, Any]] = {
    GeminiProvider: {
        "candidates": [{"content": {"parts": [{"text": "ok"}]}}],
        "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1},
    },
    OpenAIProvider: {
        "choices": [{"message": {"content": "ok"}}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1},
    },
    AnthropicProvider: {
        "content": [{"type": "text", "text": "ok"}],
        "usage": {"input_tokens": 1, "output_tokens": 1},
    },
    OllamaProvider: {
        "message": {"role": "assistant", "content": "ok"},
        "prompt_eval_count": 1,
        "eval_count": 1,
    },
}


def _route(monkeypatch: pytest.MonkeyPatch, answer: dict[str, Any], sent: list[bytes]) -> None:
    def handle(req: httpx.Request) -> httpx.Response:
        sent.append(req.content)
        return httpx.Response(200, json=answer)

    def factory(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        return _REAL_CLIENT(*args, transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)


def test_well_formed_scrubs_every_string_one_for_one() -> None:
    body = {"k\udc00": ["a\ud800b", {"n": 1, "s": "\udfff"}], "t": 0.1}
    assert well_formed(body) == {"k�": ["a�b", {"n": 1, "s": "�"}], "t": 0.1}
    assert well_formed({"x": "fine 😀"}) == {"x": "fine 😀"}


@pytest.mark.parametrize(
    "provider",
    [
        GeminiProvider(api_key="k", model="m"),
        OpenAIProvider(api_key="k"),
        AnthropicProvider(api_key="k"),
        OllamaProvider(),
    ],
    ids=lambda p: type(p).__name__,
)
async def test_driver_posts_well_formed_utf8(
    provider: Provider, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[bytes] = []
    _route(monkeypatch, ANSWERS[type(provider)], sent)
    result = await provider.generate(f"sys {LONE}", LONE)
    assert result.text == "ok"
    wire = sent[0].decode("utf-8")
    assert "cut emoji � here" in wire
    assert "\\ud83d" not in wire


async def test_openrouter_search_posts_well_formed_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[bytes] = []
    _route(monkeypatch, {"choices": []}, sent)
    # The answer is refused, but as a provider failure, after the request went.
    with pytest.raises(QuarantineAgentError):
        await agent._search_openrouter(LONE, 3, "k")
    body = json.loads(sent[0].decode("utf-8"))
    assert "cut emoji � here" in json.dumps(body, ensure_ascii=False)
