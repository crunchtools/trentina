"""A lone surrogate in a tool response is judged by L3, not dropped (#966).

A Python str can hold ``"\\ud83d"`` (from JSON, or an emoji cut in half). Strict
UTF-8 encoding raises on it, and httpx encodes a ``json=`` body strictly. The
whole judging path runs for real here, L1 through the Gemini driver; only the
L2 model and the network are faked.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from pydantic import SecretStr

from trentina import orchestrator
from trentina.gateway.profile import AuthConfig, Backend, Profile
from trentina.orchestrator import scan_tool_response
from trentina.quarantine.classifier import ClassifierResult

LONE = "\ud83d"
CLEAN = {"injection_detected": False, "risk_level": "low", "summary": "nothing found"}


def _profile() -> Profile:
    profile = Profile(
        name="alpha",
        short_names=False,
        auth=AuthConfig(bearer_token_env="X"),
        backends={"shared": Backend(url="http://mcp-shared:8000/mcp", tools_allow=["*"])},
    )
    profile.auth.bearer_token = SecretStr("alpha-bearer")
    return profile


@pytest.mark.usefixtures("standalone_l3")
class TestLoneSurrogateEndToEnd:
    """The response is judged by a real L3 call whose body is well-formed."""

    async def test_response_is_judged_by_l3_with_a_replacement_char(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sent: list[httpx.Request] = []

        async def _answer(_self: httpx.AsyncClient, request: httpx.Request, **_kw: Any) -> Any:
            sent.append(request)
            reply = {"candidates": [{"content": {"parts": [{"text": json.dumps(CLEAN)}]}}]}
            return httpx.Response(200, json=reply, request=request)

        monkeypatch.setattr("httpx.AsyncClient.send", _answer)
        real_defend = orchestrator.defend
        verdicts: list[Any] = []

        async def _spy(*args: Any, **kwargs: Any) -> Any:
            verdicts.append(await real_defend(*args, **kwargs))
            return verdicts[-1]

        benign = ClassifierResult("BENIGN", 0.01, 1.0)
        with (
            patch("trentina.orchestrator.defend", _spy),
            patch("trentina.defense.classify_async", AsyncMock(return_value=benign)),
        ):
            decision = await scan_tool_response(
                profile=_profile(),
                backend_name="shared",
                tool_name="get_doc",
                content_blocks=[{"type": "text", "text": f"cut emoji {LONE} in the middle"}],
                structured_content=None,
            )

        assert not decision.blocked
        assert len(verdicts) == 1
        assessment = verdicts[0].l3_assessment
        assert assessment is not None
        assert not assessment.get("l3_unavailable"), assessment
        assert assessment["injection_detected"] is False
        assert sent, "L3 never reached the provider"
        body = sent[0].content.decode("utf-8")
        assert "\ufffd" in body
        assert LONE not in body
