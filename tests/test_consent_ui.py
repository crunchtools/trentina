"""The consent page's two rough edges, and the rule that they fail soft.

A double-submitted consent form used to render a bare `<h1>Error</h1>` with a
400 — a dead end, to a user whose login had in fact already succeeded. These
tests pin the replacement page, the client-side guard that stops the common
case, and the property that matters more than either: when the markup is not
what we expected, the original bytes go out untouched. A cosmetic repair must
never be able to break a login.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
from html.parser import HTMLParser
from typing import Any

from fastmcp.server.auth.oauth_proxy.ui import create_consent_html

from trentina.gateway.consent_ui import CONSENT_CSP, ConsentUsability

_CONSENT_PAGE = (
    "<html><body><form id='consentForm' method='POST' action=''>"
    "<button type='submit' name='action' value='approve'>Allow Access</button>"
    "</form></body></html>"
)

_SPENT_PAGE = "<h1>Error</h1><p>Invalid or expired consent token</p>"

_CSRF_MISMATCH_PAGE = (
    "<h1>Error</h1><p>Authorization session mismatch. Please try authenticating again.</p>"
)


def _app(status: int, body: str, content_type: str = "text/html") -> Any:
    async def inner(_scope: Any, _receive: Any, send: Any) -> None:
        payload = body.encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", content_type.encode()),
                    (b"content-length", str(len(payload)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})

    return inner


async def _drive(app: Any, method: str) -> tuple[int, str, dict[bytes, bytes]]:
    status = 0
    headers: dict[bytes, bytes] = {}
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            headers.update({k.lower(): v for k, v in message.get("headers", [])})
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app({"type": "http", "method": method}, receive, send)
    return status, b"".join(chunks).decode(), headers


class TestSpentToken:
    async def test_double_submit_gets_an_explanation_not_a_dead_end(self) -> None:
        wrapped = ConsentUsability(_app(400, _SPENT_PAGE))

        status, body, _ = await _drive(wrapped, "POST")

        assert status == 400
        assert "Invalid or expired consent token" not in body
        assert "already handled" in body
        # The two things a stranded user needs to know.
        assert "close this tab" in body
        assert "start the sign-in again" in body

    async def test_content_length_matches_the_replacement(self) -> None:
        """A stale content-length truncates the page in the browser."""
        wrapped = ConsentUsability(_app(400, _SPENT_PAGE))

        _, body, headers = await _drive(wrapped, "POST")

        assert int(headers[b"content-length"]) == len(body.encode())

    async def test_the_csrf_mismatch_page_is_left_alone(self) -> None:
        """A 403 session mismatch is a possible forgery, not a double-click.
        Reassuring that user with 'nothing is wrong' would be a lie."""
        wrapped = ConsentUsability(_app(403, _CSRF_MISMATCH_PAGE))

        status, body, _ = await _drive(wrapped, "POST")

        assert status == 403
        assert body == _CSRF_MISMATCH_PAGE

    async def test_a_different_400_is_left_alone(self) -> None:
        wrapped = ConsentUsability(_app(400, "<h1>Error</h1><p>Invalid or expired transaction</p>"))

        _, body, _ = await _drive(wrapped, "POST")

        assert "Invalid or expired transaction" in body


class TestSubmitGuard:
    async def test_the_form_is_given_a_double_submit_guard(self) -> None:
        wrapped = ConsentUsability(_app(200, _CONSENT_PAGE))

        status, body, _ = await _drive(wrapped, "GET")

        assert status == 200
        assert "consentForm" in body
        assert "disabled = true" in body
        # The original markup survives; the guard is added, not substituted.
        assert "Allow Access" in body

    async def test_the_guard_runs_after_the_submit_is_dispatched(self) -> None:
        """Disabling the buttons synchronously would cancel the very submit
        that triggered it, and the approve/deny value would never be sent."""
        wrapped = ConsentUsability(_app(200, _CONSENT_PAGE))

        _, body, _ = await _drive(wrapped, "GET")

        assert "setTimeout" in body

    async def test_a_page_without_a_form_is_left_alone(self) -> None:
        wrapped = ConsentUsability(_app(200, "<html><body>nothing here</body></html>"))

        _, body, _ = await _drive(wrapped, "GET")

        assert body == "<html><body>nothing here</body></html>"

    async def test_a_redirect_is_left_alone(self) -> None:
        """The success path is a 302 to the upstream authorize URL."""
        wrapped = ConsentUsability(_app(302, ""))

        status, body, _ = await _drive(wrapped, "POST")

        assert status == 302
        assert body == ""


class TestFailSoft:
    async def test_undecodable_bytes_pass_through_untouched(self) -> None:
        async def inner(_scope: Any, _receive: Any, send: Any) -> None:
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"image/png")],
                }
            )
            await send({"type": "http.response.body", "body": b"\x89PNG\xff\xfe"})

        captured: list[bytes] = []

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.body":
                captured.append(message.get("body", b""))

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        await ConsentUsability(inner)({"type": "http", "method": "GET"}, receive, send)

        assert captured == [b"\x89PNG\xff\xfe"]

    async def test_a_non_http_scope_is_delegated_unchanged(self) -> None:
        seen: list[str] = []

        async def inner(scope: Any, _receive: Any, _send: Any) -> None:
            seen.append(scope["type"])

        await ConsentUsability(inner)({"type": "lifespan"}, None, None)

        assert seen == ["lifespan"]


def _fastmcp_consent_page(csp_policy: str | None) -> str:
    """fastmcp's own consent page; `None` is its default policy."""
    return create_consent_html(
        client_id="c",
        redirect_uri="https://client.example/callback",
        scopes=["openid"],
        txn_id="t",
        csrf_token="x",
        client_name="Example Client",
        server_name="trentina",
        csp_policy=csp_policy,
    )


def _meta_policy(page: str) -> str:
    found = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)"', page)
    assert found, "fastmcp no longer renders its policy as a meta tag"
    return html.unescape(found.group(1))


class _Scripts(HTMLParser):
    """Every inline script body on a page, as the browser would hash it."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.bodies: list[str] = []
        self._inside = False

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag == "script":
            self._inside = True
            self.bodies.append("")

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._inside = False

    def handle_data(self, data: str) -> None:
        if self._inside:
            self.bodies[-1] += data


def _script_hashes(page: str) -> set[str]:
    scripts = _Scripts()
    scripts.feed(page)
    return {
        f"'sha256-{base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()}'"
        for body in scripts.bodies
    }


class TestConsentPolicy:
    """CONSENT_CSP is a hand copy of fastmcp's default plus one script hash
    (#974). These pin both halves, so a fastmcp upgrade that moves its default
    fails here instead of drifting silently."""

    async def _served(self) -> str:
        wrapped = ConsentUsability(_app(200, _fastmcp_consent_page(CONSENT_CSP)))
        _, body, _ = await _drive(wrapped, "GET")
        return body

    async def test_it_is_fastmcps_default_plus_the_guard_hash(self) -> None:
        default = _meta_policy(_fastmcp_consent_page(None))
        guard = _script_hashes(await self._served())
        assert len(guard) == 1

        assert f"{default}; script-src {guard.pop()}" == CONSENT_CSP

    async def test_the_hash_admits_exactly_the_scripts_served(self) -> None:
        served = await self._served()
        assert _meta_policy(served) == CONSENT_CSP

        directives = dict(d.strip().split(" ", 1) for d in CONSENT_CSP.split(";"))
        assert set(directives["script-src"].split()) == _script_hashes(served)

    def test_no_directive_admits_inline_script_wholesale(self) -> None:
        directives = dict(d.strip().split(" ", 1) for d in CONSENT_CSP.split(";"))
        for name in ("script-src", "default-src"):
            assert "'unsafe-inline'" not in directives[name]
            assert "'unsafe-eval'" not in directives[name]
