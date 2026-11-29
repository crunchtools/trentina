"""Every HTML page this gateway serves wears the one Trentina look.

Two families of page reach a person: Trentina's own (approval, backend
sign-in), drawn by ``page.render``, and fastmcp's OAuth proxy pages (consent,
"Client Not Registered", the IdP callback's errors, the bare ``<h1>Error</h1>``
fragments), which ``consent_ui.brand`` dresses on the way out. These tests
walk every route both families mount, drive the real handlers to each page
they draw, and hold every ``text/html`` answer to the same marks: the inline
mark and the shared tokens present, nothing of fastmcp's look left, and no
word fastmcp wrote lost on the way.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
from collections.abc import Iterator
from typing import Any
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from fastmcp.utilities.ui import FASTMCP_LOGO_URL
from starlette.applications import Starlette
from starlette.testclient import TestClient

from trentina.gateway import consent_ui, page
from trentina.gateway.loader import GatewayConfig
from trentina.gateway.mark import MARK_DATA_URI
from trentina.gateway.profile import AuthConfig, OAuthConfig, Profile

BASE = "https://mcp.example.com"
CALLBACK = "http://localhost:33418/callback"
HTML = {"accept": "text/html"}


def assert_trentina(body: str) -> None:
    """The look, and none of fastmcp's."""
    assert MARK_DATA_URI in body
    assert page.TOKENS in body
    assert FASTMCP_LOGO_URL not in body
    assert "gofastmcp.com/assets" not in body
    assert 'alt="FastMCP"' not in body


def _visible_words(body: str) -> list[str]:
    """What a reader sees: tags, styles and the mark taken out."""
    body = re.sub(r"<(style|script)[^>]*>.*?</\1[^>]*>", " ", body, flags=re.S | re.I)
    return re.sub(r"<[^>]+>", " ", body).split()


# -- fastmcp's OAuth proxy -----------------------------------------------------


@pytest.fixture
def proxy() -> Iterator[TestClient]:
    """The real provider's routes, wrapped as the gateway wraps them."""
    from trentina import _build_oauth_context

    profile = Profile(
        name="gemini-web",
        auth=AuthConfig(bearer_token_env="A"),
        oauth=OAuthConfig(enabled=True, allowed_emails=["alice@example.com"]),
    )
    env = {
        "TRENTINA_OAUTH_GOOGLE_CLIENT_ID": "cid",
        "TRENTINA_OAUTH_GOOGLE_CLIENT_SECRET": "secret",
        "TRENTINA_OAUTH_BASE_URL": BASE,
    }
    with patch.dict("os.environ", env, clear=False):
        ctx = _build_oauth_context(GatewayConfig(profiles={"gemini-web": profile}))
    assert ctx is not None
    ctx.provider.set_mcp_path("/mcp-internal-deadbeef")
    app = Starlette(routes=list(ctx.provider.get_routes("/mcp-internal-deadbeef")))
    with TestClient(app, base_url=BASE, follow_redirects=False) as client:
        yield client


def _consent_url(client: TestClient) -> str:
    """Register a client and start a flow; returns the /consent URL it lands on."""
    reg = client.post(
        "/register",
        json={
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "Claude",
        },
    )
    assert reg.status_code == 201, reg.text
    verifier = "v" * 64
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    started = client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": reg.json()["client_id"],
            "redirect_uri": CALLBACK,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "s",
            "resource": f"{BASE}/gateway/gemini-web/mcp",
        },
        headers=HTML,
    )
    assert started.status_code in (302, 303, 307), started.text
    location = started.headers["location"]
    assert urlsplit(location).path == "/consent"
    return location


#: A well-formed /authorize from a client nobody registered.
_UNKNOWN_CLIENT = {
    "client_id": "nobody",
    "redirect_uri": CALLBACK,
    "response_type": "code",
    "code_challenge": "c" * 43,
    "code_challenge_method": "S256",
}


class TestFastmcpPages:
    def test_the_consent_page(self, proxy: TestClient) -> None:
        resp = proxy.get(_consent_url(proxy), headers=HTML)
        assert resp.status_code == 200
        assert_trentina(resp.text)
        for words in (
            "Application Access Request",
            "Credentials will be sent to:",
            "Advanced Details",
            "Allow Access",
            "Deny",
            "Why am I seeing this?",
        ):
            assert words in resp.text
        assert CALLBACK in resp.text
        # Both decisions are still posted, under the names fastmcp reads.
        assert 'name="action" value="approve"' in resp.text
        assert 'name="action" value="deny"' in resp.text
        assert 'name="csrf_token"' in resp.text

    def test_the_help_link_is_in_the_flow_and_cannot_cover_deny(self, proxy: TestClient) -> None:
        """fastmcp fixes it to the bottom-right corner, which on a phone is
        exactly where Deny is. The overlay must put it back in the flow;
        ``tests/browser`` measures the boxes at 400 pixels."""
        body = proxy.get(_consent_url(proxy), headers=HTML).text
        overlay = body.rindex(page.FASTMCP_STYLES)
        fixed = body.index("position: fixed")
        assert fixed < overlay, "the overlay must come after fastmcp's own rule"
        assert ".help-link-container{position:static" in page.FASTMCP_STYLES

    def test_the_served_policy_admits_the_submit_guard(self, proxy: TestClient) -> None:
        """#974: fastmcp's default policy had no script-src, so the guard
        consent_ui injects was refused by the browser and never ran. The
        hash is taken from the page as served, not from the constant."""
        body = proxy.get(_consent_url(proxy), headers=HTML).text
        scripts = re.findall(r"<script[^>]*>(.*?)</script[^>]*>", body, flags=re.S | re.I)
        assert len(scripts) == 1
        meta = re.search(r'http-equiv="Content-Security-Policy" content="([^"]*)"', body)
        assert meta is not None
        policy = html.unescape(meta.group(1))
        digest = base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode()
        assert f"script-src 'sha256-{digest}'" in policy
        assert "unsafe-inline" not in policy.split("script-src", 1)[1]
        assert policy.startswith("default-src 'none'")
        # The provider passes consent_ui's policy, not fastmcp's default.
        assert policy == consent_ui.CONSENT_CSP

    def test_a_spent_consent_token(self, proxy: TestClient) -> None:
        location = _consent_url(proxy)
        txn = parse_qs(urlsplit(location).query)["txn_id"][0]
        proxy.get(location, headers=HTML)
        resp = proxy.post(
            location,
            data={"txn_id": txn, "csrf_token": "spent", "submit": "true", "action": "approve"},
            headers=HTML,
        )
        assert resp.status_code in (400, 403)
        assert_trentina(resp.text)

    def test_client_not_registered(self, proxy: TestClient) -> None:
        resp = proxy.get(
            "/authorize",
            params=_UNKNOWN_CLIENT,
            headers=HTML,
        )
        assert resp.status_code == 400
        assert_trentina(resp.text)
        assert "Client Not Registered" in resp.text
        assert "was not found in the server's client registry" in resp.text
        assert "Why am I seeing this?" in resp.text

    def test_client_not_registered_stays_json_for_a_program(self, proxy: TestClient) -> None:
        resp = proxy.get(
            "/authorize",
            params=_UNKNOWN_CLIENT,
            headers={"accept": "application/json"},
        )
        assert resp.status_code == 400
        assert resp.headers["content-type"].startswith("application/json")
        assert MARK_DATA_URI not in resp.text

    @pytest.mark.parametrize(
        "params",
        [
            {},
            {"state": "unknown", "code": "c"},
            {"error": "access_denied", "state": "unknown"},
        ],
    )
    def test_the_idp_callback_errors(self, proxy: TestClient, params: dict[str, str]) -> None:
        resp = proxy.get("/auth/callback", params=params, headers=HTML)
        assert resp.status_code >= 400
        assert resp.headers["content-type"].startswith("text/html")
        assert_trentina(resp.text)

    def test_a_bare_consent_error(self, proxy: TestClient) -> None:
        resp = proxy.get("/consent", headers=HTML)
        assert resp.status_code == 400
        assert_trentina(resp.text)
        assert "Invalid or expired transaction" in resp.text

    def test_every_route_is_walked(self, proxy: TestClient) -> None:
        """A bare GET of every route fastmcp mounts: whatever answers in
        HTML, now or after an upgrade adds a page, wears the look."""
        app: Any = proxy.app
        seen = 0
        for route in app.routes:
            if "{" in route.path:
                continue
            for method in sorted(route.methods or {"GET"}):
                if method == "HEAD":
                    continue
                resp = proxy.request(method, route.path, headers=HTML)
                if resp.headers.get("content-type", "").startswith("text/html"):
                    assert_trentina(resp.text)
                    seen += 1
        assert seen >= 3  # /authorize, /consent and the callback at least


class TestBrand:
    def test_no_word_fastmcp_wrote_is_lost(self, proxy: TestClient) -> None:
        """Rebuild the page unbranded and compare what a person reads."""
        from fastmcp.server.auth.oauth_proxy.ui import create_consent_html

        stock = create_consent_html(
            client_id="c",
            redirect_uri=CALLBACK,
            scopes=["openid"],
            txn_id="t",
            csrf_token="x",
            client_name="Claude",
            server_name="trentina",
        )
        branded = consent_ui.brand(stock)
        assert branded is not None
        assert _visible_words(branded) == _visible_words(stock)
        assert_trentina(branded)

    def test_it_leaves_a_trentina_page_alone(self) -> None:
        assert consent_ui.brand(page.render("t", "<h1>Error</h1>")) is None

    def test_unknown_markup_passes_through(self) -> None:
        assert consent_ui.brand('{"error": "invalid_request"}') is None
        assert consent_ui.brand("plain words") is None

    def test_the_bare_fragment_keeps_its_words(self) -> None:
        fragment = "<h1>Error</h1><p>Invalid redirect URI</p>"
        branded = consent_ui.brand(fragment)
        assert branded is not None
        assert fragment in branded
        assert_trentina(branded)

    def test_the_spent_token_page_wears_the_sheet(self) -> None:
        assert_trentina(consent_ui._ALREADY_APPROVED_PAGE)
        assert "This request was already handled" in consent_ui._ALREADY_APPROVED_PAGE


# -- Trentina's own pages ------------------------------------------------------


@pytest.fixture
def approval(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    from fastmcp import FastMCP

    from trentina.gateway import approval_routes

    monkeypatch.delenv("TRENTINA_APPROVAL_PASSWORD_HASH", raising=False)
    mcp = FastMCP("t")
    approval_routes.register_approval_routes(mcp)
    app = Starlette(routes=mcp._additional_http_routes)
    return TestClient(app, base_url="https://gw.example", follow_redirects=False)


@pytest.fixture
def backend_pages(server: Any, profiles: dict[str, Profile]) -> TestClient:
    from fastmcp import FastMCP

    from trentina.gateway import backend_oauth

    del server, profiles  # the store and live config the pages read
    mcp = FastMCP("t")
    backend_oauth.register_backend_oauth_routes(mcp)
    app = Starlette(routes=mcp._additional_http_routes)
    return TestClient(app, base_url="https://gw.example", follow_redirects=False)


def _walk(client: TestClient) -> int:
    app: Any = client.app
    seen = 0
    for route in app.routes:
        for method in sorted(route.methods or {"GET"}):
            if method == "HEAD":
                continue
            resp = client.request(method, route.path, headers=HTML)
            if resp.headers.get("content-type", "").startswith("text/html"):
                assert_trentina(resp.text)
                seen += 1
    return seen


class TestTrentinaPages:
    def test_every_approval_route(self, approval: TestClient) -> None:
        assert _walk(approval) >= 2  # /approve and /approve/setup

    def test_every_backend_sign_in_route(self, backend_pages: TestClient) -> None:
        assert _walk(backend_pages) >= 3  # start, callback, done
