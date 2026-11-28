"""fastmcp's consent page, in the Trentina look, on a phone-width screen.

fastmcp pins "Why am I seeing this?" to the bottom-right corner with
``position: fixed``. On a narrow screen that corner is where Deny is, so the
link sat on top of the button and hid it: a consent page whose refusal cannot
be tapped. ``page.FASTMCP_STYLES`` puts the link back in the flow; this
measures, in real Chrome at 400 pixels, that both buttons are what a tap at
their centre lands on and that nothing else overlaps them.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any
from urllib.parse import urlencode

import httpx
import pytest

from trentina.gateway.mark import MARK_DATA_URI

CALLBACK = "https://claude.ai/api/mcp/auth_callback"


def _authorize_url(base: str) -> str:
    """Register a client the way Claude does; the /authorize link it opens."""
    reg = httpx.post(
        f"{base}/register",
        json={
            "redirect_uris": [CALLBACK],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "client_name": "Claude",
        },
    )
    assert reg.status_code == 201, reg.text
    challenge = base64.urlsafe_b64encode(hashlib.sha256(b"v" * 64).digest()).rstrip(b"=").decode()
    query = {
        "response_type": "code",
        "client_id": reg.json()["client_id"],
        "redirect_uri": CALLBACK,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "s",
        "resource": f"{base}/gateway/gemini-web/mcp",
    }
    return f"{base}/authorize?{urlencode(query)}"


_TAPPABLE = """(selector) => {
    const el = document.querySelector(selector);
    const box = el.getBoundingClientRect();
    el.scrollIntoView({block: "center"});
    const now = el.getBoundingClientRect();
    const hit = document.elementFromPoint(now.x + now.width / 2, now.y + now.height / 2);
    return {width: box.width, height: box.height, hit: hit === el || el.contains(hit)};
}"""

_OVERLAP = """([a, b]) => {
    const r = document.querySelector(a).getBoundingClientRect();
    const s = document.querySelector(b).getBoundingClientRect();
    return !(r.right <= s.left || s.right <= r.left || r.bottom <= s.top || s.bottom <= r.top);
}"""


@pytest.mark.parametrize("width", [400, 360, 1280])
def test_both_decisions_can_be_tapped(browser: Any, oauth_proxy: str, width: int) -> None:
    context = browser.new_context(viewport={"width": width, "height": 740})
    tab = context.new_page()
    try:
        tab.goto(_authorize_url(oauth_proxy))
        assert "/consent" in tab.url
        assert tab.locator("h1").inner_text() == "Application Access Request"
        assert tab.locator("img.logo").get_attribute("src") == MARK_DATA_URI
        for button in (".btn-approve", ".btn-deny"):
            tappable = tab.evaluate(_TAPPABLE, button)
            assert tappable["width"] > 0 and tappable["height"] > 0
            assert tappable["hit"], f"{button} is covered at {width}px"
            assert not tab.evaluate(_OVERLAP, [".help-link", button])
        position = tab.evaluate(
            "getComputedStyle(document.querySelector('.help-link-container')).position"
        )
        assert position == "static"
    finally:
        context.close()


def test_the_page_draws_the_trentina_sheet(browser: Any, oauth_proxy: str) -> None:
    context = browser.new_context(viewport={"width": 400, "height": 740})
    tab = context.new_page()
    try:
        tab.goto(_authorize_url(oauth_proxy))
        ground = tab.evaluate("getComputedStyle(document.body).backgroundColor")
        sheet = tab.evaluate(
            "getComputedStyle(document.querySelector('.container')).backgroundColor"
        )
        assert ground == "rgb(230, 217, 188)"  # --ground
        assert sheet == "rgb(244, 230, 199)"  # --sheet
    finally:
        context.close()


def test_the_submit_guard_is_not_refused(browser: Any, oauth_proxy: str) -> None:
    """#974: the policy must admit consent_ui's guard. Chrome reports a refused
    inline script as a console error naming the Content Security Policy."""
    context = browser.new_context(viewport={"width": 400, "height": 740})
    tab = context.new_page()
    refused: list[str] = []
    tab.on(
        "console",
        lambda m: refused.append(m.text) if "Content Security Policy" in m.text else None,
    )
    try:
        tab.goto(_authorize_url(oauth_proxy))
        assert "/consent" in tab.url
        tab.wait_for_load_state("load")
        assert refused == []
    finally:
        context.close()
