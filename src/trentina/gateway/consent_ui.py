"""Repairs and the Trentina look for FastMCP's OAuth pages, applied on the way out.

Submitting the consent form twice produced a hard dead end:

    21:17:00  POST /consent?txn_id=...  302   <- approval succeeded
    21:17:03  POST /consent?txn_id=...  400   <- same token, "Invalid or
                                                  expired consent token"

The single-use CSRF token is correct — it is the replay and cross-site-forgery
defence and it stays exactly as it is. What was wrong is what the second
submit *showed*: a bare `<h1>Error</h1>` with no statement of what happened
and no way forward, to a user whose login had in fact already succeeded. A
double-click, or a back-then-resubmit, was enough to reach it. See #156.

So: stop the common case client-side by disabling the buttons on first submit,
and when a spent token does arrive, say what happened.

Both are done by patching the rendered response rather than by overriding
`_submit_consent`. Two reasons. The handler is a `ConsentMixin` method wound
through cookie state, legacy-token fallbacks and the double-submit check;
reimplementing it here would be a second copy to keep in step on every fastmcp
upgrade. And the alternative repair the issue offers — redirecting a spent
token to the upstream authorize URL — would have to run BEFORE the CSRF check
in order to help, which is a change to the security logic in exchange for
saving one click. The explanatory page was the other option named, it costs
nothing, and it leaves the defence untouched.

Every patch here fails soft. If the markup a hook looks for is not found, the
original bytes go out unchanged: a cosmetic repair must never be able to break
a login.

`brand` is the third patch, and it runs on every OAuth-proxy route rather than
only /consent: fastmcp's consent page, its "Client Not Registered" page on
/authorize and its IdP-callback error pages all render through one
`create_page` with a remote FastMCP logo and no style hook. `brand` swaps the
logo for the inline mark and appends `page.FASTMCP_STYLES`; a bare
`<h1>Error</h1>` fragment, which fastmcp sends with no document at all, goes
onto `page.render`'s sheet as it is. Wording, forms and status are untouched.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
from collections.abc import Callable
from typing import Any

from ..logsafe import exc_kind, exc_where
from . import page
from .mark import MARK_DATA_URI

logger = logging.getLogger(__name__)

#: Disables both buttons as soon as the form is submitted, and lets the submit
#: proceed. `submitter` carries which button was pressed, so the form still
#: posts approve-vs-deny correctly; disabling the controls only stops a SECOND
#: post. Inert if scripting is off — the server-side page below is what covers
#: that case, which is why this is the convenience and not the fix.
_GUARD_SCRIPT = """
(function () {
  var form = document.getElementById('consentForm');
  if (!form) { return; }
  form.addEventListener('submit', function () {
    setTimeout(function () {
      var buttons = form.querySelectorAll('button[type="submit"]');
      for (var i = 0; i < buttons.length; i++) { buttons[i].disabled = true; }
    }, 0);
  });
})();
"""

_SUBMIT_GUARD = f"<script>{_GUARD_SCRIPT}</script>"

#: The consent page's policy: fastmcp's default plus the guard above, allowed
#: by its hash and nothing else. fastmcp's own default has no `script-src`, so
#: `default-src 'none'` refused the guard and it never ran (#974).
CONSENT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; "
    "base-uri 'none'; script-src "
    f"'sha256-{base64.b64encode(hashlib.sha256(_GUARD_SCRIPT.encode()).digest()).decode()}'"
)

#: What the SDK renders for a spent or bogus CSRF token. Matched as a
#: substring so a surrounding markup change does not silently stop the
#: replacement; if the SENTENCE changes, the patch stops applying and the
#: original page is served, which is the safe direction.
_SPENT_CONSENT_MARKER = "Invalid or expired consent token"

_ALREADY_APPROVED_PAGE = page.render(
    "Already approved",
    """<h1>This request was already handled</h1>
<p>
  The approval form was submitted more than once — usually a double-click or
  a page refresh. Each consent form can only be submitted once, so this
  second submission was not accepted.
</p>
<p>Nothing is wrong, and nothing was approved twice. What to do next:</p>
<ul>
  <li>
    If your application is already signed in, you are done — close this tab.
  </li>
  <li>
    If it is not, start the sign-in again from the application. A fresh
    request will bring you back here.
  </li>
</ul>
<p class="note">
  Do not use the browser's back button to resubmit this form; it will land
  on this page again.
</p>""",
)

#: fastmcp's logo, exactly as ``fastmcp.utilities.ui.create_logo`` writes it,
#: whatever icon and alt text it was given.
_FASTMCP_LOGO = re.compile(r'<img src="[^"]*" alt="[^"]*" class="logo" />')

#: A response fastmcp sends as a fragment with no document around it.
_BARE_ERROR = re.compile(r"\A\s*<h1>")


def brand(text: str) -> str | None:
    """``text`` in the Trentina look, or None when it is not fastmcp's page.

    Only presentation changes: the logo, the styles, and a document around a
    bare fragment. Every word, form field and link fastmcp wrote stays.
    """
    if MARK_DATA_URI in text:
        return None
    if _BARE_ERROR.match(text) and "<html" not in text.lower():
        return page.render("Error", text)
    if "</head>" not in text:
        return None
    text = _FASTMCP_LOGO.sub(page.mark("logo"), text, count=1)
    return text.replace("</head>", f"<style>{page.TOKENS}{page.FASTMCP_STYLES}</style></head>", 1)


def _patch_html(body: bytes, method: str, status: int, content_type: str) -> bytes | None:
    """Return replacement bytes for one consent response, or None to pass through."""
    del content_type
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if method == "POST" and status == 400 and _SPENT_CONSENT_MARKER in text:
        return _ALREADY_APPROVED_PAGE.encode()

    if method == "GET" and status == 200 and "</form>" in text:
        return text.replace("</form>", "</form>" + _SUBMIT_GUARD, 1).encode()

    return None


def _brand_html(body: bytes, method: str, status: int, content_type: str) -> bytes | None:
    """`brand` for one response: HTML only, so a JSON error passes untouched."""
    del method, status
    if not content_type.startswith("text/html"):
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    branded = brand(text)
    return None if branded is None else branded.encode()


#: (body, method, status, content type) -> replacement bytes, or None.
Patch = Callable[[bytes, str, int, str], "bytes | None"]


class HtmlRewrite:
    """ASGI wrapper that hands one buffered response to a `Patch`.

    Buffers the response. Safe here for the same reason the metadata patch
    buffers: the OAuth pages are a few kilobytes of HTML and nothing on these
    routes streams.
    """

    __slots__ = ("_inner", "_patch")

    def __init__(self, inner: Any, patch: Patch) -> None:
        self._inner = inner
        self._patch = patch

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self._inner(scope, receive, send)
            return

        method = scope.get("method", "")
        start_message: dict[str, Any] | None = None
        chunks: list[bytes] = []

        async def capture(message: dict[str, Any]) -> None:
            nonlocal start_message
            if message["type"] == "http.response.start":
                start_message = message
                return
            if message["type"] != "http.response.body":
                await send(message)
                return
            chunks.append(message.get("body", b""))
            if message.get("more_body"):
                return
            await self._flush(start_message, b"".join(chunks), method, send)

        await self._inner(scope, receive, capture)

    async def _flush(
        self, start: dict[str, Any] | None, body: bytes, method: str, send: Any
    ) -> None:
        if start is None:
            return

        content_type = ""
        for name, value in start.get("headers", []):
            if name.lower() == b"content-type":
                content_type = value.decode("latin-1").lower()
        try:
            replacement = self._patch(body, method, int(start.get("status", 0)), content_type)
        except Exception as exc:
            # The page carries the registering client's own name (#262).
            logger.warning(
                "oauth page: could not patch it — serving the original: %s at %s",
                exc_kind(exc),
                exc_where(exc),
            )
            await self._passthrough(start, body, send)
            return

        if replacement is None:
            await self._passthrough(start, body, send)
            return

        headers = [
            (name, value)
            for name, value in start.get("headers", [])
            if name.lower() != b"content-length"
        ]
        headers.append((b"content-length", str(len(replacement)).encode()))
        await send({**start, "headers": headers})
        await send({"type": "http.response.body", "body": replacement})

    @staticmethod
    async def _passthrough(start: dict[str, Any], body: bytes, send: Any) -> None:
        """Emit the response exactly as the handler produced it."""
        await send(start)
        await send({"type": "http.response.body", "body": body})


class ConsentUsability(HtmlRewrite):
    """The consent page's two rough edges: the submit guard and a spent token."""

    __slots__ = ()

    def __init__(self, inner: Any) -> None:
        super().__init__(inner, _patch_html)


class TrentinaLook(HtmlRewrite):
    """Every OAuth-proxy route's HTML in the Trentina look (see `brand`)."""

    __slots__ = ()

    def __init__(self, inner: Any) -> None:
        super().__init__(inner, _brand_html)
