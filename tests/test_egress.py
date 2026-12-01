"""The egress guard (#260): fetch must not reach the network it sits on.

Production answered ``fetch_tool http://127.0.0.1:8019/health`` with the
gateway's own health JSON. Every case here is refused with a closed-set
reason, and no refusal names the address it refused.
"""

from __future__ import annotations

import asyncio
import ssl
import threading
from typing import Any

import httpcore
import httpx
import pytest

from tests.egress_harness import PUBLIC_ADDRESS, route
from trentina import config as config_mod
from trentina.client import fetch_url
from trentina.errors import BlockedSourceError, EgressRefusedError
from trentina.gateway.errors import BackendCallError
from trentina.modes import Mode
from trentina.outcomes import Outcome, classify_exception
from trentina.reach import egress

OK_RESPONSE = [
    b"HTTP/1.1 200 OK\r\n",
    b"Content-Type: text/plain\r\n",
    b"Content-Length: 2\r\n",
    b"\r\n",
    b"ok",
]


def _unreachable(_request: httpx.Request) -> httpx.Response:
    raise AssertionError("a refused URL must never be requested")


async def _refusal(url: str) -> EgressRefusedError:
    with pytest.raises(EgressRefusedError) as exc:
        await fetch_url(url)
    return exc.value


class TestRefusedAddresses:
    """Decided on the resolved address, whatever the URL spelled."""

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1/",
            "http://10.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fe80::1]/",
            "http://100.64.0.1/",
            "http://[fc00::1]/",
            "http://224.0.0.1/",
            "http://0.0.0.0/",
            "http://[::127.0.0.1]/",
            "http://[2002:7f00:1::]/",
            "http://[64:ff9b::a00:1]/",
            "http://[64:ff9b:1::a00:1]/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://017700000001/",
        ],
    )
    async def test_non_global_literal(self, monkeypatch: pytest.MonkeyPatch, url: str) -> None:
        """Real getaddrinfo: numeric hosts are parsed locally, no DNS query."""
        monkeypatch.setattr(egress, "PinnedTransport", lambda _b: httpx.MockTransport(_unreachable))
        err = await _refusal(url)
        assert err.reason == "non_global_address"

    async def test_single_label_container_name(self, monkeypatch: pytest.MonkeyPatch) -> None:
        route(monkeypatch, _unreachable, {"mcp-backend": ["10.89.0.5"]})
        err = await _refusal("http://mcp-backend/")
        assert err.reason == "non_global_address"

    async def test_one_private_answer_among_public_ones(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """ANY answer refuses: the connection may land on whichever one."""
        route(monkeypatch, _unreachable, {"mixed.example": [PUBLIC_ADDRESS, "192.168.1.1"]})
        err = await _refusal("https://mixed.example/")
        assert err.reason == "non_global_address"

    async def test_resolver_error_is_unresolvable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fails(_host: str, _port: int) -> list[str]:
            raise OSError("Name or service not known")

        route(monkeypatch, _unreachable)
        monkeypatch.setattr(egress, "_lookup", fails)
        err = await _refusal("https://nowhere.example/")
        assert err.reason == "unresolvable"

    async def test_resolver_timeout_is_unresolvable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        release = threading.Event()

        def stalls(_host: str, _port: int) -> list[str]:
            release.wait(5)
            return [PUBLIC_ADDRESS]

        route(monkeypatch, _unreachable)
        monkeypatch.setattr(egress, "_lookup", stalls)
        monkeypatch.setattr(egress, "RESOLVE_TIMEOUT", 0.05)
        try:
            err = await _refusal("https://slow.example/")
        finally:
            release.set()
        assert err.reason == "unresolvable"

    async def test_a_saturated_resolver_refuses_instead_of_queueing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        busy = threading.BoundedSemaphore(1)
        busy.acquire()
        route(monkeypatch, _unreachable)
        monkeypatch.setattr(egress, "_lookup_slots", busy)
        err = await _refusal("https://example.com/")
        # Not ``unresolvable`` (#449): the name was never asked about.
        assert err.reason == "resolver_busy"

    async def test_a_timed_out_lookup_gives_its_slot_back(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        release = threading.Event()
        slots = threading.BoundedSemaphore(1)

        def stalls(_host: str, _port: int) -> list[str]:
            release.wait(5)
            return [PUBLIC_ADDRESS]

        route(monkeypatch, lambda _r: httpx.Response(200, text="ok"))
        monkeypatch.setattr(egress, "_lookup_slots", slots)
        monkeypatch.setattr(egress, "_lookup", stalls)
        monkeypatch.setattr(egress, "RESOLVE_TIMEOUT", 0.05)
        assert (await _refusal("https://slow.example/")).reason == "unresolvable"
        release.set()

        await asyncio.to_thread(lambda: slots.acquire(timeout=5) and slots.release())
        content, _, _ = await fetch_url("https://slow.example/")
        assert content == "ok"

    async def test_unresolvable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        route(monkeypatch, _unreachable, {"nowhere.example": []})
        err = await _refusal("https://nowhere.example/")
        assert err.reason == "unresolvable"


class TestRefusedShapes:
    @pytest.mark.parametrize(
        ("url", "reason"),
        [
            ("http://example.com:8019/health", "port"),
            ("http://example.com:0/", "port"),
            ("https://example.com:9090/", "port"),
            ("file:///etc/passwd", "scheme"),
            ("gopher://example.com/", "scheme"),
            ("ftp://example.com/", "scheme"),
        ],
    )
    async def test_scheme_and_port(
        self, monkeypatch: pytest.MonkeyPatch, url: str, reason: str
    ) -> None:
        route(monkeypatch, _unreachable)
        err = await _refusal(url)
        assert err.reason == reason

    @pytest.mark.parametrize("url", ["http://example.com:80/", "https://example.com:443/"])
    async def test_explicit_default_ports_pass(
        self, monkeypatch: pytest.MonkeyPatch, url: str
    ) -> None:
        route(monkeypatch, lambda _r: httpx.Response(200, text="ok"))
        content, _, _ = await fetch_url(url)
        assert content == "ok"

    def test_an_unknown_reason_is_a_bug(self) -> None:
        with pytest.raises(ValueError, match="unknown egress reason"):
            EgressRefusedError("because 10.0.0.1 said so")


class TestTLS:
    def test_the_pinned_pool_verifies_the_hostname(self) -> None:
        """Pinning swaps the address, never the verification.

        httpcore hands ``start_tls`` the URL's host (TestPinning asserts it);
        this is the other half: the context it is handed refuses a
        certificate that does not name that host.
        """
        transport = egress.PinnedTransport(egress.PinnedBackend())
        context = transport._pool._ssl_context
        assert context is not None
        assert context.check_hostname is True
        assert context.verify_mode is ssl.CERT_REQUIRED


class TestRedirects:
    """Every hop is checked; httpx no longer follows anything on its own."""

    async def test_public_page_redirecting_inward(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.host)
            return httpx.Response(302, headers={"location": "https://internal.example/admin"})

        route(monkeypatch, handler, {"internal.example": ["10.89.0.1"]})
        err = await _refusal("https://public.example/")
        assert err.reason == "non_global_address"
        assert seen == ["public.example"]

    async def test_https_to_http_downgrade(self, monkeypatch: pytest.MonkeyPatch) -> None:
        route(
            monkeypatch, lambda _r: httpx.Response(301, headers={"location": "http://x.example/"})
        )
        err = await _refusal("https://public.example/")
        assert err.reason == "downgrade"

    async def test_http_to_https_is_fine(self, monkeypatch: pytest.MonkeyPatch) -> None:
        by_scheme = {
            "http": httpx.Response(301, headers={"location": "https://public.example/"}),
            "https": httpx.Response(200, text="secure"),
        }

        def handler(request: httpx.Request) -> httpx.Response:
            return by_scheme[request.url.scheme]

        route(monkeypatch, handler)
        content, _, _ = await fetch_url("http://public.example/")
        assert content == "secure"

    async def test_five_hops_pass_six_refuse(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def chain(limit: int) -> Any:
            def handler(request: httpx.Request) -> httpx.Response:
                hop = int(request.url.path.strip("/") or 0)
                if hop < limit:
                    return httpx.Response(302, headers={"location": f"/{hop + 1}"})
                return httpx.Response(200, text="end")

            return handler

        route(monkeypatch, chain(5))
        content, _, _ = await fetch_url("https://public.example/")
        assert content == "end"

        route(monkeypatch, chain(6))
        err = await _refusal("https://public.example/")
        assert err.reason == "too_many_redirects"


class _RecordingStream(httpcore.AsyncMockStream):
    def __init__(self, server_hostnames: list[str | None]) -> None:
        super().__init__(list(OK_RESPONSE))
        self._server_hostnames = server_hostnames

    async def start_tls(
        self,
        ssl_context: Any,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        self._server_hostnames.append(server_hostname)
        return self


class _RecordingBackend(httpcore.AsyncNetworkBackend):
    """Records the address dialled and the name TLS was started for."""

    def __init__(self, unreachable: frozenset[str] = frozenset()) -> None:
        self.dialled: list[str] = []
        self.server_hostnames: list[str | None] = []
        self._unreachable = unreachable

    async def connect_tcp(
        self, host: str, port: int, **_kwargs: Any
    ) -> httpcore.AsyncNetworkStream:
        self.dialled.append(host)
        if host in self._unreachable:
            raise httpcore.ConnectError("Network is unreachable")
        return _RecordingStream(self.server_hostnames)

    async def sleep(self, seconds: float) -> None:
        return None


class TestPinning:
    """The connection goes to the address that was checked, not a fresh lookup."""

    async def test_rebinding_after_the_check_does_not_move_the_connection(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        answers = iter([[PUBLIC_ADDRESS], ["10.89.0.1"]])
        lookups: list[str] = []

        def rebinding(host: str, _port: int) -> list[str]:
            lookups.append(host)
            return next(answers)

        recorder = _RecordingBackend()
        monkeypatch.setattr(egress, "_lookup", rebinding)
        monkeypatch.setattr(egress, "_socket_backend", lambda: recorder)

        content, _, _ = await fetch_url("https://rebind.example/")

        assert content == "ok"
        assert lookups == ["rebind.example"]
        assert recorder.dialled == [PUBLIC_ADDRESS]
        # SNI and certificate verification stay on the name, not the IP.
        assert recorder.server_hostnames == ["rebind.example"]

    async def test_the_next_checked_answer_is_tried_when_one_will_not_connect(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An IPv6 answer on a host with no IPv6 route must not fail the fetch."""
        v6, v4 = "2606:2800:21f:cb07:6820:80da:af6b:8b2c", PUBLIC_ADDRESS
        recorder = _RecordingBackend(unreachable=frozenset({v6}))
        monkeypatch.setattr(egress, "_lookup", lambda _h, _p: [v6, v4])
        monkeypatch.setattr(egress, "_socket_backend", lambda: recorder)

        content, _, _ = await fetch_url("https://dual.example/")

        assert content == "ok"
        assert recorder.dialled == [v6, v4]

    async def test_an_unchecked_host_is_never_dialled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        recorder = _RecordingBackend()
        monkeypatch.setattr(egress, "_socket_backend", lambda: recorder)
        backend = egress.PinnedBackend()
        with pytest.raises(EgressRefusedError):
            await backend.connect_tcp("unchecked.example", 443)
        assert recorder.dialled == []


class TestOpenPinned:
    """``open_pinned`` (#453): one request to checked addresses, nothing followed."""

    @staticmethod
    async def _target(monkeypatch: pytest.MonkeyPatch, host: str) -> egress.ResolvedTarget:
        monkeypatch.setattr(egress, "_lookup", lambda _h, _p: [PUBLIC_ADDRESS])
        return await egress.check_url(f"https://{host}/")

    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308, 300])
    async def test_a_redirect_is_refused_and_its_location_never_requested(
        self, monkeypatch: pytest.MonkeyPatch, status: int
    ) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(status, headers={"Location": "https://forge.example/other"})

        route(monkeypatch, handler)
        target = await self._target(monkeypatch, "forge.example")
        with pytest.raises(EgressRefusedError) as exc:
            async with egress.open_pinned(
                "GET", "https://forge.example/repo", target, idle=5, headers={"Authorization": "x"}
            ):
                raise AssertionError("a redirect must not be yielded")
        assert exc.value.reason == "redirect"
        assert seen == ["https://forge.example/repo"]

    async def test_only_the_given_headers_and_identity_are_sent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sent: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            sent.update(request.headers)
            return httpx.Response(200, content=b"ok")

        route(monkeypatch, handler)
        target = await self._target(monkeypatch, "forge.example")
        async with egress.open_pinned(
            "GET",
            "https://forge.example/repo",
            target,
            idle=5,
            headers={"Authorization": "Basic abc", "Accept-Encoding": "gzip"},
        ) as resp:
            assert await resp.aread() == b"ok"
        assert sent["accept-encoding"] == "identity"
        assert sent["authorization"] == "Basic abc"
        # Besides the caller's own, only what httpx sets on every request.
        assert set(sent) == {
            "host",
            "authorization",
            "accept-encoding",
            "accept",
            "connection",
            "user-agent",
        }

    async def test_an_encoded_answer_is_refused(self, monkeypatch: pytest.MonkeyPatch) -> None:
        route(
            monkeypatch,
            lambda _request: httpx.Response(
                200, headers={"Content-Encoding": "gzip"}, content=b"x"
            ),
        )
        target = await self._target(monkeypatch, "forge.example")
        with pytest.raises(EgressRefusedError) as exc:
            async with egress.open_pinned(
                "GET", "https://forge.example/repo", target, idle=5, headers={}
            ):
                raise AssertionError("an encoded answer must not be yielded")
        assert exc.value.reason == "encoded"

    async def test_a_streamed_body_is_sent_as_it_is_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        received = bytearray()

        async def handler(request: httpx.Request) -> httpx.Response:
            async for piece in request.stream:
                received.extend(piece)
            return httpx.Response(200, content=b"done")

        async def body() -> Any:
            yield b"one "
            yield b"two"

        route(monkeypatch, handler)
        target = await self._target(monkeypatch, "forge.example")
        async with egress.open_pinned(
            "POST", "https://forge.example/repo", target, idle=5, headers={}, content=body()
        ) as resp:
            assert resp.status_code == 200
        assert bytes(received) == b"one two"

    async def test_a_url_for_another_host_than_the_checked_one_is_never_dialled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        recorder = _RecordingBackend()
        monkeypatch.setattr(egress, "_socket_backend", lambda: recorder)
        target = await self._target(monkeypatch, "forge.example")
        with pytest.raises(EgressRefusedError) as exc:
            async with egress.open_pinned(
                "GET", "https://elsewhere.example/repo", target, idle=5, headers={}
            ):
                raise AssertionError("an unchecked host must not be reached")
        assert exc.value.reason == "unresolvable"
        assert recorder.dialled == []

    async def test_it_dials_the_checked_address_and_verifies_the_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        recorder = _RecordingBackend()
        monkeypatch.setattr(egress, "_socket_backend", lambda: recorder)
        target = await self._target(monkeypatch, "forge.example")
        monkeypatch.setattr(egress, "_lookup", lambda _h, _p: ["10.0.0.9"])  # a later answer
        async with egress.open_pinned(
            "GET", "https://forge.example/repo", target, idle=5, headers={}
        ) as resp:
            assert await resp.aread() == b"ok"
        assert recorder.dialled == [PUBLIC_ADDRESS]
        assert recorder.server_hostnames == ["forge.example"]


class TestNothingLeaks:
    async def test_refusal_names_no_address_or_host(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        route(monkeypatch, _unreachable, {"secret-host": ["10.89.0.77"]})
        err = await _refusal("http://secret-host/")
        logged = " ".join(r.getMessage() for r in caplog.records)
        for text in (str(err), logged):
            assert "10.89.0.77" not in text
            assert "secret-host" not in text


class TestEscapeHatch:
    async def test_allow_private_lifts_the_address_rule_only(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("TRENTINA_FETCH_ALLOW_PRIVATE", "true")
        config_mod._config = None
        route(monkeypatch, lambda _r: httpx.Response(200, text="inside"), {"lab": ["10.0.0.9"]})

        content, _, _ = await fetch_url("http://lab/")
        assert content == "inside"

        err = await _refusal("http://lab:8019/")
        assert err.reason == "port"

    def test_warns_when_on(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.setenv("TRENTINA_FETCH_ALLOW_PRIVATE", "1")
        config = config_mod.Config()
        assert config.fetch_allow_private
        assert "TRENTINA_FETCH_ALLOW_PRIVATE" in caplog.text

    def test_off_by_default(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("TRENTINA_FETCH_ALLOW_PRIVATE", raising=False)
        assert config_mod.Config().fetch_allow_private is False


class TestPrivateNames:
    """TRENTINA_FETCH_PRIVATE_NAMES lifts the address rule for a name, and the
    port rule only for a port its entry names (a1063)."""

    @staticmethod
    def _names(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        monkeypatch.setenv("TRENTINA_FETCH_PRIVATE_NAMES", value)
        config_mod._config = None
        route(monkeypatch, lambda _r: httpx.Response(200, text="inside"), {"lab": ["10.0.0.9"]})

    async def test_a_bare_name_keeps_the_port_rule(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._names(monkeypatch, "lab")
        content, _, _ = await fetch_url("http://lab/")
        assert content == "inside"
        assert (await _refusal("http://lab:8019/")).reason == "port"

    async def test_a_named_port_is_that_port_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._names(monkeypatch, "lab:8019")
        content, _, _ = await fetch_url("http://lab:8019/")
        assert content == "inside"
        assert (await _refusal("http://lab:8020/")).reason == "port"

    async def test_a_star_is_every_port(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._names(monkeypatch, "lab:*")
        content, _, _ = await fetch_url("http://lab:8020/")
        assert content == "inside"

    async def test_a_port_opens_nothing_for_another_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._names(monkeypatch, "lab:*")
        assert (await _refusal("http://other.example:8020/")).reason == "port"

    async def test_an_operator_port_lifts_the_port_rule_for_a_global_answer(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An SSH grant names its port (#1000); a public forge answers on 22."""
        monkeypatch.setattr(egress, "_lookup", lambda _h, _p: ["93.184.216.34"])
        target = await egress.check_url("https://forge.example:22", operator_port=True)
        assert target.port == 22
        with pytest.raises(EgressRefusedError) as exc:
            await egress.check_url("https://forge.example:22")
        assert exc.value.reason == "port"

    @pytest.mark.parametrize("entry", ["lab:22", "lab:*"])
    async def test_an_operator_port_answers_privately_where_the_entry_names_it(
        self, monkeypatch: pytest.MonkeyPatch, entry: str
    ) -> None:
        monkeypatch.setenv("TRENTINA_FETCH_PRIVATE_NAMES", entry)
        config_mod._config = None
        monkeypatch.setattr(egress, "_lookup", lambda _h, _p: ["10.0.0.9"])
        target = await egress.check_url("https://lab:22", operator_port=True)
        assert target.addresses == ("10.0.0.9",)

    @pytest.mark.parametrize("entry", ["lab", "lab:5432"])
    async def test_an_operator_port_is_no_licence_for_a_private_answer(
        self, monkeypatch: pytest.MonkeyPatch, entry: str
    ) -> None:
        """a1063 through an SSH grant: the grant is not a licence for the
        private host's other services."""
        monkeypatch.setenv("TRENTINA_FETCH_PRIVATE_NAMES", entry)
        config_mod._config = None
        monkeypatch.setattr(egress, "_lookup", lambda _h, _p: ["10.0.0.9"])
        with pytest.raises(EgressRefusedError) as exc:
            await egress.check_url("https://lab:22", operator_port=True)
        assert exc.value.reason == "non_global_address"

    def test_entries_parse(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.setenv(
            "TRENTINA_FETCH_PRIVATE_NAMES",
            "Lab., lab:8000 fix.test:*,fix.test:9000 "
            "a.test:http b.test:0 c.test:70000 d.test:\u00b2 ::1 [FD00::9]:8000 "
            "e.test:*:* :8000 f.test: [::1 [::2]x [nope]:80 1:2:zz [::3]:",
        )
        config = config_mod.Config()
        assert config.fetch_private_ports == {
            "lab": frozenset({8000}),
            "fix.test": None,
        }
        assert config.fetch_private_names == frozenset({"lab", "fix.test"})
        assert caplog.text.count("is an IP address; dropped") == 2
        assert config.private_name_port("lab", 8000)
        assert not config.private_name_port("lab", 8001)
        assert config.private_name_port("fix.test", 1)
        assert not config.private_name_port("a.test", 80)
        assert "port is not one" in caplog.text
        assert caplog.text.count("is not a name; dropped") == 8
        assert "a.test:http" not in caplog.text
        assert "e.test" not in caplog.text

    def test_names_with_ports_survive_and_addresses_do_not(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """a1067: an address in any spelling is dropped, with or without a port."""
        monkeypatch.setenv(
            "TRENTINA_FETCH_PRIVATE_NAMES",
            "mcp-gw-personal:8000 lab:* [::1]:8000 ::1 127.0.0.1:80 127.1 "
            "2130706433:* 0x7f.1 0x7f000001",
        )
        config = config_mod.Config()
        assert config.fetch_private_ports == {
            "mcp-gw-personal": frozenset({8000}),
            "lab": None,
        }
        assert caplog.text.count("is an IP address; dropped") == 7
        assert "127.1" not in caplog.text

    @pytest.mark.parametrize(
        ("url", "reason"),
        [
            ("http://[::1]/", "non_global_address"),
            ("http://[::1]:8019/", "port"),
            ("http://127.0.0.1/", "non_global_address"),
            ("http://127.1:8019/", "port"),
            ("http://2130706433/", "non_global_address"),
            ("http://0x7f.1/", "non_global_address"),
            ("http://0x7f000001:8019/", "port"),
        ],
    )
    async def test_check_url_lifts_nothing_for_a_literal(
        self, monkeypatch: pytest.MonkeyPatch, url: str, reason: str
    ) -> None:
        """Even with a literal on the set by some other road, check_url holds both rules."""
        listed = ("::1", "127.0.0.1", "127.1", "2130706433", "0x7f.1", "0x7f000001")
        monkeypatch.setattr(config_mod.get_config(), "fetch_private_ports", dict.fromkeys(listed))
        monkeypatch.setattr(egress, "_lookup", lambda _h, _p: ["127.0.0.1"])
        with pytest.raises(EgressRefusedError) as exc:
            await egress.check_url(url)
        assert exc.value.reason == reason

    async def test_a_redirect_to_another_port_on_the_name_is_refused(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The listed name on 443 cannot bounce the fetch to its own :8443."""
        seen: list[int | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.port)
            return httpx.Response(302, headers={"location": "https://lab:8443/admin"})

        self._names(monkeypatch, "lab")
        route(monkeypatch, handler, {"lab": ["10.0.0.9"]})
        assert (await _refusal("https://lab/")).reason == "port"
        assert seen == [None]


class TestDeliveredAsARefusal:
    """The agent gets a refusal with no way round it; the audit calls it a block."""

    async def test_fetch_tool_refuses_with_no_alternatives(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from trentina.tools.fetch import fetch_page

        monkeypatch.setattr("trentina.tools.fetch.check_blocklist", lambda _u, _m: False)
        route(monkeypatch, _unreachable, {"mcp-backend": ["10.89.0.5"]})

        with pytest.raises(BlockedSourceError) as exc:
            await fetch_page("http://mcp-backend/", Mode.BLOCK)

        refusal = exc.value.refusal
        assert refusal == {
            "reason": "egress refused (non_global_address)",
            "mode": "block",
            "flagged_by": "egress",
            "alternatives": [],
        }
        assert "10.89.0.5" not in str(exc.value)

        wrapped = BackendCallError("internal tool 'fetch_tool' call failed")
        wrapped.__cause__ = exc.value
        assert classify_exception(wrapped) is Outcome.BLOCKED_DEFENSE

    def test_a_bare_egress_refusal_audits_as_a_block(self) -> None:
        assert classify_exception(EgressRefusedError("port")) is Outcome.BLOCKED_DEFENSE
