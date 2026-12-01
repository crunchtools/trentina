"""Client egress (#442): a CONNECT tunnel to the hosts a profile names.

The listener and the upstream are real sockets on loopback. The ClientHello
is a real one, made by the ``ssl`` module, so the SNI check reads what a
client sends rather than what a test author believes one sends.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import ipaddress
import re
import sqlite3
import ssl
import threading
import time
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest
from pydantic import ValidationError

from trentina import config as config_mod
from trentina import database as database_mod
from trentina.gateway import client_egress, loader
from trentina.gateway import upstream as upstream_mod
from trentina.gateway.errors import ProfileConfigError
from trentina.gateway.loader import ActiveConfig, GatewayConfig, _check_egress_networks
from trentina.gateway.profile import (
    AuthConfig,
    ClientEgressConfig,
    MatrixIngressConfig,
    Profile,
    SshDestination,
    is_dns_name,
    profile_for_address,
)
from trentina.modes import Mode
from trentina.reach import egress
from trentina.tools.reload import _hold_perimeter_fields, _unapplied
from trentina.transports import perimeter, registry
from trentina.transports.base import Grant

from .egress_harness import PUBLIC_ADDRESS

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator
    from pathlib import Path

ALLOWED = "api.example.com"
OTHER = "other.example.org"


def _profile(
    name: str = "agent1",
    networks: tuple[str, ...] = ("127.0.0.0/8",),
    hosts: tuple[str, ...] = (ALLOWED,),
) -> Profile:
    return Profile(
        name=name,
        auth=AuthConfig(bearer_token_env="TOK"),
        client_egress=ClientEgressConfig(source_networks=list(networks), hosts=list(hosts)),
    )


def client_hello(server_name: str | None) -> bytes:
    """The bytes a TLS client sends first, for ``server_name`` (None: no SNI)."""
    context = ssl.create_default_context()
    context.check_hostname = server_name is not None
    outgoing = ssl.MemoryBIO()
    tls = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=server_name)
    with contextlib.suppress(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


@pytest.fixture(autouse=True)
def audit_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Every tunnel writes an audit row; keep it out of the real database."""
    path = tmp_path / "trentina.db"
    monkeypatch.setenv("QUARANTINE_DB", str(path))
    config_mod._config = None
    database_mod._db = None
    yield path
    database_mod._db = None
    config_mod._config = None


def _rows(path: Path) -> list[sqlite3.Row]:
    if not path.exists():
        return []
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(
            "SELECT profile, backend, tool, outcome, error_message, destination, "
            "destination_kind, bytes_arrived, bytes_delivered FROM gateway_calls ORDER BY id"
        ).fetchall()
    finally:
        conn.close()


class _Upstream:
    """The destination: records what reaches it and answers each chunk in upper case."""

    def __init__(self) -> None:
        self.received = bytearray()
        self.connections = 0
        self.port = 0
        self._server: asyncio.Server | None = None

    async def __aenter__(self) -> _Upstream:
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            while data := await reader.read(65536):
                self.received += data
                writer.write(data.upper())
                await writer.drain()
        finally:
            writer.close()


@pytest.fixture
async def upstream(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_Upstream]:
    """A destination on loopback that every allowed name resolves and connects to."""
    async with _Upstream() as server:

        async def dial(
            address: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            assert (address, port) == (PUBLIC_ADDRESS, 443)  # the address the guard checked
            return await asyncio.open_connection("127.0.0.1", server.port)

        monkeypatch.setattr(egress, "_lookup", lambda _host, _port: [PUBLIC_ADDRESS])
        monkeypatch.setattr(perimeter, "open_stream", dial)
        yield server


@pytest.fixture
async def listener(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[dict[str, Profile]]:
    """The egress listener on a free loopback port. Yields the live profile registry."""
    profiles = {"agent1": _profile()}
    active = SimpleNamespace(
        config=SimpleNamespace(profiles=profiles), egress_listener_configured=True
    )
    monkeypatch.setattr(loader, "get_active_config", lambda: active)
    registry.configure_listeners("127.0.0.1", 0)
    await registry.start_listeners()
    try:
        yield profiles
    finally:
        await registry.stop_listeners()
        registry.LISTENERS.clear()


def _tunnels() -> perimeter.ListenerMount:
    return registry.LISTENERS["egress"]


def _port() -> int:
    server = _tunnels().server
    assert server is not None
    return int(server.sockets[0].getsockname()[1])


async def _request(head: str) -> tuple[bytes, asyncio.StreamReader, asyncio.StreamWriter]:
    """Send a request head; return the response head and the open streams."""
    reader, writer = await asyncio.open_connection("127.0.0.1", _port())
    writer.write(head.encode())
    await writer.drain()
    response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
    return response, reader, writer


async def _connect(
    host: str = ALLOWED, port: int = 443
) -> tuple[bytes, asyncio.StreamReader, asyncio.StreamWriter]:
    return await _request(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n")


async def _closed(reader: asyncio.StreamReader) -> bool:
    return await asyncio.wait_for(reader.read(), 5) == b""


async def _settled(path: Path, count: int = 1) -> list[sqlite3.Row]:
    """The audit rows, once the listener has written ``count`` of them."""
    for _ in range(200):
        rows = _rows(path)
        if len(rows) >= count:
            return rows
        await asyncio.sleep(0.01)
    return _rows(path)


class TestTheListenerIsBoundOnlyWhenAsked:
    @pytest.mark.parametrize(
        ("listen", "active"),
        [
            (None, SimpleNamespace(egress_listener_configured=True)),
            (("127.0.0.1", 0), None),
            (("127.0.0.1", 0), SimpleNamespace(egress_listener_configured=False)),
        ],
        ids=["no-address", "no-gateway", "no-profile-has-the-block"],
    )
    async def test_start_opens_no_socket(
        self,
        monkeypatch: pytest.MonkeyPatch,
        listen: tuple[str, int] | None,
        active: SimpleNamespace | None,
    ) -> None:
        monkeypatch.setattr(loader, "get_active_config", lambda: active)
        registry.LISTENERS.clear()
        if listen is not None:
            registry.configure_listeners(*listen)
        await registry.start_listeners()
        assert all(entry.server is None for entry in registry.LISTENERS.values())
        await registry.stop_listeners()
        registry.LISTENERS.clear()


class TestTunnel:
    async def test_an_allowed_host_carries_bytes_both_ways(
        self, listener: dict[str, Profile], upstream: _Upstream, audit_db: Path
    ) -> None:
        response, reader, writer = await _connect()
        assert response.startswith(b"HTTP/1.1 200 ")

        hello = client_hello(ALLOWED)
        writer.write(hello)
        assert await asyncio.wait_for(reader.readexactly(len(hello)), 5) == hello.upper()
        writer.write(b"ping")
        assert await asyncio.wait_for(reader.readexactly(4), 5) == b"PING"
        writer.close()
        await writer.wait_closed()

        (row,) = await _settled(audit_db)
        assert bytes(upstream.received) == hello + b"ping"
        assert (row["profile"], row["backend"], row["tool"]) == ("agent1", "egress", "connect")
        assert row["outcome"] == "ok"
        assert (row["destination"], row["destination_kind"]) == (f"{ALLOWED}:443", "tunnel")
        assert row["bytes_delivered"] == len(hello) + 4
        assert row["bytes_arrived"] == len(hello) + 4

    async def test_the_host_is_matched_case_insensitively_and_without_a_trailing_dot(
        self, listener: dict[str, Profile], upstream: _Upstream
    ) -> None:
        response, _reader, writer = await _connect("API.Example.com.")
        assert response.startswith(b"HTTP/1.1 200 ")
        writer.close()

    async def test_an_idle_tunnel_is_closed(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        audit_db: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(client_egress, "IDLE_TIMEOUT", 0.2)
        _response, reader, writer = await _connect()
        hello = client_hello(ALLOWED)
        writer.write(hello)
        await asyncio.wait_for(reader.readexactly(len(hello)), 5)
        assert await _closed(reader)
        (row,) = await _settled(audit_db)
        assert row["outcome"] == "ok"
        writer.close()


class TestRefusedBeforeConnecting:
    @pytest.mark.parametrize(
        ("head", "status", "reason"),
        [
            (f"CONNECT {OTHER}:443 HTTP/1.1\r\n\r\n", b"403", b"host_not_listed"),
            (f"CONNECT {ALLOWED}:80 HTTP/1.1\r\n\r\n", b"403", b"port"),
            (f"GET http://{ALLOWED}/ HTTP/1.1\r\n\r\n", b"405", b"method"),
            (f"CONNECT {ALLOWED} HTTP/1.1\r\n\r\n", b"400", b"malformed"),
            ("CONNECT 203.0.113.9:443 HTTP/1.1\r\n\r\n", b"400", b"malformed"),
            (f"CONNECT {ALLOWED}:443 SPDY/3\r\n\r\n", b"400", b"malformed"),
            ("nonsense\r\n\r\n", b"400", b"malformed"),
        ],
    )
    async def test_refusals_answer_with_a_status_and_a_closed_reason(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        head: str,
        status: bytes,
        reason: bytes,
    ) -> None:
        response, reader, writer = await _request(head)
        assert response.startswith(b"HTTP/1.1 " + status)
        assert b"X-Trentina-Reason: " + reason + b"\r\n" in response
        assert await _closed(reader)
        assert upstream.connections == 0
        writer.close()

    async def test_an_unlisted_host_is_audited_as_a_denial(
        self, listener: dict[str, Profile], upstream: _Upstream, audit_db: Path
    ) -> None:
        _response, _reader, writer = await _connect(OTHER)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_allowlist", "host_not_listed")
        assert row["destination"] == f"{OTHER}:443"
        writer.close()

    async def test_a_listed_name_that_resolves_inward_is_refused(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        audit_db: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(egress, "_lookup", lambda _host, _port: ["10.0.0.5"])
        response, _reader, writer = await _connect()
        assert response.startswith(b"HTTP/1.1 403")
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("blocked_defense", "non_global_address")
        assert upstream.connections == 0
        writer.close()

    async def test_a_destination_that_refuses_is_a_bad_gateway(
        self, listener: dict[str, Profile], audit_db: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def refuse(_address: str, _port: int) -> None:
            raise ConnectionRefusedError

        monkeypatch.setattr(egress, "_lookup", lambda _host, _port: [PUBLIC_ADDRESS])
        monkeypatch.setattr(perimeter, "open_stream", refuse)
        response, _reader, writer = await _connect()
        assert response.startswith(b"HTTP/1.1 502")
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("backend_error", "connect_failed")
        writer.close()

    async def test_a_head_over_the_limit_is_refused(
        self, listener: dict[str, Profile], upstream: _Upstream
    ) -> None:
        padding = "X-Pad: " + "a" * client_egress.HEAD_LIMIT
        response, _reader, writer = await _request(
            f"CONNECT {ALLOWED}:443 HTTP/1.1\r\n{padding}\r\n\r\n"
        )
        assert response.startswith(b"HTTP/1.1 400")
        writer.close()

    async def test_a_profile_cannot_hold_more_than_its_tunnels(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(_tunnels().slots, "_limit", 1)
        first, _reader, held = await _connect()
        assert first.startswith(b"HTTP/1.1 200")
        second, _reader2, writer = await _connect()
        assert second.startswith(b"HTTP/1.1 503")
        assert b"X-Trentina-Reason: busy" in second
        held.close()
        writer.close()

    async def test_a_fan_out_of_parallel_streams_fits(
        self, listener: dict[str, Profile], upstream: _Upstream
    ) -> None:
        tunnels = [await _connect() for _ in range(client_egress.MAX_TUNNELS_PER_PROFILE)]
        assert all(response.startswith(b"HTTP/1.1 200") for response, _r, _w in tunnels)
        over, _reader, refused = await _connect()
        assert b"X-Trentina-Reason: busy" in over
        refused.close()
        tunnels.pop()[2].close()
        await asyncio.sleep(0.05)
        again, _reader2, writer = await _connect()
        assert again.startswith(b"HTTP/1.1 200")
        for _response, _r, held in [*tunnels, (None, None, writer)]:
            held.close()

    async def test_a_caller_in_no_profiles_network_gets_nothing(
        self, listener: dict[str, Profile], upstream: _Upstream, audit_db: Path
    ) -> None:
        listener["agent1"] = _profile(networks=("192.0.2.0/29",))
        response, reader, writer = await _connect()
        assert response.startswith(b"HTTP/1.1 403")
        assert await _closed(reader)
        assert upstream.connections == 0
        assert _rows(audit_db) == []
        writer.close()


class TestTheFirstRecordIsCheckedBeforeAnythingIsForwarded:
    @pytest.mark.parametrize(
        ("first_bytes", "reason"),
        [
            (client_hello(OTHER), "sni_mismatch"),
            (client_hello(None), "sni_mismatch"),
            (b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n", "not_tls"),
            (b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00", "not_tls"),
        ],
        ids=["another-name", "no-sni", "plain-http", "not-a-client-hello"],
    )
    async def test_the_tunnel_closes_and_the_destination_sees_no_byte(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        audit_db: Path,
        first_bytes: bytes,
        reason: str,
    ) -> None:
        response, reader, writer = await _connect()
        assert response.startswith(b"HTTP/1.1 200")
        writer.write(first_bytes)
        assert await _closed(reader)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", reason)
        assert bytes(upstream.received) == b""
        writer.close()

    async def test_a_client_that_sends_nothing_is_dropped(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        audit_db: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(client_egress, "HELLO_TIMEOUT", 0.2)
        _response, reader, writer = await _connect()
        assert await _closed(reader)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "no_hello")
        writer.close()


class TestClientHelloParsing:
    def test_a_real_hello_yields_its_name(self) -> None:
        hello = client_hello(ALLOWED)
        assert client_egress.client_hello_sni(hello[5:]) == ALLOWED

    def test_a_hello_without_the_extension_yields_none(self) -> None:
        assert client_egress.client_hello_sni(client_hello(None)[5:]) is None

    @pytest.mark.parametrize("cut", [1, 4, 40, 80, -1])
    def test_a_truncated_hello_is_an_error_not_a_guess(self, cut: int) -> None:
        with pytest.raises(ValueError, match=r"truncated|ClientHello"):
            client_egress.client_hello_sni(client_hello(ALLOWED)[5:][:cut])

    async def test_a_hello_split_across_records_is_reassembled(self) -> None:
        record = client_hello(ALLOWED)
        message = record[5:]
        half = len(message) // 2
        wire = b"".join(
            record[:3] + len(part).to_bytes(2, "big") + part
            for part in (message[:half], message[half:])
        )
        reader = asyncio.StreamReader()
        reader.feed_data(wire + b"application data")
        read, hello = await client_egress.read_client_hello(reader)
        assert read == wire
        assert client_egress.client_hello_sni(hello) == ALLOWED

    async def test_an_oversized_hello_is_refused(self) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x16\x03\x01\x00\x04\x01\xff\xff\xff")
        with pytest.raises(client_egress.TunnelRefusedError, match="not_tls"):
            await client_egress.read_client_hello(reader)


class TestParseConnect:
    def test_a_connect_line_yields_host_and_port(self) -> None:
        assert client_egress.parse_connect(b"CONNECT Api.Example.com:443 HTTP/1.1\r\n\r\n") == (
            ALLOWED,
            443,
        )

    @pytest.mark.parametrize(
        "line",
        [b"CONNECT [2001:db8::1]:443 HTTP/1.1", b"CONNECT localhost:443 HTTP/1.1", b"\xff\xfe"],
    )
    def test_what_is_not_a_dns_name_is_malformed(self, line: bytes) -> None:
        with pytest.raises(client_egress.TunnelRefusedError, match="malformed"):
            client_egress.parse_connect(line + b"\r\n\r\n")


class TestConfig:
    @pytest.mark.parametrize(
        "host",
        [
            "*.example.com",
            "Example.com",
            "example.com:443",
            "https://example.com",
            "192.0.2.7",
            "localhost",
            "",
        ],
    )
    def test_hosts_are_exact_lower_case_names(self, host: str) -> None:
        assert not is_dns_name(host)
        with pytest.raises(ValidationError):
            ClientEgressConfig(source_networks=["192.0.2.0/29"], hosts=[host])

    @pytest.mark.parametrize(
        "address", ["192.0.2.7", "10.1", "0x7f.1", "2130706433.0", "example.123", "host.0"]
    )
    def test_a_numeric_last_label_marks_an_address_however_it_is_spelled(
        self, address: str
    ) -> None:
        assert not is_dns_name(address)

    @pytest.mark.parametrize(
        "name",
        [
            "api.example.com",
            "a1.example.com",
            "1.example.com",
            "123.example.co1",
            "xn--bcher-kva.example",
        ],
    )
    def test_digits_elsewhere_in_a_name_are_fine(self, name: str) -> None:
        assert is_dns_name(name)

    def test_a_name_listed_twice_is_refused(self) -> None:
        with pytest.raises(ValidationError):
            ClientEgressConfig(source_networks=["192.0.2.0/29"], hosts=[ALLOWED, ALLOWED])

    def test_networks_and_hosts_are_both_required(self) -> None:
        with pytest.raises(ValidationError):
            ClientEgressConfig(source_networks=[], hosts=[ALLOWED])
        with pytest.raises(ValidationError):
            ClientEgressConfig(source_networks=["192.0.2.0/29"], hosts=[])

    def test_there_is_no_field_for_a_credential(self) -> None:
        assert set(ClientEgressConfig.model_fields) == {"source_networks", "hosts", "ssh"}
        assert set(SshDestination.model_fields) == {"host", "port", "host_keys"}

    def test_a_honeypot_cannot_have_one(self) -> None:
        with pytest.raises(ValidationError, match="client_egress does not apply"):
            Profile(
                name="agent3",
                auth=AuthConfig(bearer_token_env="TOK"),
                honeypot=True,
                client_egress=ClientEgressConfig(source_networks=["192.0.2.0/29"], hosts=[ALLOWED]),
            )


class TestOneAgentPerNetwork:
    def test_two_profiles_cannot_share_an_egress_network(self) -> None:
        registry = {
            "agent1": _profile("agent1", networks=("192.0.2.0/28",)),
            "agent2": _profile("agent2", networks=("192.0.2.8/29",)),
        }
        with pytest.raises(ProfileConfigError, match="one agent per network"):
            _check_egress_networks(registry)

    def test_an_egress_network_cannot_be_another_profiles_matrix_network(self) -> None:
        other = Profile(
            name="agent2",
            auth=AuthConfig(bearer_token_env="TOK"),
            matrix_ingress=MatrixIngressConfig(source_networks=["192.0.2.0/29"]),
        )
        registry = {"agent1": _profile("agent1", networks=("192.0.2.0/29",)), "agent2": other}
        with pytest.raises(ProfileConfigError, match="one agent per network"):
            _check_egress_networks(registry)

    def test_a_profile_may_use_one_network_for_both_of_its_own(self) -> None:
        profile = _profile("agent1", networks=("192.0.2.0/29",))
        profile.matrix_ingress = MatrixIngressConfig(source_networks=["192.0.2.0/29"])
        _check_egress_networks(
            {"agent1": profile, "agent2": _profile("agent2", ("198.51.100.0/29",))}
        )

    def test_resolution_picks_the_profile_holding_the_address(self) -> None:
        registry = {
            "agent1": _profile("agent1", networks=("192.0.2.0/29",)),
            "agent2": _profile("agent2", networks=("198.51.100.0/29",)),
        }
        assert profile_for_address("198.51.100.3", registry, "client_egress") is registry["agent2"]
        assert profile_for_address("203.0.113.1", registry, "client_egress") is None
        assert profile_for_address(None, registry, "client_egress") is None
        assert (
            ipaddress.ip_address("192.0.2.1") in registry["agent1"].client_egress.source_networks[0]
        )


class TestAnAgentCannotReloadItsOwnEgress:
    def test_added_hosts_are_held(self) -> None:
        before = _profile()
        after = _profile(hosts=(ALLOWED, OTHER))
        assert "client_egress" in _hold_perimeter_fields(before, after)
        assert after.client_egress == before.client_egress

    def test_a_new_block_is_held_off(self) -> None:
        before = Profile(name="agent1", auth=AuthConfig(bearer_token_env="TOK"))
        after = _profile()
        assert "client_egress" in _hold_perimeter_fields(before, after)
        assert after.client_egress is None

    def test_an_unchanged_block_is_not_reported(self) -> None:
        assert "client_egress" not in _hold_perimeter_fields(_profile(), _profile())


class TestAFirstBlockNeedsARestart:
    """The listener is a socket bound at startup; a reload cannot open one."""

    @staticmethod
    def _active(tmp_path: Path, *, listening: bool) -> ActiveConfig:
        plain = Profile(name="agent1", auth=AuthConfig(bearer_token_env="TOK"))
        return ActiveConfig(
            path=tmp_path / "profiles.yaml",
            config=GatewayConfig(profiles={"agent1": plain}),
            llm_providers={},
            alert_route_registered=False,
            oauth_route_registered=False,
            routes_mounted=frozenset({"egress"}) if listening else frozenset(),
        )

    def test_a_block_added_to_a_gateway_with_no_listener_is_reported(self, tmp_path: Path) -> None:
        notes = _unapplied(
            self._active(tmp_path, listening=False), GatewayConfig(profiles={"agent1": _profile()})
        )
        assert any("client_egress" in note and "restart" in note for note in notes)

    def test_a_block_edited_under_a_running_listener_is_not(self, tmp_path: Path) -> None:
        notes = _unapplied(
            self._active(tmp_path, listening=True), GatewayConfig(profiles={"agent1": _profile()})
        )
        assert not any("client_egress" in note for note in notes)


class TestABurstIsOneLookup:
    """#449: a client opens its connections together, and a lookup never queues."""

    @staticmethod
    def _counting(monkeypatch: pytest.MonkeyPatch, answer: list[str]) -> list[str]:
        asked: list[str] = []

        def lookup(host: str, _port: int) -> list[str]:
            asked.append(host)
            return answer

        monkeypatch.setattr(egress, "_lookup", lookup)
        return asked

    async def test_tunnels_that_start_together_share_one_lookup(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        release = threading.Event()
        asked: list[str] = []

        def slow(host: str, _port: int) -> list[str]:
            asked.append(host)
            release.wait(5)
            return [PUBLIC_ADDRESS]

        monkeypatch.setattr(egress, "_lookup", slow)
        burst = [asyncio.create_task(_connect()) for _ in range(12)]
        try:
            # More tunnels than the profile has resolver slots, all waiting.
            for _ in range(200):
                if _tunnels().slots._open.get("agent1", 0) == len(burst):
                    break
                await asyncio.sleep(0.01)
        finally:
            release.set()
        answers = await asyncio.gather(*burst)
        assert all(response.startswith(b"HTTP/1.1 200") for response, _r, _w in answers)
        assert asked == [ALLOWED]
        for _response, _reader, writer in answers:
            writer.close()

    async def test_a_checked_name_answers_the_next_tunnel_until_it_expires(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        asked = self._counting(monkeypatch, [PUBLIC_ADDRESS])
        for _ in range(3):
            response, _reader, writer = await _connect()
            assert response.startswith(b"HTTP/1.1 200")
            writer.close()
        assert asked == [ALLOWED]

        key = ("agent1", ALLOWED, 443)
        _until, target = upstream_mod._checked[key]
        upstream_mod._checked[key] = (time.monotonic() - 1, target)
        response, _reader, writer = await _connect()
        assert response.startswith(b"HTTP/1.1 200")
        assert asked == [ALLOWED, ALLOWED]
        writer.close()

    async def test_a_refusal_is_not_kept(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self._counting(monkeypatch, ["10.0.0.5"])
        refused, _reader, writer = await _connect()
        assert refused.startswith(b"HTTP/1.1 403")
        writer.close()
        assert upstream_mod._checked == {}

        self._counting(monkeypatch, [PUBLIC_ADDRESS])
        response, _reader, writer = await _connect()
        assert response.startswith(b"HTTP/1.1 200")
        writer.close()

    async def test_another_profile_does_not_read_this_ones_answer(
        self, listener: dict[str, Profile], upstream: _Upstream
    ) -> None:
        _response, _reader, writer = await _connect()
        writer.close()
        assert list(upstream_mod._checked) == [("agent1", ALLOWED, 443)]

    async def test_no_free_resolver_slot_is_busy_and_not_a_defense_block(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        audit_db: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        taken = threading.BoundedSemaphore(1)
        taken.acquire()
        monkeypatch.setattr(egress, "_lookup_slots", taken)
        response, reader, writer = await _connect()
        assert response.startswith(b"HTTP/1.1 503")
        assert b"X-Trentina-Reason: resolver_busy\r\n" in response
        assert await _closed(reader)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "resolver_busy")
        assert upstream.connections == 0
        writer.close()

    async def test_a_refusal_after_an_expired_answer_leaves_nothing_behind(
        self,
        listener: dict[str, Profile],
        upstream: _Upstream,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The stale answer is not what a later tunnel connects to."""
        self._counting(monkeypatch, [PUBLIC_ADDRESS])
        _response, _reader, writer = await _connect()
        writer.close()
        key = ("agent1", ALLOWED, 443)
        other = ("agent2", ALLOWED, 443)
        _until, target = upstream_mod._checked[key]
        upstream_mod._checked[key] = (time.monotonic() - 1, target)
        upstream_mod._checked[other] = (time.monotonic() - 1, target)

        self._counting(monkeypatch, ["10.0.0.5"])
        refused, _reader, writer = await _connect()
        assert refused.startswith(b"HTTP/1.1 403")
        writer.close()
        assert key not in upstream_mod._checked
        # Another profile's entry is its own: neither read nor removed here.
        assert other in upstream_mod._checked

    async def test_a_cancelled_check_keeps_nothing_and_is_asked_again(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        release = asyncio.Event()
        calls = 0

        async def check(_url: str, **_options: bool) -> egress.ResolvedTarget:
            nonlocal calls
            calls += 1
            await release.wait()
            return egress.ResolvedTarget(ALLOWED, 443, (PUBLIC_ADDRESS,), _seal=egress._TARGET_SEAL)

        monkeypatch.setattr(upstream_mod, "check_url", check)
        profile = _profile()
        key = (profile.name, ALLOWED, 443)
        waiting = asyncio.create_task(upstream_mod.checked_target(profile, ALLOWED))
        while not calls:  # until the shared check itself is running
            await asyncio.sleep(0)
        upstream_mod._checking[key].cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        assert key not in upstream_mod._checked
        assert key not in upstream_mod._checking

        release.set()
        target = await upstream_mod.checked_target(profile, ALLOWED)
        assert target.addresses == (PUBLIC_ADDRESS,)
        assert calls == 2
        assert upstream_mod._checked.pop(key)[1] is target

    async def test_a_client_that_hangs_up_does_not_cancel_the_check_for_the_others(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        release = asyncio.Event()

        async def check(_url: str, **_options: bool) -> egress.ResolvedTarget:
            await release.wait()
            return egress.ResolvedTarget(ALLOWED, 443, (PUBLIC_ADDRESS,), _seal=egress._TARGET_SEAL)

        monkeypatch.setattr(upstream_mod, "check_url", check)
        profile = _profile()
        gone = asyncio.create_task(upstream_mod.checked_target(profile, ALLOWED))
        stays = asyncio.create_task(upstream_mod.checked_target(profile, ALLOWED))
        await asyncio.sleep(0)
        gone.cancel()
        release.set()
        assert (await stays).addresses == (PUBLIC_ADDRESS,)
        upstream_mod._checked.clear()


# SSH (#1000)

SSH_HOST = "git.example.com"
SSH_OTHER = "git2.example.com"
IDENT = b"SSH-2.0-test\r\n"
SERVER_IDENT = b"SSH-2.0-OpenSSH_9.9\r\n"
CURVE = "curve25519-sha256"
GROUP14 = "diffie-hellman-group14-sha256"
GEX = "diffie-hellman-group-exchange-sha256"

# An ed25519 host key (bytes 0..31) and its fingerprint, which ssh-keygen -lf
# prints for the same blob; held as a constant so the check is not circular.
HOST_KEY = bytes.fromhex(
    "0000000b7373682d6564323535313900000020000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
)
PIN = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA"
WRONG_PIN = "SHA256:" + "A" * 43


def ssh_string(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def ssh_packet(payload: bytes) -> bytes:
    """An SSH binary packet before NEWKEYS: no cipher, no MAC (RFC 4253 section 6)."""
    padding = 8 - (5 + len(payload)) % 8
    if padding < 4:
        padding += 8
    length = 1 + len(payload) + padding
    return length.to_bytes(4, "big") + bytes([padding]) + payload + b"\x00" * padding


def kexinit(kex: list[str]) -> bytes:
    """A KEXINIT packet naming ``kex`` and nothing unusual in the other nine lists."""
    lists = b"".join(ssh_string(b"none") for _ in range(9))
    names = ssh_string(",".join(kex).encode())
    return ssh_packet(bytes([20]) + b"\x07" * 16 + names + lists + b"\x00" + bytes(4))


def kex_reply(message: int, blob: bytes = HOST_KEY) -> bytes:
    """A key-exchange reply packet: K_S first, then a value and a signature."""
    body = bytes([message]) + ssh_string(blob) + ssh_string(b"\x01" * 32) + ssh_string(b"sig")
    return ssh_packet(body)


def ignore() -> bytes:
    return ssh_packet(bytes([2]) + ssh_string(b"pad"))


def _ssh_profile(ssh: list[SshDestination], hosts: tuple[str, ...] = (ALLOWED,)) -> Profile:
    return Profile(
        name="agent1",
        auth=AuthConfig(bearer_token_env="TOK"),
        client_egress=ClientEgressConfig(
            source_networks=["127.0.0.0/8"], hosts=list(hosts), ssh=ssh
        ),
    )


class _SshServer:
    """An SSH service: sends its ``greeting`` on connect, records what reaches
    it and, with ``echo``, sends each chunk back unchanged."""

    def __init__(self) -> None:
        self.greeting = b""
        self.echo = False
        self.hang_up = False
        self.received = bytearray()
        self.dialed: list[int] = []
        self.port = 0
        self._server: asyncio.Server | None = None

    async def __aenter__(self) -> _SshServer:
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # A reset from the tunnel is how a test ends the session, not a failure.
        with contextlib.suppress(OSError):
            if self.greeting:
                writer.write(self.greeting)
                await writer.drain()
            while not self.hang_up and (data := await reader.read(65536)):
                self.received += data
                if self.echo:
                    writer.write(data)
                    await writer.drain()
        writer.close()


@pytest.fixture
async def ssh_upstream(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[_SshServer]:
    """An SSH destination on loopback that every allowed name resolves and connects to."""
    async with _SshServer() as server:

        async def dial(
            address: str, port: int
        ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            assert address == PUBLIC_ADDRESS  # the address the guard checked
            server.dialed.append(port)
            return await asyncio.open_connection("127.0.0.1", server.port)

        monkeypatch.setattr(egress, "_lookup", lambda _host, _port: [PUBLIC_ADDRESS])
        monkeypatch.setattr(perimeter, "open_stream", dial)
        yield server


@pytest.fixture
def ssh_listener(listener: dict[str, Profile]) -> dict[str, Profile]:
    """The listener with a profile granting two SSH services and one TLS host."""
    listener["agent1"] = _ssh_profile(
        [SshDestination(host=SSH_HOST), SshDestination(host=SSH_OTHER, port=2222)]
    )
    return listener


async def _until_closed(reader: asyncio.StreamReader) -> bytes:
    return await asyncio.wait_for(reader.read(), 5)


class TestSshConfig:
    def test_an_ssh_only_profile_is_valid_and_defaults_to_port_22(self) -> None:
        block = ClientEgressConfig(
            source_networks=["192.0.2.0/29"], ssh=[SshDestination(host=SSH_HOST)]
        )
        assert block.hosts == []
        assert (block.ssh[0].port, block.ssh[0].host_keys) == (22, [])

    def test_a_block_naming_nothing_is_refused(self) -> None:
        with pytest.raises(ValidationError, match="hosts or ssh"):
            ClientEgressConfig(source_networks=["192.0.2.0/29"])

    def test_port_443_is_the_tls_tunnels(self) -> None:
        with pytest.raises(ValidationError, match="443"):
            SshDestination(host=SSH_HOST, port=443)

    @pytest.mark.parametrize("port", [0, -1, 65536])
    def test_a_port_outside_the_range_is_refused(self, port: int) -> None:
        with pytest.raises(ValidationError):
            SshDestination(host=SSH_HOST, port=port)

    @pytest.mark.parametrize(
        "pin",
        [
            "SHA256:short",
            PIN + "=",
            PIN[:-1] + "!",
            "MD5:" + "a" * 43,
            "sha256:" + PIN[7:],
            PIN[7:],
            "",
        ],
    )
    def test_a_pin_is_a_sha256_fingerprint(self, pin: str) -> None:
        with pytest.raises(ValidationError, match="host_keys"):
            SshDestination(host=SSH_HOST, host_keys=[pin])

    def test_a_pin_listed_twice_is_refused(self) -> None:
        with pytest.raises(ValidationError, match="twice"):
            SshDestination(host=SSH_HOST, host_keys=[PIN, PIN])

    def test_at_most_eight_pins(self) -> None:
        pins = [f"SHA256:{chr(65 + n)}{'A' * 42}" for n in range(9)]
        assert len(SshDestination(host=SSH_HOST, host_keys=pins[:8]).host_keys) == 8
        with pytest.raises(ValidationError):
            SshDestination(host=SSH_HOST, host_keys=pins)

    def test_a_host_and_port_listed_twice_is_refused(self) -> None:
        with pytest.raises(ValidationError, match="twice"):
            ClientEgressConfig(
                source_networks=["192.0.2.0/29"],
                ssh=[SshDestination(host=SSH_HOST), SshDestination(host=SSH_HOST, port=22)],
            )

    def test_one_name_on_two_ports_is_two_destinations(self) -> None:
        block = ClientEgressConfig(
            source_networks=["192.0.2.0/29"],
            ssh=[SshDestination(host=SSH_HOST), SshDestination(host=SSH_HOST, port=2222)],
        )
        assert block.ssh_destination(SSH_HOST, 2222) is block.ssh[1]
        assert block.ssh_destination(SSH_HOST, 22) is block.ssh[0]
        assert block.ssh_destination(SSH_HOST, 2200) is None
        assert block.ssh_destination(OTHER, 22) is None

    @pytest.mark.parametrize(
        "host",
        ["*.example.com", "Git.Example.com", "git.example.com:22", "192.0.2.7", "localhost", ""],
    )
    def test_the_host_is_an_exact_lower_case_name(self, host: str) -> None:
        with pytest.raises(ValidationError, match="DNS name"):
            SshDestination(host=host)

    def test_an_unknown_key_is_refused(self) -> None:
        with pytest.raises(ValidationError):
            SshDestination.model_validate({"host": SSH_HOST, "password": "hunter2"})


class TestSshRefusals:
    def test_connect_names_a_port_to_parse(self) -> None:
        assert client_egress.parse_connect(b"CONNECT git.example.com:22 HTTP/1.1\r\n\r\n") == (
            SSH_HOST,
            22,
        )

    @pytest.mark.parametrize("port", ["0", "65536", "99999", "-1", "x"])
    def test_a_port_that_is_no_port_is_malformed(self, port: str) -> None:
        with pytest.raises(client_egress.TunnelRefusedError, match="malformed"):
            client_egress.parse_connect(f"CONNECT {SSH_HOST}:{port} HTTP/1.1\r\n\r\n".encode())

    def test_the_destination_carries_the_port(self) -> None:
        admitted = client_egress.ConnectListener().admit(
            b"CONNECT Git.Example.com:2222 HTTP/1.1\r\n\r\n"
        )
        assert admitted.destination == f"{SSH_HOST}:2222"

    def test_a_destination_too_long_for_the_row_is_refused_whole(self) -> None:
        """Never cut short: the relay reads the port back from the destination."""
        longest = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
        assert (
            client_egress.ConnectListener()
            .admit(f"CONNECT {longest}:22 HTTP/1.1\r\n\r\n".encode())
            .destination
            == f"{longest}:22"
        )
        with pytest.raises(client_egress.TunnelRefusedError) as exc:
            client_egress.parse_connect(f"CONNECT {longest}:2222 HTTP/1.1\r\n\r\n".encode())
        assert exc.value.reason == "malformed"

    @pytest.mark.parametrize(
        ("host", "port", "reason"),
        [
            (ALLOWED, 443, None),
            (OTHER, 443, "host_not_listed"),
            (SSH_HOST, 443, "host_not_listed"),
            (SSH_HOST, 22, None),
            (SSH_OTHER, 2222, None),
            (SSH_OTHER, 22, "host_not_listed"),
            (SSH_HOST, 2222, "host_not_listed"),
            (ALLOWED, 22, "host_not_listed"),
            (SSH_HOST, 2200, "port"),
            (ALLOWED, 80, "port"),
        ],
    )
    def test_the_rule_for_each_name_and_port(
        self, host: str, port: int, reason: str | None
    ) -> None:
        grant = Grant(
            origins=frozenset(),
            methods=frozenset(),
            enforcement=Mode.BLOCK,
            options={"ssh": frozenset({(SSH_HOST, 22), (SSH_OTHER, 2222)})},
            hosts=frozenset({ALLOWED}),
        )
        assert client_egress.ConnectListener().refusal(grant, host, port) == reason

    def test_a_caller_with_no_grant_reaches_nothing(self) -> None:
        listener = client_egress.ConnectListener()
        assert listener.refusal(None, SSH_HOST, 22) == "port"
        assert listener.refusal(None, ALLOWED, 443) == "host_not_listed"

    async def test_a_granted_name_and_port_is_tunnelled(
        self, ssh_listener: dict[str, Profile], ssh_upstream: _SshServer
    ) -> None:
        response, _reader, writer = await _connect(SSH_HOST, 22)
        assert response.startswith(b"HTTP/1.1 200 ")
        writer.close()

    @pytest.mark.parametrize(
        ("host", "port", "status", "reason"),
        [
            (SSH_OTHER, 22, b"403", b"host_not_listed"),
            (SSH_HOST, 2222, b"403", b"host_not_listed"),
            (SSH_HOST, 2200, b"403", b"port"),
            (ALLOWED, 22, b"403", b"host_not_listed"),
            (SSH_HOST, 443, b"403", b"host_not_listed"),
            (ALLOWED, 80, b"403", b"port"),
            (SSH_HOST, 0, b"400", b"malformed"),
            (SSH_HOST, 65536, b"400", b"malformed"),
        ],
    )
    async def test_anything_else_is_refused_before_connecting(
        self,
        ssh_listener: dict[str, Profile],
        ssh_upstream: _SshServer,
        host: str,
        port: int,
        status: bytes,
        reason: bytes,
    ) -> None:
        response, reader, writer = await _connect(host, port)
        assert response.startswith(b"HTTP/1.1 " + status)
        assert b"X-Trentina-Reason: " + reason + b"\r\n" in response
        assert await _closed(reader)
        assert ssh_upstream.dialed == []
        writer.close()

    @pytest.mark.parametrize("ports", [frozenset(), frozenset({2222})])
    async def test_a_private_name_reaches_only_the_port_its_entry_names(
        self,
        ssh_listener: dict[str, Profile],
        ssh_upstream: _SshServer,
        monkeypatch: pytest.MonkeyPatch,
        ports: frozenset[int],
    ) -> None:
        """a1063 holds through an SSH grant: a bare entry lifts the address rule
        on 80 and 443 only, and ``name:2222`` on 2222 only, so a private answer
        on 22 is refused either way."""
        monkeypatch.setattr(config_mod.get_config(), "fetch_private_ports", {SSH_HOST: ports})
        monkeypatch.setattr(egress, "_lookup", lambda _host, _port: ["10.0.0.9"])
        response, reader, writer = await _connect(SSH_HOST, 22)
        assert b"X-Trentina-Reason: non_global_address\r\n" in response
        assert await _closed(reader)
        assert ssh_upstream.dialed == []
        writer.close()

    async def test_each_port_is_its_own_check(
        self, ssh_listener: dict[str, Profile], ssh_upstream: _SshServer
    ) -> None:
        for port in (22, 443):
            await upstream_mod.checked_target(ssh_listener["agent1"], SSH_HOST, port)
        assert set(upstream_mod._checked) == {("agent1", SSH_HOST, 22), ("agent1", SSH_HOST, 443)}

    async def test_an_unlisted_port_is_audited_with_its_destination(
        self, ssh_listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        _response, _reader, writer = await _connect(SSH_OTHER, 22)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_allowlist", "host_not_listed")
        assert row["destination"] == f"{SSH_OTHER}:22"
        writer.close()

    async def test_an_ssh_only_profile_has_no_tls_hosts(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer
    ) -> None:
        listener["agent1"] = _ssh_profile([SshDestination(host=SSH_HOST)], hosts=())
        response, _reader, writer = await _connect(ALLOWED, 443)
        assert b"X-Trentina-Reason: host_not_listed\r\n" in response
        writer.close()
        response, _reader, writer = await _connect(SSH_HOST, 22)
        assert response.startswith(b"HTTP/1.1 200 ")
        writer.close()

    async def test_a_tls_host_still_tunnels_beside_ssh(
        self, ssh_listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        _response, reader, writer = await _connect(ALLOWED, 443)
        hello = client_hello(OTHER)
        writer.write(hello)
        assert await _closed(reader)
        (row,) = await _settled(audit_db)
        assert row["error_message"] == "sni_mismatch"
        assert ssh_upstream.dialed == [443]
        writer.close()


class TestSshUnpinned:
    async def test_bytes_flow_both_ways_unchanged(
        self, ssh_listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        ssh_upstream.echo = True
        response, reader, writer = await _connect(SSH_HOST, 22)
        assert response.startswith(b"HTTP/1.1 200 ")

        writer.write(IDENT + b"\x00\x01binary\xff")
        sent = IDENT + b"\x00\x01binary\xff"
        assert await asyncio.wait_for(reader.readexactly(len(sent)), 5) == sent
        writer.write(b"more")
        assert await asyncio.wait_for(reader.readexactly(4), 5) == b"more"
        writer.close()
        await writer.wait_closed()

        (row,) = await _settled(audit_db)
        assert bytes(ssh_upstream.received) == sent + b"more"
        assert ssh_upstream.dialed == [22]
        assert (row["profile"], row["backend"], row["tool"]) == ("agent1", "egress", "connect")
        assert row["outcome"] == "ok"
        assert (row["destination"], row["destination_kind"]) == (f"{SSH_HOST}:22", "tunnel")
        assert row["bytes_arrived"] == len(sent) + 4
        assert row["bytes_delivered"] == len(sent) + 4

    async def test_the_destination_names_a_non_default_port(
        self, ssh_listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        ssh_upstream.echo = True
        _response, reader, writer = await _connect(SSH_OTHER, 2222)
        writer.write(IDENT)
        assert await asyncio.wait_for(reader.readexactly(len(IDENT)), 5) == IDENT
        writer.close()
        (row,) = await _settled(audit_db)
        assert row["destination"] == f"{SSH_OTHER}:2222"
        assert ssh_upstream.dialed == [2222]

    @pytest.mark.parametrize(
        ("first_bytes", "reason"),
        [
            (client_hello(ALLOWED) + b"\n", "not_ssh"),
            (b"GET / HTTP/1.1\r\nHost: git.example.com\r\n\r\n", "not_ssh"),
            (b"SSH-1.99-old\r\n", "not_ssh"),
            (b"SSH-1.0-older\r\n", "not_ssh"),
            (b"SSH-2.0-" + b"a" * 300 + b"\n", "not_ssh"),
            (b"SSH-2.0-no-newline", "no_ident"),
        ],
        ids=["tls", "plain-http", "ssh-1.99", "ssh-1", "over-long", "closed-mid-line"],
    )
    async def test_a_client_that_is_not_speaking_ssh_is_closed_unforwarded(
        self,
        ssh_listener: dict[str, Profile],
        ssh_upstream: _SshServer,
        audit_db: Path,
        first_bytes: bytes,
        reason: str,
    ) -> None:
        response, reader, writer = await _connect(SSH_HOST, 22)
        assert response.startswith(b"HTTP/1.1 200")
        writer.write(first_bytes)
        if reason == "no_ident":
            writer.write_eof()
        assert await _closed(reader)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", reason)
        assert bytes(ssh_upstream.received) == b""
        writer.close()

    async def test_a_client_that_sends_nothing_is_dropped(
        self,
        ssh_listener: dict[str, Profile],
        ssh_upstream: _SshServer,
        audit_db: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(client_egress, "HELLO_TIMEOUT", 0.2)
        _response, reader, writer = await _connect(SSH_HOST, 22)
        assert await _closed(reader)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "no_ident")
        writer.close()


SERVER_KEXINIT = kexinit([CURVE, GEX, GROUP14])
CLIENT_KEXINIT = kexinit([CURVE, GROUP14])
GEX_CLIENT_KEXINIT = kexinit([GEX, CURVE])


async def _handshake(
    listener: dict[str, Profile],
    server: _SshServer,
    *,
    pins: list[str],
    script: bytes,
    client_kexinit: bytes = CLIENT_KEXINIT,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a pinned tunnel to a server that sends ``script``; the client sends its
    identification and KEXINIT."""
    listener["agent1"] = _ssh_profile([SshDestination(host=SSH_HOST, host_keys=pins)])
    server.greeting = script
    response, reader, writer = await _connect(SSH_HOST, 22)
    assert response.startswith(b"HTTP/1.1 200")
    writer.write(IDENT + client_kexinit)
    return reader, writer


class TestSshPinned:
    async def test_a_matching_pin_lets_the_reply_and_what_follows_through(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        script = SERVER_IDENT + SERVER_KEXINIT + kex_reply(31) + b"later"
        reader, writer = await _handshake(
            listener, ssh_upstream, pins=[WRONG_PIN, PIN], script=script
        )
        assert await asyncio.wait_for(reader.readexactly(len(script)), 5) == script
        writer.write(b"after")
        writer.close()
        await writer.wait_closed()

        (row,) = await _settled(audit_db)
        assert row["outcome"] == "ok"
        assert row["destination"] == f"{SSH_HOST}:22"
        assert bytes(ssh_upstream.received) == IDENT + CLIENT_KEXINIT + b"after"
        assert row["bytes_arrived"] == len(script)
        assert row["bytes_delivered"] == len(IDENT + CLIENT_KEXINIT) + 5

    async def test_a_preamble_before_the_identification_is_forwarded(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer
    ) -> None:
        script = b"welcome\r\n" + SERVER_IDENT + SERVER_KEXINIT + kex_reply(31)
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=script)
        assert await asyncio.wait_for(reader.readexactly(len(script)), 5) == script
        writer.close()

    async def test_a_server_whose_key_is_not_pinned_never_reaches_the_client(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        reply = kex_reply(31)
        script = SERVER_IDENT + SERVER_KEXINIT + reply + b"later"
        reader, writer = await _handshake(listener, ssh_upstream, pins=[WRONG_PIN], script=script)
        got = await _until_closed(reader)
        # Everything before the reply is the client's to read; the reply is not.
        assert got == SERVER_IDENT + SERVER_KEXINIT
        assert reply not in got
        (row,) = await _settled(audit_db)
        # The row names the key the server presented: HOST_KEY's is PIN.
        assert (row["outcome"], row["error_message"]) == (
            "denied_guard",
            f"host_key_mismatch {PIN}",
        )
        writer.close()

    async def test_a_reply_ahead_of_the_kexinit_never_reaches_the_client(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        reply = kex_reply(31, b"\x00\x00\x00\x01x")
        script = SERVER_IDENT + reply + SERVER_KEXINIT
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=script)
        assert await _until_closed(reader) == SERVER_IDENT
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "not_ssh")
        writer.close()

    async def test_a_different_key_with_the_same_type_is_a_mismatch(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        other = HOST_KEY[:-1] + b"\x00"
        script = SERVER_IDENT + SERVER_KEXINIT + kex_reply(31, other)
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=script)
        assert await _until_closed(reader) == SERVER_IDENT + SERVER_KEXINIT
        (row,) = await _settled(audit_db)
        assert row["error_message"].startswith("host_key_mismatch SHA256:")
        writer.close()

    async def test_the_client_kexinit_still_reaches_the_server_before_the_reply(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        script = SERVER_IDENT + SERVER_KEXINIT + kex_reply(31, b"\x00\x00\x00\x01x")
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=script)
        await _until_closed(reader)
        await _settled(audit_db)
        assert bytes(ssh_upstream.received).startswith(IDENT + CLIENT_KEXINIT)
        writer.close()

    async def test_group_exchange_passes_the_group_and_checks_the_reply(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        group = kex_reply(31, b"\x00\x00\x00\x02ab")  # GEX_GROUP: p and g, not a host key
        script = SERVER_IDENT + SERVER_KEXINIT + group + kex_reply(33) + b"later"
        reader, writer = await _handshake(
            listener, ssh_upstream, pins=[PIN], script=script, client_kexinit=GEX_CLIENT_KEXINIT
        )
        assert await asyncio.wait_for(reader.readexactly(len(script)), 5) == script
        writer.close()
        (row,) = await _settled(audit_db)
        assert row["outcome"] == "ok"

    async def test_group_exchange_holds_the_reply_to_the_pins(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        group = kex_reply(31, b"\x00\x00\x00\x02ab")
        reply = kex_reply(33)
        script = SERVER_IDENT + SERVER_KEXINIT + group + reply + b"later"
        reader, writer = await _handshake(
            listener,
            ssh_upstream,
            pins=[WRONG_PIN],
            script=script,
            client_kexinit=GEX_CLIENT_KEXINIT,
        )
        got = await _until_closed(reader)
        assert got == SERVER_IDENT + SERVER_KEXINIT + group
        (row,) = await _settled(audit_db)
        assert row["error_message"].startswith("host_key_mismatch SHA256:")
        writer.close()

    async def test_no_common_key_exchange_is_no_host_key(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        reply = kex_reply(31)
        script = SERVER_IDENT + SERVER_KEXINIT + reply
        reader, writer = await _handshake(
            listener,
            ssh_upstream,
            pins=[PIN],
            script=script,
            client_kexinit=kexinit(["sntrup761x25519-sha512"]),
        )
        assert reply not in await _until_closed(reader)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "no_host_key")
        writer.close()

    async def test_a_server_past_its_packet_budget_is_no_host_key(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        reply = kex_reply(31)
        script = SERVER_IDENT + SERVER_KEXINIT + ignore() * 10 + reply
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=script)
        assert reply not in await _until_closed(reader)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "no_host_key")
        writer.close()

    async def test_a_server_that_says_nothing_is_no_host_key(
        self,
        listener: dict[str, Profile],
        ssh_upstream: _SshServer,
        audit_db: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(client_egress, "KEX_TIMEOUT", 0.3)
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=b"")
        assert await _until_closed(reader) == b""
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "no_host_key")
        writer.close()

    async def test_a_server_that_hangs_up_early_is_no_host_key(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        # The server hangs up in the middle of its KEXINIT.
        ssh_upstream.hang_up = True
        script = SERVER_IDENT + SERVER_KEXINIT[:10]
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=script)
        # Only whole packets are forwarded, so the half KEXINIT goes no further.
        assert await _until_closed(reader) == SERVER_IDENT
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "no_host_key")
        writer.close()

    async def test_a_server_speaking_ssh_1_is_not_ssh(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        reader, writer = await _handshake(
            listener, ssh_upstream, pins=[PIN], script=b"SSH-1.5-old\r\n" + SERVER_KEXINIT
        )
        assert await _until_closed(reader) == b""
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "not_ssh")
        writer.close()

    @pytest.mark.parametrize(
        "script",
        [
            # More preamble than the server may send before its identification.
            b"welcome to the forge\r\n" * 400 + SERVER_IDENT,
            # An identification line longer than RFC 4253 allows.
            b"SSH-2.0-" + b"a" * 300 + b"\r\n" + SERVER_KEXINIT,
        ],
        ids=["preamble", "identification"],
    )
    async def test_a_server_past_its_line_limits_is_not_ssh(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path, script: bytes
    ) -> None:
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=script)
        assert await _until_closed(reader) == b""
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "not_ssh")
        writer.close()

    async def test_a_server_packet_with_an_impossible_length_is_not_ssh(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        script = SERVER_IDENT + b"\x00\x00\x00\x01\x00"
        reader, writer = await _handshake(listener, ssh_upstream, pins=[PIN], script=script)
        assert await _until_closed(reader) == SERVER_IDENT
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "not_ssh")
        writer.close()

    async def test_a_client_kexinit_that_is_not_one_is_not_ssh(
        self, listener: dict[str, Profile], ssh_upstream: _SshServer, audit_db: Path
    ) -> None:
        script = SERVER_IDENT + SERVER_KEXINIT
        reader, writer = await _handshake(
            listener,
            ssh_upstream,
            pins=[PIN],
            script=script,
            client_kexinit=ssh_packet(bytes([21]) + b"x" * 30),
        )
        await _until_closed(reader)
        (row,) = await _settled(audit_db)
        assert (row["outcome"], row["error_message"]) == ("denied_guard", "not_ssh")
        writer.close()


class TestSshWire:
    def test_a_fingerprint_is_what_ssh_keygen_prints(self) -> None:
        # The constant PIN is ssh-keygen -lf's output for HOST_KEY.
        fingerprint = client_egress.host_key_fingerprint(kex_reply(31)[5:])
        assert fingerprint == PIN
        assert re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint)

    def test_a_fingerprint_is_the_unpadded_digest_of_the_blob(self) -> None:
        payload = bytes([31]) + ssh_string(b"key blob")
        digest = base64.b64encode(hashlib.sha256(b"key blob").digest()).decode()
        assert digest.endswith("=")
        assert client_egress.host_key_fingerprint(payload) == f"SHA256:{digest.rstrip('=')}"

    @pytest.mark.parametrize(
        "payload",
        [b"", b"\x1f", b"\x1f\x00\x00", b"\x1f\x00\x00\x00\x00", b"\x1f\x00\x00\x00\x09ab"],
    )
    def test_a_reply_that_ends_before_its_key_is_an_error(self, payload: bytes) -> None:
        with pytest.raises(ValueError, match=r"truncated|no host key"):
            client_egress.host_key_fingerprint(payload)

    def test_the_clients_first_algorithm_the_server_offers_wins(self) -> None:
        assert client_egress.negotiated_kex([CURVE, GROUP14], [GROUP14, CURVE]) == CURVE
        assert client_egress.negotiated_kex([GROUP14, CURVE], [CURVE, GROUP14]) == GROUP14
        assert client_egress.negotiated_kex([GEX, CURVE], [CURVE]) == CURVE

    def test_no_common_algorithm_is_none(self) -> None:
        assert client_egress.negotiated_kex([CURVE], [GROUP14]) is None
        assert client_egress.negotiated_kex([], [CURVE]) is None
        assert client_egress.negotiated_kex([CURVE], []) is None

    def test_kexinit_names_its_algorithms_in_order(self) -> None:
        payload = SERVER_KEXINIT[5:]
        assert client_egress.kexinit_algorithms(payload) == [CURVE, GEX, GROUP14]

    @pytest.mark.parametrize("message", [0, 19, 21, 31])
    def test_only_a_kexinit_is_one(self, message: int) -> None:
        with pytest.raises(ValueError, match="not a KEXINIT"):
            client_egress.kexinit_algorithms(bytes([message]) + bytes(16) + ssh_string(b"x"))

    def test_a_truncated_kexinit_is_an_error(self) -> None:
        with pytest.raises(ValueError, match="truncated"):
            client_egress.kexinit_algorithms(bytes([20]) + bytes(10))

    async def test_a_packet_is_returned_whole_with_its_payload(self) -> None:
        packet = ssh_packet(b"\x14payload")
        reader = asyncio.StreamReader()
        reader.feed_data(packet + b"next")
        assert await client_egress.read_ssh_packet(reader) == (packet, b"\x14payload")
        assert await reader.readexactly(4) == b"next"

    @pytest.mark.parametrize("length", [0, 1, 4])
    async def test_a_length_under_five_is_refused(self, length: int) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(length.to_bytes(4, "big") + bytes(8))
        with pytest.raises(ValueError, match="packet length"):
            await client_egress.read_ssh_packet(reader)

    async def test_a_length_over_256_kib_is_refused_unread(self) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data((256 * 1024 + 1).to_bytes(4, "big"))
        with pytest.raises(ValueError, match="packet length"):
            await client_egress.read_ssh_packet(reader)

    @pytest.mark.parametrize(
        "body", [b"\x04" + b"\x00" * 4, b"\xc8" + b"\x00" * 7, b"\x08" + b"\x00" * 7]
    )
    async def test_padding_that_leaves_no_payload_is_refused(self, body: bytes) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(len(body).to_bytes(4, "big") + body)
        with pytest.raises(ValueError, match="padding length"):
            await client_egress.read_ssh_packet(reader)

    async def test_a_stream_that_ends_mid_packet_is_incomplete(self) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(ssh_packet(b"\x14abc")[:-3])
        reader.feed_eof()
        with pytest.raises(asyncio.IncompleteReadError):
            await client_egress.read_ssh_packet(reader)
