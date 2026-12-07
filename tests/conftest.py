"""Shared fixtures for gateway tests."""

from __future__ import annotations

import contextlib
import os
import pathlib
import sys
from collections.abc import Iterator
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from tests.backend_oauth_harness import FakeServer, profile_with_era
from trentina import config as config_mod
from trentina import database as database_mod
from trentina import logsafe
from trentina import perimeter_db as perimeter_db_mod
from trentina.gateway import session_marks
from trentina.gateway import upstream as upstream_mod
from trentina.gateway.aggregate import reset_profile_tools_cache
from trentina.gateway.at_rest import reset as reset_at_rest
from trentina.gateway.backend import reset_tool_list_cache
from trentina.gateway.circuit import breaker
from trentina.gateway.loader import reset_active_config
from trentina.gateway.matrix_proxy import reset_extractors
from trentina.gateway.request_units import reset_request_units
from trentina.gateway.verdict_cache import reset_verdict_cache
from trentina.orchestrator import reset_scanned
from trentina.quarantine.l3_cache import reset_l3_cache
from trentina.quarantine.limiter import reset_limiters
from trentina.quarantine.providers import reset_provider

if TYPE_CHECKING:
    from trentina.gateway.profile import Profile


# The in-image suites load the L2 model in every xdist worker (about 1.5 GB at
# peak) and start an OCR or PDF child of about the same again. A fixed `-n 4`
# was four of those on a seat with a 4 GB ceiling, and the kernel killed
# workers until the run failed. So `sdlc ci`'s image-tests pass `-n auto` with
# `--worker-mb`, and the worker count is the memory this container can still
# take divided by that, never more than its CPUs (`--maxprocesses` keeps the
# GitHub runners at the four they always ran). One that fits runs in-process:
# a lone xdist worker costs a controller and saves nothing. Without
# `--worker-mb`, `-n auto` means what xdist says it means.
MIB = 1024 * 1024


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--worker-mb",
        type=int,
        default=0,
        help="size `-n auto` by memory: the MB one xdist worker needs at its peak",
    )


def _cgroup_headroom_mb(
    root: pathlib.Path = pathlib.Path("/sys/fs/cgroup"),
    membership: pathlib.Path = pathlib.Path("/proc/self/cgroup"),
) -> int | None:
    """What the tightest cgroup from this process up to the root can still take.

    Leaf to root, because a limit set on a parent binds a child that shows
    `max`, and rootless podman drops a child's own `--memory` when the
    controller is not delegated. Inactive page cache counts as free: the kernel
    reclaims it before it kills anything. A level without a `memory.max` (the
    root, or the controller not enabled there) sets no limit.
    """
    rel = membership.read_text(encoding="utf-8").partition("::")[2].strip()
    node = root / rel.lstrip("/")
    found: list[int] = []
    for level in (node, *node.parents):
        limit = level / "memory.max"
        if limit.is_file() and limit.read_text(encoding="utf-8").strip().isdigit():
            used = int((level / "memory.current").read_text(encoding="utf-8"))
            stat = dict(
                line.split()
                for line in (level / "memory.stat").read_text(encoding="utf-8").splitlines()
            )
            found.append(
                (int(limit.read_text(encoding="utf-8")) - used + int(stat["inactive_file"])) // MIB
            )
        if level == root:
            break
    return min(found, default=None)


def _mem_available_mb(meminfo_path: pathlib.Path = pathlib.Path("/proc/meminfo")) -> int:
    meminfo = dict(
        line.split(":", 1) for line in meminfo_path.read_text(encoding="utf-8").splitlines()
    )
    return int(meminfo["MemAvailable"].split()[0]) // 1024


def pytest_xdist_auto_num_workers(config: pytest.Config) -> int | None:
    per_worker: int = config.getoption("worker_mb")
    if per_worker < 1:
        return None
    headroom = max(
        0, min(mb for mb in (_cgroup_headroom_mb(), _mem_available_mb()) if mb is not None)
    )
    cpus = os.process_cpu_count() or 1
    fits = min(cpus, headroom // per_worker)
    workers = fits if fits > 1 else 0
    print(
        f"xdist: {headroom} MB free at {per_worker} MB a worker, {cpus} CPUs: "
        f"{workers or 'no'} workers",
        file=sys.stderr,
    )
    return workers


@pytest.fixture(autouse=True)
def _reset_singletons() -> None:
    """Reset global singletons before every test."""
    breaker.reset()
    reset_provider()
    reset_limiters()
    # A test that boots the gateway (test_logging_config) leaves an
    # ActiveConfig registered for the rest of the session. Admin tools read
    # that singleton to tell a multi-tenant gateway from a standalone server,
    # so a leftover turns later tests into a different scope than they wrote.
    reset_active_config()
    reset_extractors()
    reset_tool_list_cache()
    reset_profile_tools_cache()
    reset_verdict_cache()
    reset_l3_cache()
    # A mark in one test must not put a later test's fresh session in its
    # profile's cool-down (#900).
    session_marks.clear()
    # The KEK is read once and kept; a test that sets one must not seal the
    # stores of every test after it.
    reset_at_rest()
    reset_request_units()
    reset_scanned()
    # The sqlite connection is bound to the thread that created it, and
    # Starlette's TestClient runs apps on a worker thread — a connection one
    # test created on the main thread poisons the next test's defend()
    # audit write with sqlite3.ProgrammingError. Fresh connection per test.
    if database_mod._db is not None:
        with contextlib.suppress(Exception):
            # close() is itself thread-bound; dropping the reference is the
            # part that matters.
            database_mod._db.close()
        database_mod._db = None
    # The sweep clock is a module global, and "already swept" is the lenient
    # state: a test that leaves it set makes the next test's first audit write
    # skip the retention sweep entirely. Clearing it leaves every test with
    # the sweep DUE, which is the strict reading and the one production has on
    # its first call after start.
    database_mod._last_sweep = None
    # Same for the perimeter store, which is a second connection with the
    # same thread affinity.
    if perimeter_db_mod._db is not None:
        with contextlib.suppress(Exception):
            perimeter_db_mod._db.close()
        perimeter_db_mod._db = None
    # The upstream pool holds httpx clients bound to the event loop of the
    # test that opened them. A later test on the same worker that closes the
    # pool (a gateway lifespan exit) then closes them on a dead loop, and
    # raises "Event loop is closed". Dropping the references is enough: the
    # loop that owned them is gone.
    upstream_mod._pool.clear()


@pytest.fixture(autouse=True)
def _sse_drain_latch_is_not_held() -> None:
    """Keep ``sse_starlette``'s shutdown latch off, for every served app (#657).

    ``sse_starlette.sse.AppStatus.should_exit`` is a CLASS attribute — one
    boolean for the whole process — and nothing ever sets it back to False.
    ``_listen_for_exit_signal`` returns the moment it is True, which ends the
    SSE stream a response is being written to. An MCP server answers a POST
    over SSE, so a held latch means: transport created, "Closing SSE writer",
    "Request stream 1 not found", and uvicorn's "ASGI callable returned
    without completing response". The client sees ``MCPError: SSE stream ended
    without a response`` on ``initialize``, which reads like a broken gateway
    and is a library flag left standing.

    A test harness serves uvicorn over and over in one process, and every
    teardown sets ``server.should_exit``. ``_shutdown_watcher`` polls for that
    through signal-handler introspection and latches ``AppStatus.should_exit``
    — so the third served app in a process (the poll is every 0.5 s, which is
    why it is not the second) could no longer answer a single request. That is
    #657: it was read as a defect in the in-process MCP server stack that
    needed a test boundary to work around, and it is neither. It is one global
    flag, and it is why only the first gateway pair per process worked.

    Disabling the automatic drain is the fix rather than clearing the flag on
    the way out: the watcher holds a reference to the server that is shutting
    down and would re-latch within its poll interval, so a reset races it.
    With the drain off, only a real SIGINT/SIGTERM through
    ``AppStatus.handle_exit`` can set it, and a test process gets neither.
    Nothing is lost at shutdown — uvicorn sends ``http.disconnect`` and
    ``_listen_for_disconnect`` ends the stream on that, which is the path a
    closing client already takes.

    Production is untouched: a gateway serves one app for the life of the
    process, so the latch there fires once, at the shutdown it is meant for.
    """
    from sse_starlette.sse import AppStatus

    AppStatus.disable_automatic_graceful_drain()
    AppStatus.should_exit = False


@pytest.fixture(autouse=True)
def _isolated_perimeter_store(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a test write the developer's real perimeter store.

    ``scan_tool_list`` persists every verdict it reaches, so without this a
    unit test leaves rows in ~/.local/share/trentina/perimeter.db — and
    a verdict cached from a mocked pipeline is exactly the kind of row that
    should not outlive the test that invented it.
    """
    # In a subdirectory, not tmp_path itself: read_tool refuses Trentina's own
    # state directories (#261), and tests read files they wrote to tmp_path.
    monkeypatch.setenv("TRENTINA_PERIMETER_DB", str(tmp_path / "state" / "perimeter.db"))
    config_mod._config = None


@pytest.fixture(autouse=True)
def _isolated_blocklist(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Never let a test write the developer's real blocklist and audit database.

    The perimeter store next door has had this since it was written; this one
    did not, and only the opt-in ``env`` fixture below set ``QUARANTINE_DB``.
    Everything else — every ``record_gateway_call``, every block refusal — went
    to ~/.local/share/trentina/trentina.db, the real one. On this machine that
    had reached 20 MB of ``agent1`` and ``testp`` rows, which is a suite writing
    audit history for profiles that never existed.

    It also made the suite flaky rather than merely dirty: pytest runs under
    xdist here, so several workers opened that one file at once and a migration
    taking ``BEGIN IMMEDIATE`` raised ``OperationalError`` in whichever worker
    lost. Those failures land in federation and backend tests that have nothing
    to do with SQLite, and they pass on a serial re-run, which is the worst
    shape a failure can have.

    The DB handle is a module global, so it is dropped on the way in as well as
    out: a cached connection to a previous test's file is the same leak with a
    shorter reach.
    """
    monkeypatch.setenv("QUARANTINE_DB", str(tmp_path / "state" / "trentina.db"))
    config_mod._config = None
    database_mod._db = None
    yield
    database_mod._db = None


@pytest.fixture(autouse=True)
def _isolated_fastmcp_home(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a test write the developer's real FastMCP data dir.

    ``OAuthProxy`` builds its DCR client store as a ``FileTreeStore`` under
    ``settings.home / oauth-proxy / <key fingerprint>``, keyed only on the
    upstream secret. Without this, every provider test (and every pytest
    process on the box) shares ONE on-disk store at
    ~/.local/share/fastmcp/oauth-proxy, so two runs that overlap race on the
    same client record — a confidential registration read back as the public
    one a concurrent run wrote. Isolating ``home`` per test also stops the
    suite littering that dir with hour-TTL records on every run.
    """
    import fastmcp

    monkeypatch.setattr(fastmcp.settings, "home", tmp_path / "fastmcp")


@pytest.fixture(autouse=True)
def _reset_oauth_module_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Reset the OAuth modules' process-wide state around every test (#664).

    ``backend_oauth._live_flows`` / ``_on_grant_stored``, the
    ``backend_tokens._store`` singleton and ``oauth_store``'s cull task are
    module globals that only some tests replaced, so what a test left behind
    (a registered hook, a sweeper task holding another test's storage, a store
    over a finished test's ``tmp_path``) reached whichever test a worker ran
    next. That made the OAuth failures depend on scheduling order and load.
    Cost: three attribute sets per test.
    """
    from trentina.gateway import backend_oauth, backend_tokens, oauth_store

    monkeypatch.setattr(backend_oauth, "_live_flows", {})
    monkeypatch.setattr(backend_oauth, "_on_grant_stored", [])
    monkeypatch.setattr(backend_tokens, "_store", None)
    oauth_store.reset_cull_task()
    yield
    oauth_store.reset_cull_task()


@pytest.fixture(autouse=True)
def _tools_not_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests that are not about pinning (#469) see every tool served and called.
    ``tests/test_tool_pins.py`` puts the real checks back."""
    from trentina.gateway import tool_pins

    monkeypatch.setattr(
        tool_pins, "check_tools", lambda url, backend, tools, *, federated=False: tools
    )
    # The call gate too (#469): without this every remote-tool call in the suite
    # would be refused as unpinned. Patched as a module attr, which is why the
    # gate calls ``tool_pins.held`` rather than an imported name.
    monkeypatch.setattr(tool_pins, "held", lambda url, tool, served=None: False)


@pytest.fixture(autouse=True)
def _nothing_held() -> Iterator[None]:
    """No test inherits another's secrets (#341). ``logsafe`` holds every
    secret the loader reads for the life of the process, and a fake token
    that is also a word ("kage", "slack") would be cut from a later test's
    log lines."""
    logsafe._forget_all()
    yield
    logsafe._forget_all()


@pytest.fixture(autouse=True)
def _no_startup_scrub(monkeypatch: pytest.MonkeyPatch) -> None:
    """A test that boots the gateway must not pop the test process's own env (#268).

    ``_run_with_gateway`` ends by removing startup-only secrets from
    ``os.environ``. Under pytest that is the developer's shell environment,
    for every test after it. ``tests/test_envscrub.py`` imports the real
    function directly and exercises it under ``monkeypatch``.
    """
    from trentina.gateway import envscrub

    monkeypatch.setattr(envscrub, "scrub_startup_secrets", lambda _extra=(): [])


@pytest.fixture(autouse=True)
def _no_ambient_gemini_key(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests must not inherit the shell's GEMINI_API_KEY.

    L3 resolves its provider through the calling profile's ``llm_keys`` — which
    standalone are the synthesized operator's, mirroring the environment. With a
    key in the environment, a test that forgot to patch the provider passes on
    one machine and fails on another — and worse, one that forgot to mock
    ``quarantine_detect`` makes a live Gemini call from a unit test. Tests that
    exercise L3 use the ``standalone_l3`` fixture, which provides a test key and
    a network tripwire.

    The provider integration suite is the one deliberate exception: it exists
    to make live calls and reads the key from the environment at call time.
    """
    if "integration" in request.node.path.name:
        yield
        return
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    config_mod._config = None
    yield
    config_mod._config = None


@pytest.fixture
def env(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[pathlib.Path]:
    """For tests/mode_harness.py: an L3 key, a private blocklist, fresh config."""
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("QUARANTINE_DB", str(tmp_path / "state" / "trentina.db"))
    monkeypatch.delenv("QUARANTINE_FALLBACK", raising=False)
    monkeypatch.delenv("TRENTINA_REQUIRE_L2", raising=False)
    monkeypatch.delenv("TRENTINA_REQUIRE_L3", raising=False)
    monkeypatch.setenv("QUARANTINE_TRUST_CONFIG", str(tmp_path / "state" / "no-such-trust.json"))
    config_mod._config = None
    database_mod._db = None
    yield tmp_path
    config_mod._config = None
    database_mod._db = None


@pytest.fixture
def standalone_l3(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Standalone L3: a resolvable Gemini key, plus a network tripwire.

    Since 3.0.0 the standalone server is a synthesized operator profile, so L3
    resolves its provider through that profile's ``llm_keys`` (which mirror the
    environment). A unit test exercising L3 therefore needs a key present so
    ``resolve_profile_llm`` passes and the ``get_provider`` mock runs. The
    tripwire makes a forgotten mock fail loudly instead of reaching the network
    or producing a silent ``l3_unavailable`` the test might accept — a stronger
    safety property than the bare key-strip it layers on.
    """

    async def _refuse(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("unit test reached the network (httpx.AsyncClient.send)")

    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("TRENTINA_MODEL_PROVIDER", "gemini")
    monkeypatch.setattr("httpx.AsyncClient.send", _refuse)
    config_mod._config = None
    reset_provider()
    yield
    config_mod._config = None
    reset_provider()


@pytest.fixture(autouse=True)
def _no_ocr_process(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Images are left unread unless a test asks for OCR (``@pytest.mark.ocr``).

    OCR is a child process that loads three models: about a second before the
    first image is read. Hundreds of tests pass a few bytes with a PNG
    signature through the unpack stage to see them counted unread, and none
    of them should start it.
    """
    if "ocr" in request.keywords:
        return
    from trentina.unpack import scan

    monkeypatch.setattr(scan, "read_images", lambda images: [None] * len(images))


@pytest.fixture
def read_only_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every remote tool is one its backend annotated ``readOnlyHint``.

    A test whose backend never listed its tools gets an unannotated one, and
    the router treats that as a tool that may write (#425).

    ``cached_tool_read_only`` is bound as a module-local name wherever it is
    used, so each caller is patched where it resolves it: argument
    normalization in ``gateway/request_edge.py`` and the acted-vs-refused
    helper in ``gateway/results.py`` (both lifted out of the router in PR3a).
    """
    monkeypatch.setattr(
        "trentina.gateway.request_edge.cached_tool_read_only",
        lambda _url, _owner, _tool: True,
    )
    monkeypatch.setattr(
        "trentina.gateway.results.cached_tool_read_only",
        lambda _url, _owner, _tool: True,
    )


# ------------------------------------------------- backend OAuth (#479)

#: A grant-store key of a generated key's length (``openssl rand -base64 48``).
BACKEND_TOKEN_KEY = "k" * 64


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path) -> FakeServer:
    """The fake resource and authorization server, a key, and an empty grant store."""
    from tests.egress_harness import route
    from trentina.gateway import backend_oauth, backend_tokens

    fake = FakeServer()
    route(monkeypatch, fake.handle, {"internal.example": ["10.0.0.7"]})
    monkeypatch.setenv(backend_tokens.KEY_ENV, BACKEND_TOKEN_KEY)
    monkeypatch.setenv("TRENTINA_OAUTH_BASE_URL", "https://gw.example")
    monkeypatch.setattr(backend_tokens, "_store", backend_tokens.open_backend_token_store(tmp_path))
    monkeypatch.setattr(backend_oauth, "_live_flows", {})
    monkeypatch.setattr(backend_oauth, "record_gateway_call", lambda *_a, **_k: None)
    return fake


@pytest.fixture
def profiles(monkeypatch: pytest.MonkeyPatch) -> dict[str, Profile]:
    """Two profiles holding the same OAuth backend, as the live config."""
    from trentina.gateway import loader

    live = {"josui": profile_with_era("josui"), "kagetora": profile_with_era("kagetora")}
    active = SimpleNamespace(config=SimpleNamespace(profiles=live))
    monkeypatch.setattr(loader, "get_active_config", lambda: active)
    return live
