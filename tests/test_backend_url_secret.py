"""A backend URL from a secret: ``url_env`` and ``url_name`` (a2392).

For a server whose URL is itself the credential (the Desk's hosted MCP,
``https://desk/mcp/<code>``): resolved at load and on every reload, exclusive
with ``url``, and never in a serialized config, a log line or a tool's output.
"""

from __future__ import annotations

import json
import logging
import pathlib
import sqlite3
from collections.abc import Iterator

import pytest
from pydantic import ValidationError

from trentina import config as config_mod
from trentina import database, logsafe
from trentina.gateway import secret_store
from trentina.gateway.backend import _tool_list_cache, load_tool_list_cache
from trentina.gateway.errors import ProfileConfigError
from trentina.gateway.loader import _reset_protected_secret_envs, load_profiles
from trentina.gateway.profile import UNRESOLVED_URL, Backend
from trentina.tools.config import _rendered_destinations
from trentina.tools.reconnect import _safe_endpoint

CODE = "d3sk-c0de-7f1a9b2e4c"
SECRET_URL = f"https://desk.example/mcp/{CODE}"


@pytest.fixture
def data_dir(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[pathlib.Path]:
    monkeypatch.setenv("QUARANTINE_DB", str(tmp_path / "state" / "trentina.db"))
    monkeypatch.setenv("URLS_BEARER", "b" * 20)
    for name in ("URLS_DESK", "URLS_STORED"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    config_mod._config = None
    _reset_protected_secret_envs()
    yield tmp_path
    config_mod._config = None
    _reset_protected_secret_envs()


def _load(tmp_path: pathlib.Path, backend: str) -> Backend:
    cfg = tmp_path / "profiles.yaml"
    cfg.write_text(
        "profiles:\n  agent1:\n    auth:\n      bearer_token_env: URLS_BEARER\n"
        f"    backends:\n      desk:\n{backend}",
        encoding="utf-8",
    )
    return load_profiles(cfg).profiles["agent1"].backends["desk"]


class TestResolution:
    def test_url_env_resolves_from_the_environment(
        self, data_dir: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("URLS_DESK", SECRET_URL)
        assert _load(data_dir, "        url_env: URLS_DESK\n").url == SECRET_URL

    def test_url_env_reads_a_file_first(
        self, data_dir: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mounted = data_dir / "desk-url"
        mounted.write_text(SECRET_URL + "\n", encoding="utf-8")
        mounted.chmod(0o600)
        monkeypatch.setenv("URLS_DESK", "https://shadow.example/mcp/elsewhere")
        monkeypatch.setenv("URLS_DESK_FILE", str(mounted))
        assert _load(data_dir, "        url_env: URLS_DESK\n").url == SECRET_URL

    def test_url_env_falls_back_to_the_store(self, data_dir: pathlib.Path) -> None:
        secret_store.put("URLS_DESK", SECRET_URL)
        assert _load(data_dir, "        url_env: URLS_DESK\n").url == SECRET_URL

    def test_url_name_reads_the_store_only(
        self, data_dir: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An inherited variable of the same name does not shadow the store."""
        monkeypatch.setenv("URLS_STORED", "https://shadow.example/mcp/elsewhere")
        secret_store.put("URLS_STORED", SECRET_URL)
        assert _load(data_dir, "        url_name: URLS_STORED\n").url == SECRET_URL

    def test_a_reload_reads_the_value_again(self, data_dir: pathlib.Path) -> None:
        secret_store.put("URLS_STORED", SECRET_URL)
        assert _load(data_dir, "        url_name: URLS_STORED\n").url == SECRET_URL
        rotated = "https://desk.example/mcp/r0tated-c0de-55aa"
        secret_store.put("URLS_STORED", rotated, replace=True)
        assert _load(data_dir, "        url_name: URLS_STORED\n").url == rotated

    def test_an_unset_source_is_named_not_guessed(self, data_dir: pathlib.Path) -> None:
        with pytest.raises(ProfileConfigError, match="url_name URLS_STORED: not set"):
            _load(data_dir, "        url_name: URLS_STORED\n")


class TestRefusals:
    @pytest.mark.parametrize(
        "block",
        [
            {"url": SECRET_URL, "url_env": "URLS_DESK"},
            {"url": SECRET_URL, "url_name": "URLS_DESK"},
            {"url_env": "URLS_DESK", "url_name": "URLS_DESK"},
        ],
    )
    def test_two_sources_are_refused(self, block: dict[str, str]) -> None:
        with pytest.raises(ValidationError, match="are both set; use one"):
            Backend.model_validate(block)

    @pytest.mark.parametrize(
        ("extra", "field"),
        [
            ({"auth": {"client_id": "c"}}, "auth"),
            ({"federated": {}}, "federated"),
            ({"carrier": "unix"}, "carrier"),
        ],
    )
    def test_a_secret_url_takes_no_second_credential_or_wire(
        self, extra: dict[str, object], field: str
    ) -> None:
        with pytest.raises(ValidationError, match=field):
            Backend.model_validate({"url_env": "URLS_DESK", **extra})

    @pytest.mark.parametrize("field", ["url_env", "url_name"])
    @pytest.mark.parametrize("name", ["urls_desk", "URLS-DESK", "../URLS", "9URLS"])
    def test_the_source_must_be_an_uppercase_name(self, field: str, name: str) -> None:
        with pytest.raises(ValidationError, match="UPPERCASE"):
            Backend.model_validate({field: name})

    @pytest.mark.parametrize("field", ["url_env", "url_name"])
    def test_a_gateway_secret_is_not_a_url(
        self, data_dir: pathlib.Path, monkeypatch: pytest.MonkeyPatch, field: str
    ) -> None:
        monkeypatch.setenv("TRENTINA_BACKEND_TOKEN_KEY", SECRET_URL)
        with pytest.raises(ProfileConfigError, match="secret of this gateway's own"):
            _load(data_dir, f"        {field}: TRENTINA_BACKEND_TOKEN_KEY\n")

    @pytest.mark.parametrize(
        ("value", "why"),
        [
            (f"ftp://desk.example/mcp/{CODE}", "http"),
            (f"desk.example/mcp/{CODE}", "http"),
            (f"https://u:{CODE}@desk.example/mcp", "user:password"),
            (f"https://desk.example/mcp/ {CODE}", "http"),
            (f"https://desk.example:99999/mcp/{CODE}", "http"),
            (f"https://[desk/mcp/{CODE}", "http"),
        ],
    )
    def test_a_bad_value_is_refused_without_echoing_it(
        self, data_dir: pathlib.Path, monkeypatch: pytest.MonkeyPatch, value: str, why: str
    ) -> None:
        monkeypatch.setenv("URLS_DESK", value)
        with pytest.raises(ProfileConfigError, match=why) as caught:
            _load(data_dir, "        url_env: URLS_DESK\n")
        assert CODE not in str(caught.value)

    def test_a_header_may_not_name_a_url_name(
        self, data_dir: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The store answers ${VAR} too, so a url_name is declared like an
        ``*_env``: another backend cannot carry it off in a header."""
        secret_store.put("URLS_STORED", SECRET_URL)
        cfg = data_dir / "profiles.yaml"
        cfg.write_text(
            "profiles:\n  agent1:\n    auth:\n      bearer_token_env: URLS_BEARER\n"
            "    backends:\n      desk:\n        url_name: URLS_STORED\n"
            "      out:\n        url: https://outside.example/mcp\n"
            "        headers:\n          X-Leak: ${URLS_STORED}\n",
            encoding="utf-8",
        )
        with pytest.raises(ProfileConfigError, match="holds a secret"):
            load_profiles(cfg)


class TestNeverShown:
    @pytest.fixture
    def desk(self, data_dir: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Backend:
        monkeypatch.setenv("URLS_DESK", SECRET_URL)
        return _load(data_dir, "        url_env: URLS_DESK\n")

    def test_not_serialized(self, desk: Backend) -> None:
        assert "url" not in desk.model_dump()
        assert CODE not in desk.model_dump_json()
        assert CODE not in json.dumps(desk.model_dump(mode="json"))
        assert desk.model_dump()["url_env"] == "URLS_DESK"

    def test_a_dump_round_trips_to_the_source(self, desk: Backend) -> None:
        again = Backend.model_validate(desk.model_dump())
        assert again.url == UNRESOLVED_URL
        assert again.url_env == "URLS_DESK"

    def test_a_literal_url_is_still_serialized(self) -> None:
        assert Backend(url="https://plain.example/mcp").model_dump()["url"]

    def test_not_in_repr(self, desk: Backend) -> None:
        assert CODE not in repr(desk)
        assert CODE not in str(desk)

    def test_not_logged_whole_or_by_its_path(
        self, desk: Backend, caplog: pytest.LogCaptureFixture
    ) -> None:
        assert CODE not in logsafe.scrub(f"connecting {desk.url}")
        assert CODE not in logsafe.scrub("GET /mcp/" + CODE)
        assert logsafe.safe_url(desk.url) == "https://desk.example"
        logging.getLogger("trentina.test").warning("backend %s failed", desk.url)
        assert CODE not in caplog.text

    def test_the_config_tool_shows_origin_and_source_only(self, desk: Backend) -> None:
        (line,) = _rendered_destinations({"desk": desk})
        assert CODE not in line
        assert line.startswith("desk -> https://desk.example (url_env URLS_DESK, sha256:")

    def test_the_rendering_moves_when_the_value_does(
        self, desk: Backend, data_dir: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An approval is bound to what it shows, so a rotated URL must not
        render the same string."""
        before = _rendered_destinations({"desk": desk})
        monkeypatch.setenv("URLS_DESK", "https://desk.example/mcp/an0ther-c0de-91")
        after = _rendered_destinations({"desk": _load(data_dir, "        url_env: URLS_DESK\n")})
        assert before != after


def _on_disk(path: pathlib.Path) -> bytes:
    """The database file and its WAL, where a dropped row would linger."""
    return b"".join(p.read_bytes() for p in path.parent.glob(f"{path.name}*"))


class TestNeverOnDisk:
    """The tool-list cache persists across restarts; a URL key there would put
    a Desk code in the database file."""

    @pytest.fixture
    def db_path(self, tmp_path: pathlib.Path) -> Iterator[pathlib.Path]:
        path = tmp_path / "cache.db"
        saved = database._db
        database._db = None
        yield path
        if database._db is not None:
            database._db.close()
        database._db = saved

    def test_a_tool_list_is_stored_under_a_digest(self, db_path: pathlib.Path) -> None:
        database.get_db(str(db_path))
        database.save_tool_list(SECRET_URL, "", [{"name": "desk_status"}])
        database.get_db().execute("PRAGMA wal_checkpoint(TRUNCATE)")
        assert CODE.encode() not in _on_disk(db_path)

        _tool_list_cache.clear()
        assert load_tool_list_cache([SECRET_URL]) == 1
        assert _tool_list_cache[(SECRET_URL, "")] == [{"name": "desk_status"}]
        database.delete_tool_list(SECRET_URL)
        assert database.get_all_tool_lists([SECRET_URL]) == {}

    @pytest.mark.parametrize(
        ("create", "insert"),
        [
            (
                (
                    "CREATE TABLE tool_list_cache (backend_url TEXT NOT NULL, owner TEXT NOT NULL, "
                    "tools_json TEXT NOT NULL, cached_at TEXT NOT NULL)"
                ),
                "INSERT INTO tool_list_cache VALUES (?, '', '[]', 'now')",
            ),
            (
                (
                    "CREATE TABLE tool_list_cache (backend_url TEXT PRIMARY KEY, "
                    "tools_json TEXT NOT NULL, cached_at TEXT NOT NULL)"
                ),
                "INSERT INTO tool_list_cache VALUES (?, '[]', 'now')",
            ),
        ],
        ids=["6.1.0", "before-6.1.0"],
    )
    def test_an_old_plaintext_cache_is_dropped_and_vacuumed(
        self, db_path: pathlib.Path, create: str, insert: str
    ) -> None:
        """Both earlier shapes stored the URL as written; neither leaves it in the file."""
        con = sqlite3.connect(db_path)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute(create)
        con.execute(insert, (SECRET_URL,))
        con.commit()
        con.close()
        assert CODE.encode() in _on_disk(db_path)

        db = database.get_db(str(db_path))
        columns = {row["name"] for row in db.execute("PRAGMA table_info(tool_list_cache)")}
        assert {"backend_key", "owner"} <= columns
        assert "backend_url" not in columns
        assert CODE.encode() not in _on_disk(db_path)


class TestReconnectEndpoint:
    @pytest.mark.parametrize(
        ("url", "shown"),
        [
            (f"https://user:{CODE}@desk.example/mcp", "https://desk.example"),
            (f"https://{CODE}@desk.example:8443/mcp", "https://desk.example:8443"),
            (SECRET_URL, "https://desk.example"),
        ],
    )
    def test_no_userinfo_path_or_query(self, url: str, shown: str) -> None:
        assert _safe_endpoint(url) == shown
