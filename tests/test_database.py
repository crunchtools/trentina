"""Tests for SQLite blocklist database."""

from __future__ import annotations

import inspect
import json
import re
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from trentina import database


def _fresh_db() -> sqlite3.Connection:
    """Create a fresh in-memory database with schema applied."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(database.SCHEMA)
    return conn


class TestBlocklist:
    """Test blocklist operations."""

    def test_record_and_check_detection(self) -> None:
        conn = _fresh_db()
        with (
            patch.object(database, "_db", conn),
            patch.object(database, "get_db", return_value=conn),
        ):
            detection_id = database.record_detection(
                source_type="url",
                source="https://evil.com/page",
                domain="evil.com",
                layer1_stats={"unicode_zero_width_chars": 5},
                risk_level="high",
            )
            assert detection_id > 0

            assert database.is_blocked("https://evil.com/page", None, gateway_wide=True)

    def test_unblocked_source_returns_none(self) -> None:
        conn = _fresh_db()
        with (
            patch.object(database, "_db", conn),
            patch.object(database, "get_db", return_value=conn),
        ):
            assert not database.is_blocked("https://clean.com", None, gateway_wide=True)

    def test_blocklist_stats(self) -> None:
        conn = _fresh_db()
        with (
            patch.object(database, "_db", conn),
            patch.object(database, "get_db", return_value=conn),
        ):
            database.record_detection(
                source_type="url",
                source="https://evil1.com",
                domain="evil1.com",
                layer1_stats={},
                risk_level="high",
            )
            database.record_detection(
                source_type="file",
                source="/tmp/bad.md",
                domain=None,
                layer1_stats={},
                risk_level="medium",
            )
            stats = database.get_blocklist_stats()
            assert stats["total_blocked"] == 2
            assert len(stats["recent_detections"]) == 2

    def test_qagent_assessment_stored(self) -> None:
        conn = _fresh_db()
        with (
            patch.object(database, "_db", conn),
            patch.object(database, "get_db", return_value=conn),
        ):
            database.record_detection(
                source_type="url",
                source="https://evil.com",
                domain="evil.com",
                layer1_stats={},
                risk_level="high",
                qagent_assessment={
                    "injection_detected": True,
                    "risk_level": "high",
                },
            )
            assert database.is_blocked("https://evil.com", None, gateway_wide=True)
            row = conn.execute("SELECT qagent_assessment FROM detections").fetchone()
            assert row["qagent_assessment"] is not None


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = _fresh_db()
    database._migrate(conn)
    with (
        patch.object(database, "_db", conn),
        patch.object(database, "get_db", return_value=conn),
    ):
        yield conn


def _block(source: str, profile: str | None) -> None:
    database.record_detection(
        source_type="url",
        source=source,
        domain=None,
        layer1_stats={},
        risk_level="high",
        profile=profile,
    )


class TestKeyedOnProfile:
    """#263: one profile's refusal is not another's."""

    def test_an_agent_sees_only_its_own_rows(self, db: sqlite3.Connection) -> None:
        _block("https://x.test/?slot=1", "alpha")
        assert database.is_blocked("https://x.test/?slot=1", "alpha")
        assert not database.is_blocked("https://x.test/?slot=1", "beta")

    def test_a_null_profile_row_is_operator_only(self, db: sqlite3.Connection) -> None:
        """Rows written before #263 carry no profile."""
        _block("https://legacy.test/", None)
        assert not database.is_blocked("https://legacy.test/", "alpha")
        assert database.is_blocked("https://legacy.test/", None, gateway_wide=True)

    def test_the_gateway_wide_view_sees_every_profile(self, db: sqlite3.Connection) -> None:
        _block("https://x.test/", "alpha")
        assert database.is_blocked("https://x.test/", "beta", gateway_wide=True)

    def test_no_profile_and_not_gateway_wide_sees_nothing(self, db: sqlite3.Connection) -> None:
        _block("https://x.test/", None)
        _block("https://x.test/", "alpha")
        assert not database.is_blocked("https://x.test/", None)

    def test_a_flag_observation_is_not_a_block(self, db: sqlite3.Connection) -> None:
        database.record_detection(
            source_type="url",
            source="https://x.test/",
            domain=None,
            layer1_stats={},
            risk_level="high",
            profile="alpha",
            blocked=False,
        )
        assert not database.is_blocked("https://x.test/", "alpha")


def _age(conn: sqlite3.Connection, days: int) -> None:
    then = (datetime.now(UTC) - timedelta(days=days)).isoformat()
    conn.execute("UPDATE detections SET detected_at = ?", (then,))
    conn.commit()


class TestStatsScope:
    def test_each_view_counts_what_it_may_see(self, db: sqlite3.Connection) -> None:
        _block("https://a.test/", "alpha")
        _block("https://b.test/", "beta")
        _block("https://legacy.test/", None)
        _block("https://old.test/", "alpha")
        db.execute(
            "UPDATE detections SET detected_at = ? WHERE source = 'https://old.test/'",
            ((datetime.now(UTC) - timedelta(days=31)).isoformat(),),
        )
        db.commit()

        def sources(profile: str | None) -> set[str]:
            stats = database.get_blocklist_stats(profile)
            assert stats["total_blocked"] == len(stats["recent_detections"])
            return {r["source"] for r in stats["recent_detections"]}

        assert sources("alpha") == {"https://a.test/"}
        assert sources("beta") == {"https://b.test/"}
        assert sources(None) == {"https://a.test/", "https://b.test/", "https://legacy.test/"}


class TestTTL:
    def test_an_expired_row_does_not_count(
        self, db: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from trentina import config as config_mod

        monkeypatch.setenv("TRENTINA_BLOCKLIST_TTL_DAYS", "7")
        config_mod._config = None
        _block("https://x.test/", "alpha")
        _age(db, 6)
        assert database.is_blocked("https://x.test/", "alpha")
        assert database.get_blocklist_stats("alpha")["total_blocked"] == 1
        _age(db, 8)
        assert not database.is_blocked("https://x.test/", "alpha")
        assert not database.is_blocked("https://x.test/", None, gateway_wide=True)
        assert database.get_blocklist_stats("alpha")["total_blocked"] == 0

    def test_the_sweep_deletes_expired_blocks_and_keeps_observations(
        self, db: sqlite3.Connection
    ) -> None:
        _block("https://old.test/", "alpha")
        database.record_detection(
            source_type="url",
            source="https://seen.test/",
            domain=None,
            layer1_stats={},
            risk_level="high",
            profile="alpha",
            blocked=False,
        )
        _age(db, 31)
        _block("https://new.test/", "alpha")
        assert database.sweep_expired_blocks(db) == 1
        left = {r["source"] for r in db.execute("SELECT source FROM detections")}
        assert left == {"https://seen.test/", "https://new.test/"}

    def test_the_default_is_thirty_days(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from trentina import config as config_mod

        monkeypatch.delenv("TRENTINA_BLOCKLIST_TTL_DAYS", raising=False)
        assert config_mod.Config().blocklist_ttl_days == 30


class TestEveryLayersVerdict:
    """#204: a row credited to one layer still says what the others thought."""

    def test_verdicts_round_trip(self) -> None:
        conn = _fresh_db()
        with (
            patch.object(database, "_db", conn),
            patch.object(database, "get_db", return_value=conn),
        ):
            database.record_detection(
                source_type="tool_response",
                source="jira:get_issue",
                domain=None,
                layer1_stats={},
                risk_level="high",
                verdicts={
                    "flagged_by": "L2",
                    "l2_label": "MALICIOUS",
                    "l2_score": 0.91,
                    "l3_verdict": "clean",
                },
            )
            row = conn.execute("SELECT * FROM detections").fetchone()
        assert (row["flagged_by"], row["l2_label"], row["l3_verdict"]) == (
            "L2",
            "MALICIOUS",
            "clean",
        )
        assert row["l2_score"] == 0.91
        assert row["l3_risk"] is None

    def test_an_older_table_gains_the_columns(self) -> None:
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE TABLE detections (id INTEGER PRIMARY KEY, source_type TEXT, "
            "source TEXT, domain TEXT, detected_at TEXT, layer1_stats TEXT, "
            "qagent_assessment TEXT, risk_level TEXT, blocked BOOLEAN)"
        )
        conn.execute(
            "CREATE TABLE gateway_calls (id INTEGER PRIMARY KEY, timestamp REAL, "
            "profile TEXT, backend TEXT, tool TEXT, success BOOLEAN, duration_ms INTEGER)"
        )
        database._migrate(conn)
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(detections)")}
        assert {"flagged_by", "l2_label", "l2_score", "l3_verdict", "l3_risk"} <= columns
        audit = {r["name"] for r in conn.execute("PRAGMA table_info(gateway_calls)")}
        assert {"outcome", "bytes_arrived", "bytes_delivered", "normalized"} <= audit
        assert {"session", "call_ref", "content_digest"} <= audit
        assert "call_ref" in columns
        indexes = {r["name"] for r in conn.execute("PRAGMA index_list(detections)")}
        assert "idx_detections_profile_source" in indexes

    def test_an_old_database_file_still_opens(self, tmp_path: Path) -> None:
        """#263's index names a column older tables lack; get_db must not fail on one."""
        path = tmp_path / "old.db"
        old = sqlite3.connect(path)
        old.execute(
            "CREATE TABLE detections (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "source_type TEXT NOT NULL, source TEXT NOT NULL, domain TEXT, "
            "detected_at TEXT NOT NULL, layer1_stats TEXT NOT NULL, "
            "qagent_assessment TEXT, risk_level TEXT NOT NULL, blocked BOOLEAN DEFAULT 1)"
        )
        old.execute(
            "INSERT INTO detections (source_type, source, detected_at, layer1_stats, "
            "risk_level) VALUES ('url', 'https://legacy.test/', ?, '{}', 'high')",
            (datetime.now(UTC).isoformat(),),
        )
        old.commit()
        old.close()
        saved = database._db
        database._db = None
        try:
            conn = database.get_db(str(path))
            assert database.is_blocked("https://legacy.test/", None, gateway_wide=True)
            # What later releases added arrives too: the capture table (#357),
            # and an index on a column the old audit table gains on the way.
            tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master")}
            assert {"honeypot_captures", "idx_gateway_calls_session"} <= tables
            assert not database.is_blocked("https://legacy.test/", "alpha")
            conn.close()
        finally:
            database._db = saved

    def test_the_insert_names_the_verdict_columns_in_tuple_order(self) -> None:
        """Values are bound positionally from _VERDICT_COLUMNS; the INSERT must agree."""
        source = inspect.getsource(database.record_detection)
        names = ", ".join(column for column, _ in database._VERDICT_COLUMNS)
        assert f"{names})" in source


class TestSchemaAndMigrationAgree:
    """A column must reach a FRESH database and an UPGRADED one.

    ``SCHEMA`` builds a new ``gateway_calls``; ``_CALL_COLUMNS`` is what
    ``_migrate`` adds to one that already exists. A column added to only one of
    them breaks the other half of the fleet, silently until the first write:
    added to ``_CALL_COLUMNS`` alone, every fresh database rejects the insert;
    added to ``SCHEMA`` alone, every existing deployment does. #637 made the
    first mistake, which is why this test exists.
    """

    def _fresh_columns(self) -> set[str]:
        conn = sqlite3.connect(":memory:")
        try:
            conn.executescript(database.SCHEMA)
            return {row[1] for row in conn.execute("PRAGMA table_info(gateway_calls)")}
        finally:
            conn.close()

    def test_every_migration_column_exists_in_a_fresh_database(self) -> None:
        missing = {name for name, _ in database._CALL_COLUMNS} - self._fresh_columns()
        assert not missing, f"in _CALL_COLUMNS but not SCHEMA: {sorted(missing)}"

    def test_the_insert_names_only_columns_that_exist(self) -> None:
        """The failure mode directly: the insert is written by hand."""
        bound = set(re.findall(r":([a-z_]+)", database._INSERT_CALL))
        assert bound <= self._fresh_columns() | {"id"}

    def test_migrating_an_old_table_reaches_the_fresh_column_set(self) -> None:
        """An upgrade must land on the same shape a fresh install has."""
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        try:
            # Everything else at its current shape, because _migrate reads the
            # other tables too; only gateway_calls is rolled back to the shape
            # it had before any of the additive columns existed.
            conn.executescript(database.SCHEMA)
            conn.execute("DROP TABLE gateway_calls")
            conn.execute(
                "CREATE TABLE gateway_calls (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "timestamp REAL NOT NULL, profile TEXT, backend TEXT, tool TEXT, "
                "success INTEGER, duration_ms INTEGER, outcome TEXT, error_message TEXT)"
            )
            database._migrate(conn)
            upgraded = {row["name"] for row in conn.execute("PRAGMA table_info(gateway_calls)")}
            assert {name for name, _ in database._CALL_COLUMNS} <= upgraded
        finally:
            conn.close()


class TestFederatedVerdictStats:
    """How each federated response was handled, per `<profile>.<backend>`.

    The signal an operator cannot otherwise read: whether a trust pin is
    buying anything. A pin that has quietly stopped matching keeps working and
    keeps costing a full local re-judge, and the only trace is the reason in
    these rows.
    """

    @staticmethod
    def _rows(conn: sqlite3.Connection) -> dict[str, dict[str, int]]:
        with (
            patch.object(database, "_db", conn),
            patch.object(database, "get_db", return_value=conn),
            patch.object(database, "_read_db", return_value=conn),
        ):
            for profile, backend, verdict in (
                ("down", "peergw", "trusted"),
                ("down", "peergw", "trusted"),
                ("down", "peergw", "hash_mismatch"),
                ("down", "other", "stale"),
                ("up", "peergw", "trusted"),
                ("down", "plain", None),  # a non-federated call
            ):
                database.record_gateway_call(
                    profile, backend, "search", "ok", 1, federated_verdict=verdict
                )
            return database.get_federated_verdict_stats(days=30)

    def test_counts_are_grouped_by_profile_backend_and_verdict(self) -> None:
        stats = self._rows(_fresh_db())

        assert stats["down.peergw"] == {"trusted": 2, "hash_mismatch": 1}
        assert stats["down.other"] == {"stale": 1}
        # Same backend name, different profile: its own key, not merged.
        assert stats["up.peergw"] == {"trusted": 1}

    def test_a_non_federated_call_is_not_a_verdict_of_its_own(self) -> None:
        """`federated_verdict` is NULL on every ordinary call, and counting
        those as a verdict would bury the ones that mean something."""
        assert "down.plain" not in self._rows(_fresh_db())

    def test_a_row_outside_the_window_is_left_out(self) -> None:
        conn = _fresh_db()
        self._rows(conn)
        conn.execute("UPDATE gateway_calls SET timestamp = timestamp - ?", (40 * 86400,))

        with (
            patch.object(database, "_db", conn),
            patch.object(database, "get_db", return_value=conn),
            patch.object(database, "_read_db", return_value=conn),
        ):
            assert database.get_federated_verdict_stats(days=30) == {}
            assert database.get_federated_verdict_stats(days=50) != {}


class TestTheOwnerKeyedCacheMigration:
    """6.1.0 keys `tool_compressions` and `tool_list_cache` by grant owner.

    SQLite cannot ALTER a primary key, and a row written before the column
    existed cannot be attributed to anyone — adopting it into one tenant's
    cache would grandfather exactly the cross-tenant read and the cross-tenant
    spend the release removes. So each table is rebuilt empty and refills on
    the first list, which costs one re-compression per owner and no model calls
    for the lists themselves (they are re-fetched on every boot anyway, #335).
    """

    @staticmethod
    def _old_schema(path: Path) -> None:
        con = sqlite3.connect(path)
        con.executescript(
            "CREATE TABLE tool_compressions (description_hash TEXT PRIMARY KEY, "
            "original_description TEXT NOT NULL, compressed_description TEXT NOT NULL, "
            "model TEXT NOT NULL, compressed_at TEXT NOT NULL, "
            "original_length INTEGER NOT NULL, compressed_length INTEGER NOT NULL);"
            "CREATE TABLE tool_list_cache (backend_url TEXT PRIMARY KEY, "
            "tools_json TEXT NOT NULL, cached_at TEXT NOT NULL);"
            "INSERT INTO tool_compressions VALUES "
            "('h1', 'a long original', 'short', 'm', 'now', 15, 5);"
            "INSERT INTO tool_list_cache VALUES ('https://x/mcp', '[{\"name\": \"t\"}]', 'now');"
        )
        con.commit()
        con.close()

    def test_an_old_database_opens_and_is_re_keyed(self, tmp_path: Path) -> None:
        path = tmp_path / "old.db"
        self._old_schema(path)
        database._db = None

        db = database.get_db(str(path))

        for table in ("tool_compressions", "tool_list_cache"):
            columns = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
            assert "owner" in columns, table

    def test_the_unattributable_rows_are_not_served_to_anyone(self, tmp_path: Path) -> None:
        path = tmp_path / "old.db"
        self._old_schema(path)
        database._db = None
        database.get_db(str(path))

        assert database.get_all_compressions() == {}
        assert database.get_all_tool_lists(["https://x/mcp"]) == {}

    def test_owner_scoped_writes_and_reads_work_afterwards(self, tmp_path: Path) -> None:
        path = tmp_path / "old.db"
        self._old_schema(path)
        database._db = None
        database.get_db(str(path))

        database.save_compression("alice", "h", "a long original", "short", "m")
        database.save_compression("bob", "h", "a long original", "theirs", "m")
        database.save_tool_list("https://x/mcp", "alice", [{"name": "mine"}])
        database.save_tool_list("https://x/mcp", "bob", [{"name": "theirs"}])

        # The same hash and the same URL under two owners: two rows each, and
        # neither owner reads the other's.
        assert database.get_all_compressions() == {
            "alice": {"h": "short"},
            "bob": {"h": "theirs"},
        }
        assert database.get_all_tool_lists(["https://x/mcp"]) == {
            ("https://x/mcp", "alice"): [{"name": "mine"}],
            ("https://x/mcp", "bob"): [{"name": "theirs"}],
        }

    def test_a_current_database_is_left_alone(self, tmp_path: Path) -> None:
        """The re-key must not fire twice, or every restart would empty the
        caches it is meant to preserve."""
        path = tmp_path / "new.db"
        database._db = None
        database.get_db(str(path))
        database.save_compression("alice", "h", "a long original", "short", "m")
        database._db = None

        database.get_db(str(path))

        assert database.get_all_compressions() == {"alice": {"h": "short"}}


LONE = "\ud83d"


class TestLoneSurrogateLandsTheRow:
    """#971, #972: sqlite3 binds a str as strict UTF-8, so a lone surrogate lost the row."""

    def test_record_detection(self, db: sqlite3.Connection) -> None:
        database.record_detection(
            source_type="url",
            source=f"https://x.test/{LONE}",
            domain=f"x{LONE}.test",
            layer1_stats={"note": LONE},
            risk_level="high",
            profile="alpha",
            tool=f"fetch{LONE}",
            verdicts={"flagged_by": "l3", "l2_label": LONE},
        )
        row = db.execute("SELECT source, domain, tool, l2_label FROM detections").fetchone()
        assert row["source"] == "https://x.test/\\ud83d"
        assert row["domain"] == "x\\ud83d.test"
        assert row["tool"] == "fetch\\ud83d"
        assert row["l2_label"] == "\\ud83d"

    def test_a_blocked_surrogate_source_stays_blocked(self, db: sqlite3.Connection) -> None:
        _block(f"https://x.test/{LONE}", "alpha")
        assert database.is_blocked(f"https://x.test/{LONE}", "alpha")
        assert database.is_blocked(f"https://x.test/{LONE}", None, gateway_wide=True)

    def test_record_capture(self, db: sqlite3.Connection) -> None:
        database.record_capture(
            "honey", f"q{LONE}", f"payload {LONE} end", {"flagged_by": None}, call_ref="c1"
        )
        row = db.execute("SELECT source, content FROM honeypot_captures").fetchone()
        assert row["source"] == "q\\ud83d"
        assert row["content"] == "payload \\ud83d end"

    def test_save_compression(self, db: sqlite3.Connection) -> None:
        original = f"a long original {LONE} description"
        database.save_compression("alice", "h", original, f"short {LONE}", "m")
        row = db.execute(
            "SELECT original_description, original_length, compressed_length FROM tool_compressions"
        ).fetchone()
        assert row["original_description"] == "a long original \\ud83d description"
        # The lengths are of the text as given, not of its escaped form.
        assert (row["original_length"], row["compressed_length"]) == (len(original), 7)
        # Read back as saved: the escape is how it is stored, not what is served.
        assert database.get_all_compressions() == {"alice": {"h": f"short {LONE}"}}

    def test_clean_text_is_bound_unchanged(self) -> None:
        assert database._bindable(("café ✓", 3, None, 1.5)) == ("café ✓", 3, None, 1.5)


ESCAPE = "\\ud83d"  # the six characters that spell LONE's escape


class TestStoredTextIsReversible:
    """a2008: a lone surrogate and the literal text of its escape stored alike."""

    def test_a_surrogate_and_its_escape_store_differently(self, db: sqlite3.Connection) -> None:
        _block(f"https://x.test/{LONE}", "alpha")
        _block(f"https://x.test/{ESCAPE}", "alpha")
        stored = [r[0] for r in db.execute("SELECT source FROM detections ORDER BY id")]
        assert stored == ["https://x.test/\\ud83d", "https://x.test/\\\\ud83d"]

    @pytest.mark.parametrize(
        ("written", "other"), [(LONE, ESCAPE), (ESCAPE, LONE), ("a\\b", "a\\\\b")]
    )
    def test_is_blocked_finds_only_its_own_row(
        self, db: sqlite3.Connection, written: str, other: str
    ) -> None:
        _block(f"https://x.test/{written}", "alpha")
        assert database.is_blocked(f"https://x.test/{written}", "alpha")
        assert database.is_blocked(f"https://x.test/{written}", None, gateway_wide=True)
        assert not database.is_blocked(f"https://x.test/{other}", "alpha")
        assert not database.is_blocked(f"https://x.test/{other}", None, gateway_wide=True)

    def test_captures_and_compressions_store_differently(self, db: sqlite3.Connection) -> None:
        database.record_capture("honey", LONE, LONE, {"flagged_by": None})
        database.record_capture("honey", ESCAPE, ESCAPE, {"flagged_by": None})
        rows = db.execute("SELECT source, content FROM honeypot_captures ORDER BY id").fetchall()
        assert rows[0]["source"] != rows[1]["source"]
        assert rows[0]["content"] != rows[1]["content"]

        database.save_compression("alice", "lone", "o", LONE, "m")
        database.save_compression("alice", "escape", "o", ESCAPE, "m")
        assert database.get_all_compressions() == {"alice": {"lone": LONE, "escape": ESCAPE}}

    def test_json_columns_stay_json(self, db: sqlite3.Connection) -> None:
        _block_with = {"path": "C:\\x", "note": LONE}
        database.record_detection(
            source_type="url", source="s", domain=None, layer1_stats=_block_with, risk_level="high"
        )
        (stats,) = db.execute("SELECT layer1_stats FROM detections").fetchone()
        assert json.loads(stats) == _block_with


class TestRowsFromBeforeEscaping:
    """a2008: a row written before bind_format.since holds its text as given."""

    def _legacy(self, db: sqlite3.Connection, source: str, table_text: str = "") -> None:
        """A row as the build before a2008 wrote it: raw text, before the cutover."""
        before = (datetime.now(UTC) - timedelta(days=1)).isoformat()
        db.execute("UPDATE bind_format SET since = ? WHERE name = 'escaped'", (before,))
        db.execute(
            "INSERT INTO detections (source_type, source, detected_at, layer1_stats, "
            "risk_level, blocked, profile) VALUES ('url', ?, ?, '{}', 'high', 1, 'alpha')",
            (source, (datetime.now(UTC) - timedelta(days=2)).isoformat()),
        )
        db.commit()

    def test_an_older_row_with_a_backslash_still_blocks(self, db: sqlite3.Connection) -> None:
        self._legacy(db, "https://x.test/a\\b")
        assert database.is_blocked("https://x.test/a\\b", "alpha")
        assert database.is_blocked("https://x.test/a\\b", None, gateway_wide=True)

    def test_an_older_row_is_not_read_in_the_new_form(self, db: sqlite3.Connection) -> None:
        # Stored as given, "a\\\\b" is what "a\\b" escapes to: matching an older
        # row in the new form would block "a\\b" on a row written for "a\\\\b".
        self._legacy(db, "https://x.test/a\\\\b")
        assert not database.is_blocked("https://x.test/a\\b", "alpha")
        # Likewise the text of an escape, stored as given, is not the surrogate's row.
        self._legacy(db, f"https://x.test/{ESCAPE}")
        assert not database.is_blocked(f"https://x.test/{LONE}", "alpha")

    def test_a_newer_row_is_not_read_in_the_old_form(self, db: sqlite3.Connection) -> None:
        self._legacy(db, "unused")
        _block(f"https://x.test/{LONE}", "alpha")  # stored as "\\ud83d", after the cutover
        assert not database.is_blocked(f"https://x.test/{ESCAPE}", "alpha")

    def test_an_older_compression_is_served_as_stored(self, db: sqlite3.Connection) -> None:
        self._legacy(db, "unused")
        db.execute(
            "INSERT INTO tool_compressions VALUES ('alice', 'h', 'o', 'C:\\\\x', 'm', ?, 1, 1)",
            ((datetime.now(UTC) - timedelta(days=2)).isoformat(),),
        )
        db.commit()
        assert database.get_all_compressions() == {"alice": {"h": "C:\\\\x"}}

    def test_the_cutover_is_kept_across_opens(self, tmp_path: Path) -> None:
        path = str(tmp_path / "t.db")
        database._db = None
        first = database.get_db(path).execute("SELECT since FROM bind_format").fetchall()
        database._db = None
        again = database.get_db(path).execute("SELECT since FROM bind_format").fetchall()
        assert len(first) == 1
        assert [tuple(r) for r in again] == [tuple(r) for r in first]
