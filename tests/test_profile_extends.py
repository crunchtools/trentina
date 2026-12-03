"""Profile inheritance: ``profile_bases:`` and ``extends:`` (a2248).

As in ``test_federation_link.py``, the test that matters most is
`test_every_profile_field_is_decided`: a field added to ``Profile`` later must
be ruled inherited or seat-only by someone, never inherited by accident. The
rest hold each merge rule, each refusal, and that the rules downstream of the
loader (the lint, ``config_guard``) see a seat flat.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from trentina.credential_replay import ReplayError, load_policy
from trentina.gateway import config_guard, profile_extends
from trentina.gateway.errors import ProfileConfigError
from trentina.gateway.loader import GatewayConfig, flattened, load_profiles
from trentina.gateway.profile import Profile
from trentina.gateway.profile_extends import (
    BY_NAME,
    CLIENT_EGRESS,
    REPLACED,
    SEAT_ONLY,
    merge,
    resolve,
)
from trentina.gateway.profile_lint import lint_file

_SHEETS = "http://mcp-google:8000/mcp"
_JIRA = "http://mcp-jira:8000/mcp"


@pytest.fixture(autouse=True)
def _tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("MAX_1_TOKEN", "MAX_2_TOKEN", "VERTEX_1_TOKEN", "OR_KEY"):
        monkeypatch.setenv(name, f"{name.lower()}-value-long-enough")


def _bases() -> dict[str, Any]:
    return {
        "max": {
            "llm_keys": {"openrouter": {"api_key_env": "OR_KEY"}},
            "defense": {"enforcement": "block"},
            "backends": {
                "google": {"url": _SHEETS, "tools_allow": ["sheets_read", "sheets_write"]},
            },
            "client_egress": {"hosts": ["api.anthropic.com"]},
        },
        "vertex": {
            "extends": "max",
            "backends": {"jira": {"url": _JIRA, "tools_allow": ["get_issue"]}},
        },
    }


def _seat(token: str, base: str, **over: Any) -> dict[str, Any]:
    """A seat on ``base``. It names where it connects from unless told otherwise:
    that is the one ``client_egress`` field each seat writes for itself."""
    if "client_egress" not in over and "proxies" not in over:
        subnet = sum(map(ord, token)) % 250
        over["client_egress"] = {"source_networks": [f"10.{subnet}.0.0/24"]}
    return {"extends": base, "auth": {"bearer_token_env": token}, **over}


def _document(**profiles: Any) -> dict[str, Any]:
    return {"profile_bases": _bases(), "profiles": profiles}


def _load(tmp_path: Path, document: dict[str, Any]) -> GatewayConfig:
    path = tmp_path / "profiles.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return load_profiles(path)


def test_every_profile_field_is_decided() -> None:
    """No field of ``Profile`` may be undecided.

    Fix a failure by adding the name to one of the sets in
    ``profile_extends.py``, having first decided whether a base may give it to
    every seat that extends it.
    """
    decided = BY_NAME | CLIENT_EGRESS | REPLACED | SEAT_ONLY
    assert set(Profile.model_fields) - decided == set(), "undecided Profile field(s)"


def test_the_rules_are_disjoint() -> None:
    sets = [BY_NAME, CLIENT_EGRESS, REPLACED, SEAT_ONLY]
    for i, one in enumerate(sets):
        for other in sets[i + 1 :]:
            assert not one & other


def test_role_and_identity_are_never_inherited() -> None:
    assert {"role", "auth", "oauth", "federation", "honeytokens"} <= SEAT_ONLY


class TestMerge:
    def test_a_backend_both_name_unions_its_allowlists_and_takes_the_seats_other_keys(
        self,
    ) -> None:
        base = {"backends": {"g": {"url": "a", "tools_allow": ["x", "y"], "tools_deny": ["z"]}}}
        seat = {"backends": {"g": {"url": "b", "tools_allow": ["y", "w"], "tools_deny": ["v"]}}}
        assert merge(base, seat)["backends"]["g"] == {
            "url": "b",
            "tools_allow": ["x", "y", "w"],
            "tools_deny": ["z", "v"],
        }

    def test_a_backend_only_one_side_names_is_kept(self) -> None:
        merged = merge({"backends": {"g": {"url": "a"}}}, {"backends": {"j": {"url": "b"}}})
        assert set(merged["backends"]) == {"g", "j"}

    def test_a_null_entry_removes_what_the_base_named(self) -> None:
        merged = merge(
            {"backends": {"g": {"url": "a"}, "j": {"url": "b"}}}, {"backends": {"j": None}}
        )
        assert set(merged["backends"]) == {"g"}

    def test_a_named_entry_outside_backends_is_replaced_whole(self) -> None:
        base = {"llm_keys": {"openrouter": {"api_key_env": "A", "enforcement": "block"}}}
        seat = {"llm_keys": {"openrouter": {"api_key_env": "B"}}}
        assert merge(base, seat)["llm_keys"] == {"openrouter": {"api_key_env": "B"}}

    def test_client_egress_unions_destinations_and_replaces_source_networks(self) -> None:
        base = {"client_egress": {"hosts": ["a.test"], "source_networks": ["10.0.0.0/24"]}}
        seat = {"client_egress": {"hosts": ["b.test"], "source_networks": ["10.9.0.0/24"]}}
        assert merge(base, seat)["client_egress"] == {
            "hosts": ["a.test", "b.test"],
            "source_networks": ["10.9.0.0/24"],
        }

    def test_a_replaced_block_is_the_seats_alone(self) -> None:
        base = {"defense": {"enforcement": "block", "modes": ["block", "redact"]}}
        seat = {"defense": {"enforcement": "block"}}
        assert merge(base, seat)["defense"] == {"enforcement": "block"}

    def test_null_removes_an_inherited_field(self) -> None:
        assert "defense" not in merge({"defense": {"enforcement": "block"}}, {"defense": None})

    def test_the_seats_own_fields_pass_through(self) -> None:
        merged = merge({"short_names": False}, {"auth": {"bearer_token_env": "T"}})
        assert merged == {"short_names": False, "auth": {"bearer_token_env": "T"}}


class TestResolve:
    def test_a_file_without_inheritance_is_returned_as_is(self) -> None:
        document = {"profiles": {"a": {"auth": {}}}}
        assert resolve(document) is document

    def test_the_callers_document_is_not_written_through(self) -> None:
        document = _document(**{"max-1": _seat("MAX_1_TOKEN", "vertex")})
        before = copy.deepcopy(document)
        resolve(document)
        assert document == before

    def test_bases_chain(self) -> None:
        resolved = resolve(_document(v=_seat("T", "vertex")))["profiles"]["v"]
        assert set(resolved["backends"]) == {"google", "jira"}
        assert "extends" not in resolved

    @pytest.mark.parametrize(
        ("document", "says"),
        [
            ({"profile_bases": [], "profiles": {}}, "must be a mapping"),
            ({"profile_bases": {"b": "x"}, "profiles": {}}, "body must be a mapping"),
            ({"profile_bases": {"b": {"extends": "b"}}, "profiles": {}}, "b -> b extends itself"),
            (
                {"profile_bases": {"a": {"extends": "b"}, "b": {"extends": "a"}}, "profiles": {}},
                "extends itself",
            ),
            ({"profile_bases": {"a": {"extends": "nope"}}, "profiles": {}}, "'nope' is not in"),
            ({"profile_bases": {"a": {"extends": ["b"]}}, "profiles": {}}, "must name one base"),
            ({"profile_bases": {"a": {"role": "operator"}}, "profiles": {}}, "role belong to"),
            ({"profile_bases": {"a": {"auth": {}}}, "profiles": {}}, "auth belong to"),
            ({"profile_bases": {"a": {"backnds": {}}}, "profiles": {}}, "backnds is not"),
            ({"profiles": {"a": {}, "b": {"extends": "a"}}}, "never another profile"),
        ],
    )
    def test_refusals(self, document: dict[str, Any], says: str) -> None:
        with pytest.raises(ProfileConfigError, match=says):
            resolve(document)

    def test_an_unused_broken_base_still_fails_the_file(self) -> None:
        with pytest.raises(ProfileConfigError, match="auth belong to"):
            resolve({"profile_bases": {"a": {"auth": {}}}, "profiles": {"p": {}}})


class TestLoaded:
    def test_seats_on_one_base_carry_the_same_tools(self, tmp_path: Path) -> None:
        config = _load(
            tmp_path,
            _document(
                **{
                    "max-1": _seat("MAX_1_TOKEN", "max"),
                    "max-2": _seat("MAX_2_TOKEN", "max"),
                    "vertex-1": _seat("VERTEX_1_TOKEN", "vertex"),
                }
            ),
        )
        for name in ("max-1", "max-2", "vertex-1"):
            profile = config.profiles[name]
            assert profile.backends["google"].tools_allow == ["sheets_read", "sheets_write"]
            assert set(profile.llm_keys) == {"openrouter"}
            assert profile.defense.enforcement == "block"
            assert profile.role == "agent"
        assert set(config.profiles["vertex-1"].backends) == {"google", "jira"}
        assert set(config.profiles["max-1"].backends) == {"google"}
        assert "max" not in config.profiles

    def test_a_seat_adds_its_own_network(self, tmp_path: Path) -> None:
        config = _load(
            tmp_path,
            _document(
                **{
                    "max-1": _seat(
                        "MAX_1_TOKEN",
                        "max",
                        client_egress={"source_networks": ["10.1.0.0/24"], "hosts": ["b.test"]},
                    )
                }
            ),
        )
        egress = config.profiles["max-1"].client_egress
        assert egress is not None
        assert egress.hosts == ["api.anthropic.com", "b.test"]
        assert [str(n) for n in egress.source_networks] == ["10.1.0.0/24"]

    def test_a_bases_proxies_grant_reaches_the_seat(self, tmp_path: Path) -> None:
        bases = _bases()
        del bases["max"]["client_egress"]
        bases["max"]["proxies"] = {"egress": {"hosts": ["api.anthropic.com"]}}
        document = {
            "proxies": {"egress": {"type": "connect"}},
            "profile_bases": bases,
            "profiles": {
                "max-1": _seat(
                    "MAX_1_TOKEN", "max", client_egress={"source_networks": ["10.1.0.0/24"]}
                )
            },
        }
        # Both spellings of one kind in one file stay refused, bases included.
        with pytest.raises(ProfileConfigError, match="both under proxies"):
            _load(tmp_path, document)
        document["profiles"]["max-1"] = _seat(
            "MAX_1_TOKEN", "max", proxies={"egress": {"source_networks": ["10.1.0.0/24"]}}
        )
        egress = _load(tmp_path, document).profiles["max-1"].client_egress
        assert egress is not None
        assert egress.hosts == ["api.anthropic.com"]

    def test_a_base_edit_that_downgrades_defense_is_seen_on_every_seat(
        self, tmp_path: Path
    ) -> None:
        document = _document(
            **{"max-1": _seat("MAX_1_TOKEN", "max"), "max-2": _seat("MAX_2_TOKEN", "max")}
        )
        before = _load(tmp_path, document)
        document["profile_bases"]["max"]["defense"] = {"enforcement": "flag"}
        after = _load(tmp_path, document)
        downgraded = config_guard.defense_downgraded(
            config_guard.defense_posture(before.profiles),
            config_guard.defense_posture(after.profiles),
        )
        assert set(downgraded) == {"max-1", "max-2"}


class TestLint:
    def test_a_broken_extends_is_a_finding(self, tmp_path: Path) -> None:
        path = tmp_path / "profiles.yaml"
        path.write_text(yaml.safe_dump({"profiles": {"a": {"extends": "missing"}}}))
        assert [f.code for f in lint_file(path)] == ["unloadable"]

    def test_the_lint_reads_a_seat_flat(self, tmp_path: Path) -> None:
        path = tmp_path / "profiles.yaml"
        path.write_text(yaml.safe_dump(_document(**{"max-1": _seat("MAX_1_TOKEN", "max")})))
        assert (
            profile_extends.EXTENDS not in yaml.safe_load(path.read_text())["profile_bases"]["max"]
        )
        assert all(f.code != "unloadable" for f in lint_file(path))


class TestOneOrder:
    """Second-seat finding on a2248: the lint and the replay resolved before
    ``proxies:`` was normalized and the loader after, so a base's connect grant
    REPLACED a seat's hosts in one and joined them in the other."""

    def _document(self) -> dict[str, Any]:
        bases = _bases()
        del bases["max"]["client_egress"]
        bases["max"]["proxies"] = {"egress": {"hosts": ["api.anthropic.com"]}}
        return {
            "proxies": {"egress": {"type": "connect"}},
            "profile_bases": bases,
            "profiles": {
                "max-1": _seat(
                    "MAX_1_TOKEN",
                    "max",
                    proxies={"egress": {"source_networks": ["10.1.0.0/24"], "hosts": ["b.test"]}},
                )
            },
        }

    def test_every_reader_sees_the_hosts_joined(self, tmp_path: Path) -> None:
        document = self._document()
        flat = flattened(document).document["profiles"]["max-1"]
        assert flat["client_egress"]["hosts"] == ["api.anthropic.com", "b.test"]
        egress = _load(tmp_path, document).profiles["max-1"].client_egress
        assert egress is not None
        assert egress.hosts == flat["client_egress"]["hosts"]

    def test_the_replay_reads_an_inherited_allowance(self, tmp_path: Path) -> None:
        document = self._document()
        document["profile_bases"]["max"]["backends"]["google"]["credentials_allowed"] = {
            "sheets_write": ["google_oauth_token"]
        }
        path = tmp_path / "profiles.yaml"
        path.write_text(yaml.safe_dump(document), encoding="utf-8")
        policy = load_policy(path)["max-1"]
        assert "google" in policy.backends
        assert policy.backends["google"].credentials_allowed

    def test_the_replay_refuses_a_broken_extends(self, tmp_path: Path) -> None:
        path = tmp_path / "profiles.yaml"
        path.write_text(yaml.safe_dump({"profiles": {"a": {"extends": "missing"}}}))
        with pytest.raises(ReplayError, match="'missing' is not in profile_bases"):
            load_policy(path)


def test_a_legacy_block_in_a_base_is_warned_about_by_its_section(
    caplog: pytest.LogCaptureFixture,
) -> None:
    flattened(_document(**{"max-1": _seat("MAX_1_TOKEN", "max")}))
    assert "profile_bases.*.client_egress goes at the next major" in caplog.text


def test_an_ssh_destination_is_unioned_once() -> None:
    ssh = {"host": "gitlab.example.com", "port": 22}
    merged = merge({"client_egress": {"ssh": [ssh]}}, {"client_egress": {"ssh": [dict(ssh)]}})
    assert merged["client_egress"]["ssh"] == [ssh]
