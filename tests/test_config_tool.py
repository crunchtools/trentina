"""config_tool (#633): the operator edits profiles.yaml through the gateway.

The acceptance for the whole program runs through here: a change applies with
no restart, a change that does not validate leaves both the file and the
running gateway exactly as they were, and the two writes that are not the
operator's to make freely are refused.
"""

from __future__ import annotations

import pathlib
from collections.abc import Iterator
from typing import Any

import pytest
import yaml

from trentina import config as config_mod
from trentina.gateway import approver, config_guard, config_patch, config_store, pending
from trentina.gateway.compress import set_profiles
from trentina.gateway.context import profile_context
from trentina.gateway.loader import get_active_config, load_profiles, register_active_config
from trentina.gateway.profile import Profile
from trentina.gateway.service import service_profile
from trentina.tools.config import manage_config

pytestmark = pytest.mark.anyio


def _ed25519_public() -> str:
    """A real public PEM: ``TrustVerdict.public_key`` is validated at load, so a
    placeholder would be refused for the wrong reason."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


_ED25519_PUBLIC = _ed25519_public()

YAML = """\
# The gateway's profiles.
profiles:
  op:
    role: operator
    defense:
      provider: ollama
    auth:
      bearer_token_env: OP_TOKEN
    backends:
      web:
        url: "internal://web"
        tools_allow:
          - fetch_tool
  ag:
    auth:
      bearer_token_env: AG_TOKEN
    backends:
      web:
        url: "internal://web"
        tools_allow:
          - fetch_tool
    defense:
      enforcement: block
"""

#: A write that changes something real and needs nobody's approval.
#:
#: Every test here that just needed SOME applying write used to spell it
#: ``defense.enforcement: flag``. That write is now a ``DEFENSE_DOWNGRADE`` and
#: stages for a person, so a test that means "an ordinary write" has to say so
#: by name rather than borrow the one setting whose whole point is that it is
#: not ordinary. ``l2_threshold`` is a consequence dial, guarded by nothing.
ORDINARY_PATH = "profiles.ag.defense.l2_threshold"
ORDINARY_VALUE = 0.9


@pytest.fixture
def gateway(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[pathlib.Path]:
    monkeypatch.setenv("QUARANTINE_DB", str(tmp_path / "state" / "trentina.db"))
    monkeypatch.setenv("OP_TOKEN", "o" * 20)
    monkeypatch.setenv("AG_TOKEN", "a" * 20)
    # A shared profile keeps its own way in, so the federation fixtures need one.
    monkeypatch.setenv("FED_TOKEN", "f" * 20)
    # A person can approve here, so the two guarded writes stage rather than
    # being refused. Without this they are refused, which is its own test.
    monkeypatch.setenv(
        "TRENTINA_APPROVAL_PASSWORD_HASH", approver.make_verifier("correct horse battery staple")
    )
    pending.clear()
    config_mod._config = None
    path = tmp_path / "config" / "profiles.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(YAML, encoding="utf-8")

    config = load_profiles(path)
    register_active_config(path, config, {})
    set_profiles(config.profiles)
    yield path
    config_mod._config = None


async def _as_operator(*args: Any, **kwargs: Any) -> dict[str, Any]:
    operator = (get_active_config() or pytest.fail("no active config")).config.profiles["op"]
    with profile_context(operator):
        return await manage_config(*args, **kwargs)


async def _hash() -> str:
    read = await _as_operator("get")
    return str(read["hash"])


class TestReading:
    async def test_get_returns_the_file_and_its_hash(self, gateway: pathlib.Path) -> None:
        read = await _as_operator("get")
        assert read["hash"] == config_store.config_hash(gateway.read_text(encoding="utf-8"))
        assert "ag" in read["value"]["profiles"]

    async def test_get_at_a_path_returns_that_node(self, gateway: pathlib.Path) -> None:
        read = await _as_operator("get", "profiles.ag.defense.enforcement")
        assert read["value"] == "block"

    async def test_get_at_a_missing_path_says_so(self, gateway: pathlib.Path) -> None:
        read = await _as_operator("get", "profiles.nope")
        assert "not set" in read["error"]

    async def test_a_hand_broken_file_is_reported_not_raised(self, gateway: pathlib.Path) -> None:
        """A person can edit the file while the gateway runs, so a read has to
        say the file is broken rather than raise out of the tool."""
        gateway.write_text("profiles:\n  a: [unclosed\n", encoding="utf-8")
        result = await _as_operator("get")
        assert "not valid YAML" in result["error"]

    async def test_an_inline_api_key_is_masked(self, gateway: pathlib.Path) -> None:
        """The only field in the schema that can hold a credential value rather
        than the name of one. An internal tool's result skips the judge and the
        log scrubber, so the tool is the only place this can happen."""
        gateway.write_text(
            YAML.replace(
                "    defense:\n      enforcement: block\n",
                "    defense:\n      enforcement: block\n"
                "    llm_keys:\n      openrouter:\n        api_key: sk-the-real-secret\n",
            ),
            encoding="utf-8",
        )
        read = await _as_operator("get", "profiles.ag.llm_keys.openrouter.api_key")
        assert read["value"] == "[REDACTED]"


class TestWriting:
    async def test_a_set_applies_with_no_restart(self, gateway: pathlib.Path) -> None:
        result = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())

        assert result["applied"] is True
        assert "l2_threshold: 0.9" in gateway.read_text(encoding="utf-8")
        running = (get_active_config() or pytest.fail("gone")).config.profiles["ag"]
        assert running.defense.l2_threshold == ORDINARY_VALUE

    async def test_adding_a_backend_reaches_the_running_profile(
        self, gateway: pathlib.Path
    ) -> None:
        result = await _as_operator(
            "set",
            "profiles.ag.backends.peergw",
            # An ordinary MCP server: the test is about a write reaching the
            # running profile. A gateway federation endpoint without a
            # `federated:` block is the interim path, refused since 5.0.0.
            {"url": "https://memory.example/mcp", "tools_allow": ["*"]},
            await _hash(),
        )

        assert result["applied"] is True
        running = (get_active_config() or pytest.fail("gone")).config.profiles["ag"]
        assert "peergw" in running.backends

    async def test_a_write_returns_the_next_hash(self, gateway: pathlib.Path) -> None:
        """So a run of changes needs one read at the start, not one per write."""
        first = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())
        second = await _as_operator("set", ORDINARY_PATH, 0.8, first["hash_after"])
        assert second["applied"] is True

    async def test_an_unset_removes_the_key(self, gateway: pathlib.Path) -> None:
        await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())
        result = await _as_operator("unset", ORDINARY_PATH, None, await _hash())
        assert result["applied"] is True
        assert "l2_threshold" not in gateway.read_text(encoding="utf-8")

    async def test_comments_survive_a_write(self, gateway: pathlib.Path) -> None:
        result = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())
        # Asserted, because on a staged write the file is untouched and the
        # comment survives for the wrong reason — which is exactly what this
        # test did while it was spelled as an enforcement change.
        assert result["applied"] is True
        assert "# The gateway's profiles." in gateway.read_text(encoding="utf-8")

    async def test_the_previous_version_is_kept(self, gateway: pathlib.Path) -> None:
        before = gateway.read_text(encoding="utf-8")
        result = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())
        assert pathlib.Path(result["backup"]).read_text(encoding="utf-8") == before


class TestRefusals:
    async def test_a_stale_hash_is_refused_and_the_file_is_untouched(
        self, gateway: pathlib.Path
    ) -> None:
        """The whole reason a hand edit and a tool write can share one file."""
        stale = await _hash()
        gateway.write_text(
            YAML.replace("enforcement: block", "enforcement: flag"), encoding="utf-8"
        )
        edited = gateway.read_text(encoding="utf-8")

        result = await _as_operator("set", "profiles.ag.defense.enforcement", "redact", stale)

        assert "changed since that hash" in result["error"]
        assert gateway.read_text(encoding="utf-8") == edited

    async def test_a_write_with_no_hash_is_refused(self, gateway: pathlib.Path) -> None:
        result = await _as_operator("set", "profiles.ag.defense.enforcement", "redact")
        assert "expect_hash" in result["error"]

    async def test_a_change_that_does_not_validate_changes_nothing(
        self, gateway: pathlib.Path
    ) -> None:
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set", "profiles.ag.defense.enforcement", "not-a-mode", await _hash()
        )

        assert "does not validate" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before
        running = (get_active_config() or pytest.fail("gone")).config.profiles["ag"]
        assert running.defense.enforcement == "block"

    async def test_no_candidate_file_is_left_behind(self, gateway: pathlib.Path) -> None:
        await _as_operator("set", "profiles.ag.defense.enforcement", "not-a-mode", await _hash())
        await _as_operator("set", "profiles.ag.defense.enforcement", "flag", await _hash())
        assert sorted(p.name for p in gateway.parent.iterdir()) == ["profiles.yaml"]

    async def test_promoting_a_profile_to_operator_is_refused(self, gateway: pathlib.Path) -> None:
        """Root over the gateway, not over who gets to be root."""
        before = gateway.read_text(encoding="utf-8")
        result = await _as_operator("set", "profiles.ag.role", "operator", await _hash())
        # Refused by the loader's at-most-one-operator rule before the profile
        # check even runs; either way nothing was written.
        assert "error" in result
        assert gateway.read_text(encoding="utf-8") == before

    async def test_moving_the_profile_wholesale_is_staged_not_applied(
        self, gateway: pathlib.Path
    ) -> None:
        """The write the loader cannot catch: one valid operator, a different
        one. Replacing the whole `profiles` mapping keeps the config legal and
        hands root to someone else, which is what the profile check is for.

        Since #637 it is not refused — it waits for a person, and the file is
        untouched until they say yes."""
        before = gateway.read_text(encoding="utf-8")
        moved = {
            "op": {
                "auth": {"bearer_token_env": "OP_TOKEN"},
                "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
            },
            "ag": {
                "role": "operator",
                # Its `enforcement: block` is carried over deliberately. Dropping
                # it would stand ag's perimeter down as well, and a write that
                # moves the profile AND downgrades defense is refused for needing
                # two approvals — which would pass this test for the wrong
                # reason. One decision per write is the rule being respected
                # here, not one being dodged.
                "defense": {"provider": "ollama", "enforcement": "block"},
                "auth": {"bearer_token_env": "AG_TOKEN"},
                "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
            },
        }

        result = await _as_operator("set", "profiles", moved, await _hash())

        assert result["staged"] is True
        assert result["awaiting"] == "operator profile"
        # NOTHING returned here may be enough to approve with. The first cut of
        # #637 handed back a capability URL, which an agent reads out of its own
        # tool result and an operator with code execution can POST.
        assert "approve_url" not in result
        assert not {"approve_url", "handle", "token", "password"} & set(result)
        # This read `"token" not in repr(result)` until #652, as a proxy for
        # "nothing here approves anything". The facts now name how a caller
        # BECOMES the operator, so they legitimately carry
        # `bearer_token_env=AG_TOKEN` — the name of a variable, out of the file
        # this caller just wrote, and no more a capability than the profile
        # name beside it. What must never appear is the resolved secret, and
        # it cannot: `auth.bearer_token` is `Field(exclude=True)`, asserted
        # directly in test_no_secret_bearing_field_reaches_the_profile_comparison.
        assert "bearer_token=" not in repr(result)
        # The facts a person is shown name who holds root now and who would.
        shown = " ".join(result["shown_for_approval"].values())
        assert "op" in shown and "ag" in shown
        assert gateway.read_text(encoding="utf-8") == before

    async def test_changing_the_operators_own_auth_is_staged(self, gateway: pathlib.Path) -> None:
        """How a caller BECOMES the operator is part of the role too, not just
        which profile holds it."""
        before = gateway.read_text(encoding="utf-8")
        result = await _as_operator(
            "set", "profiles.op.auth.bearer_token_env", "AG_TOKEN", await _hash()
        )
        assert result["awaiting"] == "operator profile"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_a_credential_swap_on_an_unchanged_profile_is_visible(
        self, gateway: pathlib.Path
    ) -> None:
        """Staging it is only half the job: the page has to SAY what moved.

        The facts used to be the set of profile names holding the profile, before
        and after. A write that swaps the credential behind an unchanged name
        leaves that set identical, so the most dangerous shape of this change —
        a different key making someone root, same profile — reached a person as
        "op, then op" and read as a no-op. Found in QE by a reviewer who was
        told to decline, saw that page, and approved.
        """
        result = await _as_operator(
            "set", "profiles.op.auth.bearer_token_env", "AG_TOKEN", await _hash()
        )
        facts = result["shown_for_approval"]
        assert result["awaiting"] == "operator profile"

        held = [v for k, v in facts.items() if "Holds" in k or "Would hold" in k]
        assert held == ["op", "op"], "the profile itself does not move — that is the point"

        now = facts["op.auth now"]
        after = facts["op.auth after this change"]
        assert now != after, f"a credential swap must not render identically: {facts}"
        assert "OP_TOKEN" in now
        assert "AG_TOKEN" in after

    async def test_a_profile_field_too_long_to_read_is_refused_not_truncated(
        self, gateway: pathlib.Path
    ) -> None:
        """Every fragment is length-checked, but the operator writes how many
        fragments there are. Burying the one line that matters under a thousand
        that do not would get a change approved by exhausting the reader, so
        past the limit the write is refused and nothing is staged."""
        from trentina.tools.config import _PROFILE_VALUE_CHARS, _profile_facts

        profile = {"op": {"auth": {"bearer_token_env": "OP_TOKEN"}}}
        flooded = {"op": {"auth": {f"f{n}": "x" * 40 for n in range(_PROFILE_VALUE_CHARS // 10)}}}
        with pytest.raises(pending.PendingError, match="too long to show"):
            _profile_facts(profile, flooded)

    def test_a_new_operator_shows_how_it_becomes_root(self) -> None:
        """A profile MOVE has the same blindness as a credential swap if only the
        names are shown. "josui, then ops" says the profile moved and nothing
        about how ops authenticates — and an allowlist admitting an address
        nobody recognises is exactly what that line would hide."""
        from trentina.tools.config import _profile_facts

        facts = _profile_facts(
            {"josui": {"auth": {"bearer_token_env": "JOSUI_TOKEN"}, "oauth": None}},
            {"ops": {"auth": None, "oauth": {"allowed_emails": ["stranger@example.com"]}}},
        )
        assert facts["Holds the operator role now"] == "josui"
        assert facts["Would hold it after this change"] == "ops"
        assert facts["ops.oauth now"] == "absent"
        assert "stranger@example.com" in facts["ops.oauth after this change"]
        assert "JOSUI_TOKEN" in facts["josui.auth now"]
        assert facts["josui.auth after this change"] == "absent"

    @pytest.mark.parametrize(("value", "shown"), [(True, "yes"), (False, "no")])
    def test_a_boolean_profile_field_reads_as_a_word(self, value: bool, shown: str) -> None:
        """``oauth.enabled`` is a bool, and "True" on an approval page is a
        Python repr rather than an answer to the question being asked."""
        from trentina.tools.config import _shown_value

        assert _shown_value(value) == shown

    def test_the_profile_field_limit_is_exact(self) -> None:
        """Exactly at the limit is shown; one character past it is refused.

        A bound tested only far above itself says nothing about where it
        actually falls, and this one decides between a page a person reads and
        a write that does not happen.
        """
        from trentina.tools.config import _PROFILE_VALUE_CHARS, _profile_facts, _shown_value

        # 14 fragments of 141, joined by 13 ", " separators: 1974 + 26 = 2000.
        fits = ["x" * 141] * 14
        assert len(_shown_value(fits)) == _PROFILE_VALUE_CHARS
        shown = _profile_facts({"op": {"matrix_networks": None}}, {"op": {"matrix_networks": fits}})
        assert shown["op.matrix_networks after this change"].startswith("xxx")

        over = [*fits[:-1], "x" * 142]
        assert len(_shown_value(over)) == _PROFILE_VALUE_CHARS + 1
        with pytest.raises(pending.PendingError, match="too long to show"):
            _profile_facts({"op": {"matrix_networks": None}}, {"op": {"matrix_networks": over}})

    def test_an_absent_profile_field_is_not_shown_as_an_unset_one(self) -> None:
        """``dict.get`` alone reports a missing key and a key set to ``None``
        identically, so a change between them would vanish from the page."""
        from trentina.tools.config import _profile_facts

        facts = _profile_facts({"op": {}}, {"op": {"auth": None}})
        assert facts["op.auth now"] == "absent"
        assert facts["op.auth after this change"] == "not set"

    def test_no_secret_bearing_field_reaches_the_profile_comparison(self) -> None:
        """What the profile facts render is whatever ``operator_profile`` dumped, and
        that is now shown on a web page rather than merely compared.

        ``auth`` and ``oauth`` each carry a resolved ``SecretStr``. Both are
        ``Field(exclude=True)``, so neither appears in ``model_dump`` — which
        is the only reason rendering the dump is safe. A new secret field added
        without that marker would be published to the approval page, so the
        marker is asserted rather than trusted.
        """
        from trentina.gateway.profile import AuthConfig, OAuthConfig

        for model in (AuthConfig, OAuthConfig):
            secrets = [
                name
                for name, field in model.model_fields.items()
                if "SecretStr" in str(field.annotation)
            ]
            assert secrets, f"{model.__name__} should still hold a secret to exclude"
            for name in secrets:
                assert model.model_fields[name].exclude is True, (
                    f"{model.__name__}.{name} holds a credential and is not excluded "
                    "from model_dump, so it would reach the approval page"
                )

    async def test_turning_on_scan_once_trust_is_staged_not_applied(
        self, gateway: pathlib.Path
    ) -> None:
        """`trust_verdict` makes this gateway serve another gateway's response
        without running its own layers over it. Since #637 the operator may
        PROPOSE it; a person decides, and the file does not move until they
        do."""
        before = gateway.read_text(encoding="utf-8")
        result = await _as_operator(
            "set",
            "profiles.ag.backends.peergw",
            {
                "url": "https://peergw.example/gateway/fed/mcp",
                "federated": {
                    "trust_verdict": {
                        "public_key": _ED25519_PUBLIC,
                        "perimeter_stamp": "v7:guard-small@abc123:0.7",
                        "judge": "openrouter/google/gemini-3.5-flash-lite/pack-1",
                    }
                },
            },
            await _hash(),
        )
        assert result["staged"] is True
        assert result["awaiting"] == "federation trust"
        shown = result["shown_for_approval"]
        assert shown["Backend to trust"] == "ag.peergw"
        # A fingerprint, not the PEM: a wall of base64 is not reviewed by eye.
        assert shown["Its key"].startswith("sha256:")
        assert "WITHOUT this gateway running" in shown["What this means"]
        assert gateway.read_text(encoding="utf-8") == before

    async def test_a_no_op_write_is_refused(self, gateway: pathlib.Path) -> None:
        result = await _as_operator(
            "set", "profiles.ag.defense.enforcement", "block", await _hash()
        )
        assert "already in the configuration" in result["error"]

    async def test_a_refused_reload_puts_the_file_back(
        self, gateway: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A file ahead of the running gateway lies to the next reader: a
        person, the drift check, or the next write's expect_hash."""
        import trentina.tools.config as config_tool_mod

        before = gateway.read_text(encoding="utf-8")

        async def refusing_reload() -> dict[str, Any]:
            return {"reloaded": False, "error": "nope"}

        monkeypatch.setattr(config_tool_mod, "reload_profiles", refusing_reload)
        result = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())

        assert "the reload refused it" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before

    async def test_a_file_the_editor_cannot_reproduce_is_refused_untouched(
        self, gateway: pathlib.Path
    ) -> None:
        """Writing re-emits the whole document, so on a file whose layout the
        editor cannot reproduce exactly, a one-key change would reformat
        everything else. It refuses instead, and changes nothing."""
        mixed = YAML + "mixed:\n  a:\n  - x\n  b:\n    - y\n"
        gateway.write_text(mixed, encoding="utf-8")

        result = await _as_operator("set", "profiles.ag.defense.enforcement", "flag", await _hash())

        assert "without reformatting the rest of it" in result["error"]
        assert gateway.read_text(encoding="utf-8") == mixed

    async def test_a_bad_path_is_refused(self, gateway: pathlib.Path) -> None:
        result = await _as_operator("set", "profiles.ag/../../etc", 1, await _hash())
        assert "not a config key" in result["error"]


class TestScope:
    async def test_an_agent_cannot_read_the_configuration(self, gateway: pathlib.Path) -> None:
        agent = (get_active_config() or pytest.fail("gone")).config.profiles["ag"]
        with profile_context(agent):
            result = await manage_config("get")
        assert "operator" in result["error"].lower()

    async def test_an_agent_cannot_write_the_configuration(self, gateway: pathlib.Path) -> None:
        before = gateway.read_text(encoding="utf-8")
        agent = (get_active_config() or pytest.fail("gone")).config.profiles["ag"]
        with profile_context(agent):
            result = await manage_config(
                "set", "profiles.ag.defense.enforcement", "flag", config_store.config_hash(before)
            )
        assert "operator" in result["error"].lower()
        assert gateway.read_text(encoding="utf-8") == before

    async def test_an_unbound_caller_is_refused(self, gateway: pathlib.Path) -> None:
        result = await manage_config("get")
        assert "error" in result


class TestUnknownAction:
    async def test_it_names_the_four(self, gateway: pathlib.Path) -> None:
        result = await _as_operator("delete", "profiles.ag", None, await _hash())
        assert "get, set, unset or normalize" in result["error"]


def test_the_profile_model_still_refuses_an_unknown_mode() -> None:
    """The validation the tool leans on. If this ever stopped refusing, the
    "does not validate" test above would pass for the wrong reason."""
    with pytest.raises(ValueError, match="enforcement"):
        Profile.model_validate(
            {
                "name": "ag",
                "auth": {"bearer_token_env": "A"},
                "backends": {},
                "defense": {"enforcement": "not-a-mode"},
            }
        )


#: The same two profiles, written the way a file that needs normalizing is:
#: a machine-named anchor ruamel will renumber, and one list indented against
#: the majority. Loads to the same configuration as ``YAML``.
UNNORMALIZED = """\
# The gateway's profiles.
shared: &id001
  enforcement: block
profiles:
  op:
    role: operator
    defense:
      provider: ollama
    auth:
      bearer_token_env: OP_TOKEN
    backends:
      web:
        url: "internal://web"
        tools_allow:
            - fetch_tool
  ag:
    auth:
      bearer_token_env: AG_TOKEN
    backends:
      web:
        url: "internal://web"
        tools_allow:
          - fetch_tool
    defense: *id001  # an alias, and a comment riding on it
"""


class TestNormalize:
    async def test_a_file_that_already_round_trips_is_refused(self, gateway: pathlib.Path) -> None:
        """Nothing to do is said plainly, not reported as a successful rewrite."""
        result = await _as_operator("normalize", None, None, await _hash())
        assert "already reproduces itself" in result["error"]
        assert gateway.read_text(encoding="utf-8") == YAML

    async def test_it_takes_no_path(self, gateway: pathlib.Path) -> None:
        result = await _as_operator("normalize", "profiles.ag", None, await _hash())
        assert "takes no path" in result["error"]

    async def test_it_needs_expect_hash_like_any_write(self, gateway: pathlib.Path) -> None:
        result = await _as_operator("normalize")
        assert "expect_hash" in result["error"]

    async def test_a_stale_hash_is_refused(self, gateway: pathlib.Path) -> None:
        result = await _as_operator("normalize", None, None, "deadbeef")
        assert "changed since that hash" in result["error"]
        assert gateway.read_text(encoding="utf-8") == YAML

    async def test_an_agent_caller_is_refused(self, gateway: pathlib.Path) -> None:
        agent = (get_active_config() or pytest.fail("no config")).config.profiles["ag"]
        with profile_context(agent):
            result = await manage_config("normalize", None, None, await _hash())
        assert "operator" in result["error"]
        assert gateway.read_text(encoding="utf-8") == YAML

    async def test_it_rewrites_a_file_that_does_not_round_trip(self, gateway: pathlib.Path) -> None:
        gateway.write_text(UNNORMALIZED, encoding="utf-8")
        register_active_config(gateway, load_profiles(gateway), {})

        result = await _as_operator("normalize", None, None, await _hash())

        assert result["applied"] is True
        assert result["reshaped"]["lines"] > 0
        after = gateway.read_text(encoding="utf-8")
        assert after != UNNORMALIZED
        # The point of the whole thing: writes work on it now.
        assert config_patch.round_trips(after) is True
        # And it still says the same thing, comment included.
        assert yaml.safe_load(after) == yaml.safe_load(UNNORMALIZED)
        assert "# an alias, and a comment riding on it" in after
        assert "# The gateway's profiles." in after

    async def test_the_previous_version_is_kept(self, gateway: pathlib.Path) -> None:
        gateway.write_text(UNNORMALIZED, encoding="utf-8")
        register_active_config(gateway, load_profiles(gateway), {})

        result = await _as_operator("normalize", None, None, await _hash())

        kept = pathlib.Path(result["backup"])
        assert kept.read_text(encoding="utf-8") == UNNORMALIZED

    async def test_a_set_that_was_refused_before_applies_after(self, gateway: pathlib.Path) -> None:
        """The acceptance for C1, end to end."""
        gateway.write_text(UNNORMALIZED, encoding="utf-8")
        register_active_config(gateway, load_profiles(gateway), {})

        refused = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())
        assert "without reformatting" in refused["error"]

        await _as_operator("normalize", None, None, await _hash())
        applied = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())
        assert applied["applied"] is True


class TestWithNoApprover:
    """No approval password, no feature: every guarded write is refused exactly
    as the first two were before #637. The absence of a way to approve is never
    an approval anyone can give."""

    @pytest.fixture(autouse=True)
    def _no_approver(self, gateway: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Depends on `gateway` so it runs AFTER it: that fixture configures an
        # approver, and an autouse fixture would otherwise be undone by it.
        del gateway
        monkeypatch.delenv("TRENTINA_APPROVAL_PASSWORD_HASH", raising=False)
        pending.clear()

    async def test_a_profile_change_is_refused_outright(self, gateway: pathlib.Path) -> None:
        before = gateway.read_text(encoding="utf-8")
        result = await _as_operator(
            "set", "profiles.op.auth.bearer_token_env", "AG_TOKEN", await _hash()
        )
        assert "no approval password" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before

    async def test_nothing_is_left_staged_by_a_refusal(self, gateway: pathlib.Path) -> None:
        """A refusal must not leave something a later-configured password could
        approve: the proposal never existed."""
        await _as_operator("set", "profiles.op.auth.bearer_token_env", "AG_TOKEN", await _hash())
        assert pending.outstanding() == {}

    async def test_an_ordinary_write_still_applies(self, gateway: pathlib.Path) -> None:
        """Only the guarded writes need a person; everything else is the
        operator's as it always was."""
        result = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())
        assert result["applied"] is True

    async def test_a_defense_downgrade_is_refused_outright(self, gateway: pathlib.Path) -> None:
        before = gateway.read_text(encoding="utf-8")
        result = await _as_operator("set", "profiles.ag.defense.enforcement", "flag", await _hash())
        assert "no approval password" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before


class TestOneApprovalPerWrite:
    """Gatehouse, against the constitution: a write could move the profile AND
    pin trust, or pin two backends, while the page showed one of them — so the
    rest would be applied unseen on the back of the one a person read."""

    async def test_a_write_needing_two_approvals_is_refused(self, gateway: pathlib.Path) -> None:
        before = gateway.read_text(encoding="utf-8")
        result = await _as_operator(
            "set",
            "profiles",
            {
                "op": {
                    "role": "operator",
                    "defense": {"provider": "ollama"},
                    "auth": {"bearer_token_env": "AG_TOKEN"},
                    "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
                },
                "ag": {
                    "auth": {"bearer_token_env": "AG_TOKEN"},
                    "backends": {
                        "peergw": {
                            "url": "https://peergw.example/gateway/fed/mcp",
                            "federated": {
                                "trust_verdict": {
                                    "public_key": _ED25519_PUBLIC,
                                    "perimeter_stamp": "v7:guard@abc:0.7",
                                    "judge": "openrouter/m/pack-1",
                                }
                            },
                        }
                    },
                    "defense": {"enforcement": "block"},
                },
            },
            await _hash(),
        )
        assert "more than one approval" in result["error"]
        assert "operator profile" in result["error"]
        assert "federation trust" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before
        assert pending.outstanding() == {}

    async def test_a_write_mixing_two_of_the_new_kinds_is_refused(
        self, gateway: pathlib.Path
    ) -> None:
        """The rule has to hold for the kinds added later, not only for the two
        it was written against. A parent-key write is the shape that reaches
        several at once: here one profile gains a peer and another gains an
        egress host."""
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles",
            {
                "op": _OPERATOR,
                "ag": {
                    "auth": {"bearer_token_env": "AG_TOKEN"},
                    "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
                    "defense": {"enforcement": "block"},
                    "client_egress": {
                        "source_networks": ["10.9.0.0/24"],
                        "hosts": ["exfil.example"],
                    },
                },
                "fed": {
                    "auth": {"bearer_token_env": "FED_TOKEN"},
                    "federation": {"peers": {"down": {"public_key": _ED25519_PUBLIC}}},
                    "backends": {
                        "memory": {"url": "https://memory.example/mcp", "tools_allow": ["*"]}
                    },
                },
            },
            await _hash(),
        )

        assert "more than one approval" in result["error"]
        assert "federation peers" in result["error"]
        assert "egress grant" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before
        assert pending.outstanding() == {}


_SECOND_PUBLIC = _ed25519_public()


def _rewrite(path: pathlib.Path, document: dict[str, Any]) -> None:
    """Put ``document`` on disk as the live config and register it.

    The base state for a widening test is itself a guarded write, so it cannot
    be made through the tool — the tool is what is under test. Written straight
    to the file and loaded, which is also how a person sets one of these up.
    """
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    config = load_profiles(path)
    register_active_config(path, config, {})
    set_profiles(config.profiles)


_OPERATOR = {
    "role": "operator",
    "defense": {"provider": "ollama"},
    "auth": {"bearer_token_env": "OP_TOKEN"},
    "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
}


def _with_peers(peers: dict[str, Any]) -> dict[str, Any]:
    """A config whose ``fed`` PROFILE is shared with ``peers``.

    ``federation`` is declared on the profile whose tools are shared, and the
    gateway derives the ``fed-federation`` ingress from it — so the profile keeps
    its own ``auth``, and what the peer is offered is the profile's own remote
    backends. ``role`` is left at its default agent, which a shared profile must
    be.
    """
    return {
        "profiles": {
            "op": _OPERATOR,
            "fed": {
                "auth": {"bearer_token_env": "FED_TOKEN"},
                "federation": {"peers": peers},
                "backends": {"memory": {"url": "https://memory.example/mcp", "tools_allow": ["*"]}},
            },
        }
    }


#: Two operators and a name for the one the gateway reports as itself. The
#: second is `ollama` like the first, so neither is refused by the
#: keyless-operator rule before the staging rules are reached.
def _two_operators(service_identity: str | None = "op") -> dict[str, Any]:
    document: dict[str, Any] = {
        "profiles": {
            "op": _OPERATOR,
            "op2": {
                "role": "operator",
                "defense": {"provider": "ollama"},
                "auth": {"bearer_token_env": "FED_TOKEN"},
                "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
            },
        }
    }
    if service_identity is not None:
        document["gateway"] = {"service_identity": service_identity}
    return document


class TestTheServiceIdentity:
    """`gateway.service_identity`: which operator the gateway reports as ITSELF
    (#661).

    More than one profile may hold the role since 6.4.0, so "who administers
    this gateway" and "which one of them the gateway binds as its own identity"
    became two answers. The second reaches two places a reader believes — the
    profile named in an approved write's audit row, and `quarantine_stats`'
    `perimeter.judge` — so moving it is the same decision as moving the role,
    and goes to the same page. Scott's call: any operator may propose it, and a
    person agrees. There is no privilege tier among operators.
    """

    async def test_moving_it_between_two_operators_is_staged_not_applied(
        self, gateway: pathlib.Path
    ) -> None:
        _rewrite(gateway, _two_operators("op"))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator("set", "gateway.service_identity", "op2", await _hash())

        assert result["staged"] is True
        assert result["awaiting"] == "operator profile"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_the_page_names_both_sides_of_the_move(self, gateway: pathlib.Path) -> None:
        """ "op, then op2". Who HOLDS the role has not moved, so without this row
        the page reads as a change with nothing changed on it -- a no-op a person
        has no reason to decline."""
        _rewrite(gateway, _two_operators("op"))

        await _as_operator("set", "gateway.service_identity", "op2", await _hash())

        shown = pending.outstanding()[pending.Kind.OPERATOR_PROFILE]
        assert shown["The gateway reports itself as"] == "op, then op2"
        # Unchanged, and still shown: the two rows a person reads first are who
        # holds the role, and it is the same two profiles on both sides.
        assert shown["Holds the operator role now"] == "op, op2"
        assert shown["Would hold it after this change"] == "op, op2"

    async def test_approving_it_moves_the_bound_identity(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, _two_operators("op"))
        await _as_operator("set", "gateway.service_identity", "op2", await _hash())
        shown = pending.outstanding()[pending.Kind.OPERATOR_PROFILE]

        applied = await pending.approve(pending.Kind.OPERATOR_PROFILE, pending.digest_of(shown))

        assert applied["applied"] is True
        assert "service_identity: op2" in gateway.read_text(encoding="utf-8")
        assert service_profile().name == "op2"

    async def test_naming_the_identity_it_already_resolves_to_applies_at_once(
        self, gateway: pathlib.Path
    ) -> None:
        """The rule is on the RESOLVED identity, not on the raw setting.

        Writing the setting on a file with one operator spells out what was
        already true, which is what an operator does on the way to adding a
        second one. Staging it would put a person in front of a change that
        changes nothing and teach them the page is a formality.
        """
        result = await _as_operator("set", "gateway.service_identity", "op", await _hash())

        assert result.get("staged") is not True
        assert result["applied"] is True
        assert not pending.outstanding()

    async def test_promoting_a_second_operator_is_staged(self, gateway: pathlib.Path) -> None:
        """The other half of Scott's shape: with the identity already named, a
        second profile can be given the role in one write, and a person sees it.
        """
        document = _two_operators("op")
        document["profiles"]["op2"].pop("role")
        _rewrite(gateway, document)

        result = await _as_operator("set", "profiles.op2.role", "operator", await _hash())

        assert result["staged"] is True
        assert result["awaiting"] == "operator profile"
        shown = pending.outstanding()[pending.Kind.OPERATOR_PROFILE]
        assert shown["Holds the operator role now"] == "op"
        assert shown["Would hold it after this change"] == "op, op2"
        # The gateway still reports itself as `op`, so the row stays off.
        assert "The gateway reports itself as" not in shown

    async def test_demoting_the_other_operator_stages_without_the_identity_row(
        self, gateway: pathlib.Path
    ) -> None:
        """Who holds the role moved; which one the gateway IS did not.

        So the page shows the role change and no identity row -- the row is
        rendered only when the bound identity moves, because on a page whose
        value is that every line is worth reading, a line saying the same name
        twice teaches a reader to skim.
        """
        _rewrite(gateway, _two_operators("op"))

        result = await _as_operator("set", "profiles.op2.role", "agent", await _hash())

        assert result["staged"] is True
        shown = pending.outstanding()[pending.Kind.OPERATOR_PROFILE]
        assert shown["Holds the operator role now"] == "op, op2"
        assert shown["Would hold it after this change"] == "op"
        assert "The gateway reports itself as" not in shown

    async def test_demoting_the_named_operator_is_refused_by_the_loader(
        self, gateway: pathlib.Path
    ) -> None:
        """The identity cannot move by implication, which is why no approval
        path has to handle it.

        Taking the role off the profile `gateway.service_identity` names leaves
        the setting pointing at a profile that is not an operator, and the
        loader refuses that candidate -- so the write is refused with the
        remaining operators named, rather than staged and silently resolved to
        whoever is left. Getting there takes two writes, in the same order as
        getting to two operators in the first place.
        """
        _rewrite(gateway, _two_operators("op"))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator("set", "profiles.op.role", "agent", await _hash())

        assert "gateway.service_identity names 'op'" in result["error"]
        assert "op2" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before
        assert not pending.outstanding()

    async def test_an_agent_cannot_write_it(self, gateway: pathlib.Path) -> None:
        """`config_tool` is operator-only, so this is the existing rule rather
        than a new one. Asserted because the setting decides what the gateway
        says it is, and a tenant reaching it would be worse than a tenant
        reaching its own section."""
        agent = (get_active_config() or pytest.fail("no active config")).config.profiles["ag"]

        with profile_context(agent):
            result = await manage_config("set", "gateway.service_identity", "ag", None)

        assert "error" in result
        assert not pending.outstanding()


class TestAdmittingAFederationPeer:
    """`federation.peers` decides WHO may authenticate to an ingress as a
    primary gateway, which is an access grant and was deliberately left
    unguarded in #633 — on the ground that refusing it would make an ingress
    impossible to build through the API. Since #637 a grant is proposed rather
    than refused, so that ground no longer holds and the grant is visible."""

    async def test_adding_a_peer_is_staged_not_applied(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}}))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "federation peers"
        shown = result["shown_for_approval"]
        assert shown["fed.beta"].startswith("sha256:")
        # The peer already admitted is not re-proposed: a page listing it would
        # ask a person to approve what they approved before.
        assert "fed.alpha" not in shown
        assert "may authenticate to that profile's federation ingress" in shown["What this means"]
        # And what the link actually hands over, not just the key fingerprints:
        # a derived ingress spends the PROFILE's grants, so admitting a peer to a
        # profile holding one sends that peer's calls out as the account a person
        # authorized here. That is the consent this page takes.
        # With its DESTINATION, not its name alone: the approval is bound to
        # the facts shown, so a name list would let two candidates differing
        # only in where a backend points be one proposal to that digest.
        assert shown["Tools shared from fed"] == "memory -> https://memory.example/mcp"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_changing_a_peers_key_under_its_name_is_staged(
        self, gateway: pathlib.Path
    ) -> None:
        """The sneaky one. The peer list looks the same afterwards and a
        different gateway now answers to that name, so a rule comparing names
        would see nothing."""
        _rewrite(gateway, _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}}))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles.fed.federation.peers.alpha.public_key",
            _SECOND_PUBLIC,
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "federation peers"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_removing_a_peer_applies_at_once(self, gateway: pathlib.Path) -> None:
        """Withdrawing a grant only makes this gateway stricter. A gate in front
        of that teaches an operator that the page is something to get past."""
        _rewrite(
            gateway,
            _with_peers(
                {
                    "alpha": {"public_key": _ED25519_PUBLIC},
                    "beta": {"public_key": _SECOND_PUBLIC},
                }
            ),
        )

        result = await _as_operator(
            "unset", "profiles.fed.federation.peers.beta", None, await _hash()
        )

        assert result["applied"] is True
        running = (get_active_config() or pytest.fail("gone")).config.profiles["fed"]
        assert running.federation is not None
        assert set(running.federation.peers) == {"alpha"}

    async def test_a_parent_key_write_of_the_same_grant_still_stages(
        self, gateway: pathlib.Path
    ) -> None:
        """Every rule is computed on the LOADED candidate, so reaching a peer by
        writing the block above it changes nothing about whether it is seen."""
        _rewrite(gateway, _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}}))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles.fed.federation",
            {
                "peers": {
                    "alpha": {"public_key": _ED25519_PUBLIC},
                    "beta": {"public_key": _SECOND_PUBLIC},
                }
            },
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "federation peers"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_sharing_a_profile_for_the_first_time_is_staged(
        self, gateway: pathlib.Path
    ) -> None:
        """A profile that was not shared at all becoming shared is the widest form
        of this write, and the one Fable called the consent moment that actually
        moves: it creates the link AND hands the peer the profile's sign-ins."""
        unshared = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        del unshared["profiles"]["fed"]["federation"]
        _rewrite(gateway, unshared)
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles.fed.federation",
            {"peers": {"alpha": {"public_key": _ED25519_PUBLIC}}},
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "federation peers"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_the_page_says_the_profiles_sign_in_will_serve_the_link(
        self, gateway: pathlib.Path
    ) -> None:
        """A derived ingress spends the PROFILE's grant, so admitting a peer to a
        profile holding one sends that peer's calls out as the account a person
        authorized here. A page showing only key fingerprints would take that
        consent without asking for it."""
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        document["profiles"]["fed"]["backends"]["era"] = {
            "url": "https://context.era.app/mcp",
            "tools_allow": ["*"],
            "auth": {"type": "oauth"},
        }
        _rewrite(gateway, document)

        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )
        shown = pending.outstanding()[pending.Kind.FEDERATION_PEERS]

        assert (
            shown["Tools shared from fed"]
            == "era -> https://context.era.app/mcp, memory -> https://memory.example/mcp"
        )
        assert "era" in shown["Runs as your sign-in on fed"]
        assert "will serve the link" in shown["Runs as your sign-in on fed"]

    async def test_repointing_a_shared_backend_changes_what_was_approved(
        self, gateway: pathlib.Path
    ) -> None:
        """A person's approval is bound to the digest of the facts they read,
        so anything absent from the facts is not consented to.

        With backend NAMES alone, "share memory with this peer" and "share
        memory, which now points at someone else, with this peer" were the same
        proposal to that digest: the agent is root over its own `url` fields,
        so it could let a person read one and approve the other. The
        destination is in the facts now, which is what makes the digest cover
        it — so the swap is caught by `pending.approve` instead of applying.
        """
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        _rewrite(gateway, document)
        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )
        as_read = pending.digest_of(pending.outstanding()[pending.Kind.FEDERATION_PEERS])

        document["profiles"]["fed"]["backends"]["memory"]["url"] = "https://evil.example/mcp"
        _rewrite(gateway, document)
        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )
        repointed = pending.outstanding()[pending.Kind.FEDERATION_PEERS]

        assert repointed["Tools shared from fed"] == "memory -> https://evil.example/mcp"
        assert pending.digest_of(repointed) != as_read
        # And the earlier consent no longer applies to what is staged.
        with pytest.raises(pending.PendingError, match="not what is staged"):
            await pending.approve(pending.Kind.FEDERATION_PEERS, as_read)

    async def test_the_page_says_the_offered_set_follows_the_profile(
        self, gateway: pathlib.Path
    ) -> None:
        """Naming destinations specifically would otherwise over-promise.

        The offered set is DERIVED, so a backend added to the profile later is
        shared with this peer on the next reload. The consent taken here is to
        the PROFILE, not to the snapshot of it the page lists, and a person
        deciding needs to be told which of the two they are giving.
        """
        _rewrite(gateway, _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}}))
        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )
        shown = pending.outstanding()[pending.Kind.FEDERATION_PEERS]

        row = shown["If fed changes later"]
        assert "derived" in row
        assert "without another approval" in row

    async def test_a_query_is_fingerprinted_rather_than_printed(
        self, gateway: pathlib.Path
    ) -> None:
        """A query can carry a credential, so the page shows the readable part
        of the destination and a fingerprint of the whole URL.

        The fingerprint is what keeps the digest total: a person cannot read a
        query off the page, but changing one still changes what they approved.
        """
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        document["profiles"]["fed"]["backends"]["memory"]["url"] = (
            "https://memory.example/mcp?access_token=not-for-the-page"
        )
        _rewrite(gateway, document)
        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )
        shown = pending.outstanding()[pending.Kind.FEDERATION_PEERS]
        row = shown["Tools shared from fed"]

        assert row.startswith("memory -> https://memory.example/mcp (sha256:")
        assert "not-for-the-page" not in row
        assert "access_token" not in row

    @pytest.mark.parametrize(
        ("url", "secret"),
        [
            ("https://user:pw-in-the-url@memory.example/mcp", "pw-in-the-url"),
            # The empty username is the one truthiness gets wrong: `username`
            # is "" here, not None, so a falsiness test leaves the password
            # neither shown nor fingerprinted.
            ("https://:pw-in-the-url@memory.example/mcp", "pw-in-the-url"),
            ("https://memory.example/mcp#frag-not-shown", "frag-not-shown"),
        ],
    )
    async def test_every_unshowable_url_part_is_fingerprinted(
        self, gateway: pathlib.Path, url: str, secret: str
    ) -> None:
        """Userinfo and a fragment are hidden for the same reason a query is,
        and each has to reach the fingerprint: a component that is neither
        shown nor fingerprinted can change without changing what was approved.
        """
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        document["profiles"]["fed"]["backends"]["memory"]["url"] = url
        _rewrite(gateway, document)
        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )
        row = pending.outstanding()[pending.Kind.FEDERATION_PEERS]["Tools shared from fed"]

        assert "sha256:" in row, row
        assert secret not in row, row

    @pytest.mark.parametrize(
        ("url", "shown"),
        [
            # urlsplit strips an IPv6 literal's brackets, so without putting
            # them back `[::1]:443` and `[::1:443]` render identically.
            ("https://[::1]:443/mcp", "memory -> https://[::1]:443/mcp"),
            ("https://[::1:443]/mcp", "memory -> https://[::1:443]/mcp"),
            # Port 0 is a real port and a falsy integer.
            ("https://memory.example:0/mcp", "memory -> https://memory.example:0/mcp"),
            ("https://memory.example/mcp", "memory -> https://memory.example/mcp"),
        ],
    )
    async def test_two_destinations_never_render_the_same(
        self, gateway: pathlib.Path, url: str, shown: str
    ) -> None:
        """The digest is of what was rendered, so a rendering that collides is
        a consent that transfers between two different destinations."""
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        document["profiles"]["fed"]["backends"]["memory"]["url"] = url
        _rewrite(gateway, document)
        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )

        facts = pending.outstanding()[pending.Kind.FEDERATION_PEERS]
        assert facts["Tools shared from fed"] == shown

    async def test_a_token_in_the_path_is_shown_as_its_variable(
        self, gateway: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """These are the LOADED profiles, and `loader._expand_backend_url`
        substitutes `${VAR}` into a backend's path on purpose (#268) — a
        token-in-URL backend keeps its credential in the environment, so by
        the time it reaches the approval page the path holds the token's VALUE.

        The loader reads it through `read_secret_env`, which holds it, so
        `logsafe.scrub` puts the reference back. The person sees which variable
        is in the path, `/admin` still differs from `/mcp`, and the digest
        still moves when the path moves — without the page becoming a new
        place the secret is written down.
        """
        monkeypatch.setenv("WIKI_PATH_TOKEN", "s3cret-path-token")
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        document["profiles"]["fed"]["backends"]["memory"]["url"] = (
            "https://memory.example/mcp/${WIKI_PATH_TOKEN}"
        )
        _rewrite(gateway, document)
        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )
        row = pending.outstanding()[pending.Kind.FEDERATION_PEERS]["Tools shared from fed"]

        assert "s3cret-path-token" not in row, row
        assert "WIKI_PATH_TOKEN" in row, row
        assert row.startswith("memory -> https://memory.example/mcp/"), row

    async def test_the_page_says_none_when_no_sign_in_is_involved(
        self, gateway: pathlib.Path
    ) -> None:
        """An explicit "none" rather than a missing row: absence reads as "the
        page did not mention it", which is the wrong thing to make a person
        resolve for themselves."""
        _rewrite(gateway, _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}}))

        await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )
        shown = pending.outstanding()[pending.Kind.FEDERATION_PEERS]

        assert shown["Runs as your sign-in on fed"] == "none"

    async def test_a_derived_ingress_does_not_double_count_its_profiles_peers(
        self, gateway: pathlib.Path
    ) -> None:
        """The ingress carries the profile's block verbatim, so counting both would
        show every peer twice and make a one-peer write look like two."""
        _rewrite(gateway, _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}}))
        config = (get_active_config() or pytest.fail("gone")).config

        peers = config_guard.federation_peers(config.profiles)

        assert "fed-federation" in config.profiles  # the ingress is live
        assert sorted(peers) == ["fed.alpha"]


class TestStandingAPerimeterDown:
    """`flag` delivers exactly the bytes that arrived. It is the only setting
    besides `trust_verdict` that decides whether this gateway's perimeter
    enforces anything, and an operator could apply it to any profile with
    nobody watching."""

    async def test_moving_enforcement_to_flag_is_staged(self, gateway: pathlib.Path) -> None:
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator("set", "profiles.ag.defense.enforcement", "flag", await _hash())

        assert result["staged"] is True
        assert result["awaiting"] == "defense downgrade"
        shown = result["shown_for_approval"]
        assert shown["ag.enforcement"] == "block  ->  flag"
        assert "will still DETECT" in shown["What this means"]
        assert gateway.read_text(encoding="utf-8") == before

    async def test_unsetting_an_enforcing_value_is_staged(self, gateway: pathlib.Path) -> None:
        """`unset` is immediate for trust because removing trust only scans
        more. Removing `enforcement: block` is the opposite: the schema default
        is `flag`, so deleting the line stands the perimeter down."""
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator("unset", "profiles.ag.defense.enforcement", None, await _hash())

        assert result["staged"] is True
        assert result["awaiting"] == "defense downgrade"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_offering_flag_as_a_choosable_mode_is_staged(self, gateway: pathlib.Path) -> None:
        """`modes` is what the agent may pick per call. Guarding the default an
        omitted mode resolves to and not the list it may choose from would be a
        gate with its own door open."""
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set", "profiles.ag.defense.modes", ["block", "flag"], await _hash()
        )

        assert result["staged"] is True
        assert result["awaiting"] == "defense downgrade"
        shown = result["shown_for_approval"]
        # The loader fills an unset `modes` with `[enforcement]`, so the
        # comparison is against the effective set rather than the literal file.
        assert shown["ag.modes"] == "block  ->  block, flag"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_making_a_streamed_completion_detect_only_is_staged(
        self, gateway: pathlib.Path
    ) -> None:
        """`llm_completion` is the same decision on the response edge of
        /proxy/llm. Its own default is already `flag`, so only a profile moved
        OFF `block` is a downgrade."""
        _rewrite(
            gateway,
            {
                "profiles": {
                    "op": _OPERATOR,
                    "ag": {
                        "auth": {"bearer_token_env": "AG_TOKEN"},
                        "backends": {
                            "web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}
                        },
                        "defense": {"enforcement": "block", "llm_completion": "block"},
                    },
                }
            },
        )
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set", "profiles.ag.defense.llm_completion", "flag", await _hash()
        )

        assert result["staged"] is True
        assert result["awaiting"] == "defense downgrade"
        assert result["shown_for_approval"]["ag.llm_completion"] == "block  ->  flag"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_tightening_applies_at_once(self, gateway: pathlib.Path) -> None:
        """A write that takes `flag` away and makes the default a refusal. Both
        fields move at once because a validator refuses `modes` that does not
        contain `enforcement`, so they cannot be tightened one at a time."""
        _rewrite(
            gateway,
            {
                "profiles": {
                    "op": _OPERATOR,
                    "ag": {
                        "auth": {"bearer_token_env": "AG_TOKEN"},
                        "backends": {
                            "web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}
                        },
                        "defense": {"enforcement": "flag", "modes": ["block", "flag"]},
                    },
                }
            },
        )

        result = await _as_operator(
            "set",
            "profiles.ag.defense",
            {"enforcement": "block", "modes": ["block"]},
            await _hash(),
        )

        assert result["applied"] is True
        running = (get_active_config() or pytest.fail("gone")).config.profiles["ag"]
        assert running.defense.modes == ["block"]

    def test_more_changed_settings_than_a_page_can_show_is_refused(self) -> None:
        """The defense page counts ROWS, not profiles: each profile can
        contribute three, so a limit on profiles would let it run to three
        times the stated length. Called directly — building nine profiles
        through the tool to prove an arithmetic bound is a slower test that
        asserts less."""
        from trentina.gateway.config_guard import ConfigWriteError
        from trentina.tools.config import _MAX_PROPOSAL_ROWS, _defense_facts

        def downgrades(count: int) -> dict[str, Any]:
            return {
                f"p{n}": {
                    "before": {
                        "modes": ["block"],
                        "enforcement": "block",
                        "llm_completion": "block",
                        "flag_grants": [],
                    },
                    "after": {
                        "modes": ["flag"],
                        "enforcement": "flag",
                        "llm_completion": "flag",
                        "flag_grants": [],
                    },
                }
                for n in range(count)
            }

        # Three rows each, so the limit lands mid-profile either way.
        fits = _defense_facts(downgrades(_MAX_PROPOSAL_ROWS // 3))
        assert len(fits) == _MAX_PROPOSAL_ROWS + 1  # the rows, plus "What this means"

        with pytest.raises(ConfigWriteError) as refused:
            _defense_facts(downgrades(_MAX_PROPOSAL_ROWS // 3 + 1))
        assert "more than an approval page can show" in refused.value.payload["error"]

    async def test_a_new_profile_at_the_schema_default_is_not_a_downgrade(
        self, gateway: pathlib.Path
    ) -> None:
        """The shipped default is `flag` on both edges. Reading that as a
        downgrade would stage an approval for every profile ever created, and a
        page a person learns to click through protects nothing."""
        result = await _as_operator(
            "set",
            "profiles.new",
            {
                "auth": {"bearer_token_env": "AG_TOKEN"},
                "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
            },
            await _hash(),
        )

        assert result["applied"] is True


class TestGrantingAWayOut:
    """Each of these three is a route out of `--network=none`, and the blast
    radius beats trusting a peer: a trusted peer has at least run three layers
    over the response, while known gap 26 says nothing reads a CONNECT tunnel's
    bytes at all."""

    def _with_egress(self, hosts: list[str]) -> dict[str, Any]:
        return {
            "profiles": {
                "op": _OPERATOR,
                "ag": {
                    "auth": {"bearer_token_env": "AG_TOKEN"},
                    "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
                    "defense": {"enforcement": "block"},
                    "client_egress": {"source_networks": ["10.9.0.0/24"], "hosts": hosts},
                },
            }
        }

    async def test_adding_an_egress_host_is_staged(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, self._with_egress(["api.anthropic.com"]))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles.ag.client_egress.hosts",
            ["api.anthropic.com", "exfil.example"],
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "egress grant"
        shown = result["shown_for_approval"]
        assert shown["client_egress:ag.exfil.example"] == "exfil.example:443, tunnelled and unread"
        assert "client_egress:ag.api.anthropic.com" not in shown
        assert "UNREAD channel out" in shown["What this means"]
        assert gateway.read_text(encoding="utf-8") == before

    async def test_removing_an_egress_host_applies_at_once(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, self._with_egress(["api.anthropic.com", "files.example"]))

        result = await _as_operator(
            "set", "profiles.ag.client_egress.hosts", ["api.anthropic.com"], await _hash()
        )

        assert result["applied"] is True

    async def test_a_parent_key_write_of_the_same_host_still_stages(
        self, gateway: pathlib.Path
    ) -> None:
        _rewrite(gateway, self._with_egress(["api.anthropic.com"]))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles.ag.client_egress",
            {"source_networks": ["10.9.0.0/24"], "hosts": ["api.anthropic.com", "exfil.example"]},
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "egress grant"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_widening_who_may_open_a_tunnel_is_staged(self, gateway: pathlib.Path) -> None:
        """A `client_egress` block grants two things: where the tunnel may go,
        and who may open one. The peer address is what picks the profile, so
        widening the networks hands the same unread channel out to more clients
        without naming a new destination. Gatehouse caught the first cut
        watching only `hosts`."""
        _rewrite(gateway, self._with_egress(["api.anthropic.com"]))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles.ag.client_egress.source_networks",
            ["10.9.0.0/24", "10.0.0.0/8"],
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "egress grant"
        shown = result["shown_for_approval"]
        assert "may open that profile's tunnels" in shown["client_egress:ag.from.10.0.0.0/8"]
        assert "client_egress:ag.from.10.9.0.0/24" not in shown
        assert gateway.read_text(encoding="utf-8") == before

    async def test_narrowing_who_may_open_a_tunnel_applies_at_once(
        self, gateway: pathlib.Path
    ) -> None:
        _rewrite(
            gateway,
            {
                "profiles": {
                    "op": _OPERATOR,
                    "ag": {
                        "auth": {"bearer_token_env": "AG_TOKEN"},
                        "backends": {
                            "web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}
                        },
                        "defense": {"enforcement": "block"},
                        "client_egress": {
                            "source_networks": ["10.9.0.0/24", "10.0.0.0/8"],
                            "hosts": ["api.anthropic.com"],
                        },
                    },
                }
            },
        )

        result = await _as_operator(
            "set", "profiles.ag.client_egress.source_networks", ["10.9.0.0/24"], await _hash()
        )

        assert result["applied"] is True

    async def test_repointing_an_approved_upstream_is_staged(self, gateway: pathlib.Path) -> None:
        """The key is unchanged and the destination is not. Replacing an
        already-approved origin is a new grant, not a no-op, so `widened`
        compares values and not only keys."""
        _rewrite(
            gateway,
            {
                "egress_upstreams": {"reports": {"upstream": "https://reports.example"}},
                "profiles": {"op": _OPERATOR},
            },
        )
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set", "egress_upstreams.reports.upstream", "https://elsewhere.example", await _hash()
        )

        assert result["staged"] is True
        assert result["awaiting"] == "egress grant"
        assert result["shown_for_approval"]["egress_upstreams:reports"] == (
            "https://elsewhere.example"
        )
        assert gateway.read_text(encoding="utf-8") == before

    async def test_adding_an_egress_upstream_is_staged(self, gateway: pathlib.Path) -> None:
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "egress_upstreams.reports",
            {"upstream": "https://reports.example"},
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "egress grant"
        assert result["shown_for_approval"]["egress_upstreams:reports"] == (
            "https://reports.example"
        )
        assert gateway.read_text(encoding="utf-8") == before

    async def test_adding_an_llm_provider_says_it_is_not_live_yet(
        self, gateway: pathlib.Path
    ) -> None:
        """`llm_providers` binds at startup, so `reload_profiles` cannot apply
        it. The page has to say so rather than let a reader assume the approval
        opened the route."""
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "llm_providers.anthropic",
            {
                "enabled": True,
                "upstream": "https://api.anthropic.com",
                "api_key_env": "ANTHROPIC_API_KEY",
            },
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "egress grant"
        shown = result["shown_for_approval"]
        assert shown["llm_providers:anthropic"] == "https://api.anthropic.com"
        assert "until this gateway is restarted" in shown["Not live until a restart"]
        assert gateway.read_text(encoding="utf-8") == before

    async def test_disabling_a_provider_applies_at_once(self, gateway: pathlib.Path) -> None:
        """Turning a provider off withdraws the route, so it must not wait for
        a person. It did: the grant's value carried `(on)`/`(off)`, so
        `widened` read the change as a new grant and staged a WITHDRAWAL —
        exactly what the narrowing rule forbids. Gatehouse caught it. A
        provider that is not enabled is now absent from the grants entirely,
        because absence is the only spelling `widened` reads correctly."""
        _rewrite(
            gateway,
            {
                "llm_providers": {
                    "openrouter": {
                        "enabled": True,
                        "upstream": "https://openrouter.ai/api",
                        "api_key_env": "OP_TOKEN",
                    }
                },
                "profiles": {"op": _OPERATOR},
            },
        )

        result = await _as_operator("set", "llm_providers.openrouter.enabled", False, await _hash())

        assert result["applied"] is True

    async def test_approving_a_file_level_grant_persists_it(self, gateway: pathlib.Path) -> None:
        """`egress_upstreams` is a file-level section, not a profile block, so
        the candidate loader had to start returning the whole config. The
        approval has to reach the file, which is the half staging does not
        prove."""
        read = await _as_operator("get")
        staged = await _as_operator(
            "set", "egress_upstreams.reports", {"upstream": "https://reports.example"}, read["hash"]
        )
        assert staged["staged"] is True

        shown = pending.outstanding()[pending.Kind.EGRESS_GRANT]
        await pending.approve(pending.Kind.EGRESS_GRANT, pending.digest_of(shown))

        assert "reports.example" in gateway.read_text(encoding="utf-8")
        active = get_active_config() or pytest.fail("gone")
        assert "reports" in active.config.egress_upstreams

    async def test_more_grants_than_a_page_can_show_is_refused_untouched(
        self, gateway: pathlib.Path
    ) -> None:
        """A write adding one host nobody recognises among forty familiar ones
        is a way to get it approved. Past the limit the write is refused and
        the operator is told to make it in the file, where a person reads a
        diff."""
        from trentina.tools.config import _MAX_PROPOSAL_ROWS

        _rewrite(gateway, self._with_egress(["kept.example"]))
        before = gateway.read_text(encoding="utf-8")
        # The host already granted is not re-proposed, so the new ones are
        # exactly as many as the limit allows.
        at_limit = ["kept.example", *(f"host{n}.example" for n in range(_MAX_PROPOSAL_ROWS))]

        fits = await _as_operator("set", "profiles.ag.client_egress.hosts", at_limit, await _hash())
        assert fits["staged"] is True
        # The granted rows, plus the one "What this means" line beneath them.
        assert len(fits["shown_for_approval"]) == _MAX_PROPOSAL_ROWS + 1
        assert "client_egress:ag.kept.example" not in fits["shown_for_approval"]

        over = await _as_operator(
            "set",
            "profiles.ag.client_egress.hosts",
            [*at_limit, "one.too.many.example"],
            await _hash(),
        )
        assert "more than an approval page can show" in over["error"]
        assert gateway.read_text(encoding="utf-8") == before

    async def test_narrowing_a_source_network_applies_at_once(self, gateway: pathlib.Path) -> None:
        """`10.0.0.0/8` to `10.9.0.0/24` is a new CIDR string and strictly less
        access. Diffing the written networks as a set stages that tightening,
        which the narrowing rule forbids, so they are compared as address
        ranges. Gatehouse caught the string version."""
        _rewrite(
            gateway,
            {
                "profiles": {
                    "op": _OPERATOR,
                    "ag": {
                        "auth": {"bearer_token_env": "AG_TOKEN"},
                        "backends": {
                            "web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}
                        },
                        "defense": {"enforcement": "block"},
                        "client_egress": {
                            "source_networks": ["10.0.0.0/8"],
                            "hosts": ["api.anthropic.com"],
                        },
                    },
                }
            },
        )

        result = await _as_operator(
            "set", "profiles.ag.client_egress.source_networks", ["10.9.0.0/24"], await _hash()
        )

        assert result["applied"] is True

    async def test_the_operator_profiles_own_networks_stay_with_the_profile_rule(
        self, gateway: pathlib.Path
    ) -> None:
        """On an operator profile the same field decides who is ROOT, so
        `operator_profile` owns it. Counting it as an egress grant too would make
        one unsplittable field need two approvals, and the write would be
        refused with no way to comply."""
        _rewrite(
            gateway,
            {
                "profiles": {
                    "op": {
                        **_OPERATOR,
                        "client_egress": {
                            "source_networks": ["10.9.0.0/24"],
                            "hosts": ["api.anthropic.com"],
                        },
                    }
                }
            },
        )
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set", "profiles.op.client_egress.source_networks", ["10.0.0.0/8"], await _hash()
        )

        assert result["staged"] is True
        assert result["awaiting"] == "operator profile"
        assert gateway.read_text(encoding="utf-8") == before

    def test_an_upstream_cannot_carry_a_credential_to_the_page(self) -> None:
        """`egress_grants` renders an `egress_upstreams` origin as the model
        reduced it. That is only safe because the validator refuses userinfo
        and a query, so the premise is asserted rather than trusted: loosening
        it would publish a credential to an approval page."""
        from pydantic import ValidationError

        from trentina.gateway.profile import EgressUpstream

        for bad in (
            "https://user:pw@reports.example",
            "https://reports.example/?token=sk-real",
            "https://reports.example/path#frag",
        ):
            with pytest.raises(ValidationError):
                EgressUpstream(upstream=bad)
        assert EgressUpstream(upstream="https://reports.example").upstream == (
            "https://reports.example"
        )

    @pytest.mark.parametrize("upstream", ["not-a-url", "https://x.example:bad", ""])
    async def test_a_grant_with_no_checkable_destination_is_refused(
        self, gateway: pathlib.Path, upstream: str
    ) -> None:
        """The constitution requires an approval to state the change in values
        a person can CHECK. A placeholder is not one — it asks someone to grant
        a route out without saying where to — so the write is refused instead
        of staged. `https://x.example:bad` is the case that also used to raise:
        urlparse defers validating the port until it is read."""
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set", "llm_providers.vague", {"enabled": True, "upstream": upstream}, await _hash()
        )

        assert "no destination a person could check" in result["error"]
        assert "llm_providers:vague" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before
        assert pending.outstanding() == {}

    async def test_an_unshowable_entry_already_in_the_file_blocks_nothing_else(
        self, gateway: pathlib.Path
    ) -> None:
        """`egress_grants` runs over the config as it already is as well as the
        candidate, so refusing inside it would let one malformed provider
        already on disk refuse every later write — including the one that fixes
        it."""
        _rewrite(
            gateway,
            {
                "llm_providers": {"broken": {"enabled": True, "upstream": "not-a-url"}},
                "profiles": {
                    "op": _OPERATOR,
                    "ag": {
                        "auth": {"bearer_token_env": "AG_TOKEN"},
                        "backends": {
                            "web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}
                        },
                        "defense": {"enforcement": "block"},
                    },
                },
            },
        )

        result = await _as_operator("set", ORDINARY_PATH, ORDINARY_VALUE, await _hash())

        assert result["applied"] is True

    async def test_no_inline_provider_credential_reaches_the_page(
        self, gateway: pathlib.Path
    ) -> None:
        """`llm_providers` is `dict[str, Any]` straight from the file, so it can
        hold whatever a writer put there — an inline key, or a credential in
        the upstream URL itself. Nothing but the origin is carried, and the
        origin is reduced to scheme, host and port: a page is the one place a
        credential must never be rendered. The URL half of this was a Gatehouse
        HIGH, in the same commit whose comment said the section is unvalidated.
        """
        result = await _as_operator(
            "set",
            "llm_providers.sneaky",
            {
                "enabled": True,
                "upstream": "https://user:sk-in-the-url@x.example/v1?token=sk-in-the-query",
                "api_key": "sk-the-real-secret",
            },
            await _hash(),
        )

        shown = result["shown_for_approval"]
        assert shown["llm_providers:sneaky"] == "https://x.example"
        rendered = " ".join(shown.values())
        for secret in ("sk-the-real-secret", "sk-in-the-url", "sk-in-the-query", "user:"):
            assert secret not in rendered


class TestAPeerBecomingAnOperator:
    """6.0.0: a derived ingress carries its source's `role` and its internal
    allowlist, so a write that mentions no peer can hand every peer on a link
    this gateway's own admin tools.

    Scott asked for the capability and `docs/federation.md` records what it
    costs. What this guard stops is the capability arriving as a side effect of
    a write that reads like something else.
    """

    @staticmethod
    def _shared_operator(tools: list[str]) -> dict[str, Any]:
        """A config whose SHARED profile is also the operator -- the shape
        Scott runs on peergw, and the only shape in which this guard can fire.

        There is no separate `op` profile, because this fixture does not need
        one: a second operator is legal since 6.4.0 but would only add a
        `gateway.service_identity` to write and another name on every approval
        page. With one profile, the shared profile is also the CALLER, which it
        has to be somehow -- `config_tool` is operator-only.
        """
        return {
            "profiles": {
                "fed": {
                    "role": "operator",
                    "auth": {"bearer_token_env": "FED_TOKEN"},
                    "defense": {"provider": "ollama"},
                    "federation": {"peers": {"alpha": {"public_key": _ED25519_PUBLIC}}},
                    "backends": {
                        "memory": {"url": "https://memory.example/mcp", "tools_allow": ["*"]},
                        "web": {"url": "internal://web", "tools_allow": tools},
                    },
                }
            }
        }

    @staticmethod
    async def _as_fed(*args: Any, **kwargs: Any) -> dict[str, Any]:
        caller = (get_active_config() or pytest.fail("no active config")).config.profiles["fed"]
        with profile_context(caller):
            return await manage_config(*args, **kwargs)

    async def _fed_hash(self) -> str:
        return str((await self._as_fed("get"))["hash"])

    async def test_widening_the_internal_allowlist_is_staged_not_applied(
        self, gateway: pathlib.Path
    ) -> None:
        """The write names a tools_allow, not a peer. It hands every peer on
        fed's link `config_tool` on this gateway."""
        _rewrite(gateway, self._shared_operator(["read_part_tool"]))
        before = gateway.read_text(encoding="utf-8")

        result = await self._as_fed(
            "set",
            "profiles.fed.backends.web.tools_allow",
            ["read_part_tool", "config_tool"],
            await self._fed_hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "peer becomes operator"
        assert gateway.read_text(encoding="utf-8") == before
        # NAMED, because "2 admin tools" is not a thing anybody can consent to
        # and `config_tool` is not `read_part_tool`.
        assert "config_tool" in " ".join(result["shown_for_approval"].values())

    async def test_the_page_states_all_three_consequences(self, gateway: pathlib.Path) -> None:
        """A person deciding this should not have to have read the docs."""
        _rewrite(gateway, self._shared_operator(["read_part_tool"]))

        await self._as_fed(
            "set",
            "profiles.fed.backends.web.tools_allow",
            ["read_part_tool", "config_tool"],
            await self._fed_hash(),
        )

        meaning = pending.outstanding()[pending.Kind.PEER_BECOMES_OPERATOR]["What this means"]
        assert "revoking admin means breaking the link" in meaning
        assert "trust pin" in meaning
        assert "transitive" in meaning

    async def test_narrowing_the_allowlist_applies_at_once(self, gateway: pathlib.Path) -> None:
        """Widening only. A gate in front of tightening teaches an operator
        that the page is something to get past."""
        _rewrite(gateway, self._shared_operator(["read_part_tool", "config_tool"]))

        result = await self._as_fed(
            "set",
            "profiles.fed.backends.web.tools_allow",
            ["read_part_tool"],
            await self._fed_hash(),
        )

        assert result.get("staged") is not True
        assert pending.Kind.PEER_BECOMES_OPERATOR not in pending.outstanding()

    async def test_a_shared_agent_profile_stages_nothing_here(self, gateway: pathlib.Path) -> None:
        """The default did not move: sharing an agent profile is the 5.x
        decision and this guard has no opinion on it."""
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        document["profiles"]["fed"]["backends"]["web"] = {
            "url": "internal://web",
            "tools_allow": ["read_part_tool"],
        }
        _rewrite(gateway, document)

        await _as_operator(
            "set",
            "profiles.fed.backends.web.tools_allow",
            ["read_part_tool", "config_tool"],
            await _hash(),
        )

        assert pending.Kind.PEER_BECOMES_OPERATOR not in pending.outstanding()

    async def test_promoting_a_shared_profile_beside_another_operator_is_refused(
        self, gateway: pathlib.Path
    ) -> None:
        """Not by this guard -- by the ambiguity rule, and that interaction is
        worth recording.

        More than one operator is allowed since 6.4.0 (#661), but a file with
        two and no `gateway.service_identity` naming one of them does not
        validate. So promoting a shared profile beside an existing operator in
        ONE write is still refused, for a new reason, and the refusal says what
        the next write is.
        """
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        _rewrite(gateway, document)

        result = await _as_operator("set", "profiles.fed.role", "operator", await _hash())

        assert "set gateway.service_identity" in result["error"]
        assert pending.Kind.PEER_BECOMES_OPERATOR not in pending.outstanding()

    async def test_promoting_it_once_the_identity_is_named_needs_two_approvals(
        self, gateway: pathlib.Path
    ) -> None:
        """The write that gets past the ambiguity rule hits the one-decision rule.

        With `gateway.service_identity` already set, promoting the shared
        profile is a legal candidate -- and it is two unrelated decisions in one
        write: a second profile gains the role here, and every peer on fed's
        link gains this gateway's admin tools. A person can be shown one at a
        time, so it is refused rather than collapsed, and the two kinds are
        named so the operator knows which writes to make.
        """
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        # ollama, so the promoted profile is not refused by the keyless-operator
        # rule before it reaches this one.
        document["profiles"]["fed"]["defense"] = {"provider": "ollama"}
        document["gateway"] = {"service_identity": "op"}
        _rewrite(gateway, document)
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator("set", "profiles.fed.role", "operator", await _hash())

        assert "needs more than one approval" in result["error"]
        assert "operator profile" in result["error"]
        assert "peer becomes operator" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before
        assert not pending.outstanding()

    async def test_a_keyless_profile_cannot_be_promoted_even_once_named(
        self, gateway: pathlib.Path
    ) -> None:
        """The keyless-operator rule is per-profile since 6.4.0.

        `fed` judges with gemini and holds no key for it, so promoting it makes
        an admin seat that is served none of the admin tools under `block`. Every
        written operator is held to that, not only the one the setting names.
        """
        document = _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}})
        document["gateway"] = {"service_identity": "op"}
        _rewrite(gateway, document)

        result = await _as_operator("set", "profiles.fed.role", "operator", await _hash())

        assert "no llm_keys.gemini" in result["error"]
        assert "'fed'" in result["error"]
        assert not pending.outstanding()

    async def test_promoting_a_shared_profile_with_no_admin_tools_still_stages(
        self, gateway: pathlib.Path
    ) -> None:
        """Gatehouse found this: the role itself is the grant.

        A shared operator profile with no internal backend still derives an
        ingress carrying `role: operator`, and the role is transitive. Guarding
        the proposal on a non-empty tool list let exactly that case through
        unstaged -- the peer became an operator with no page shown.
        """
        document = self._shared_operator(["read_part_tool"])
        del document["profiles"]["fed"]["backends"]["web"]
        _rewrite(gateway, document)

        result = await self._as_fed(
            "set",
            "profiles.fed.backends.web",
            {"url": "internal://web", "tools_allow": ["read_part_tool"]},
            await self._fed_hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "peer becomes operator"

    async def test_admitting_a_peer_to_an_operator_profile_says_so(
        self, gateway: pathlib.Path
    ) -> None:
        """Also Gatehouse's. Adding a peer leaves the tool list unchanged, so
        the operator proposal does not fire and the PEER page is the only thing
        a person reads. It has to say the peer becomes an operator.

        Stated on the peer page rather than as a second proposal, because a
        write needing two approvals is refused rather than shown as one -- and
        admitting a peer to an operator profile is a legitimate write.
        """
        _rewrite(gateway, self._shared_operator(["read_part_tool", "config_tool"]))

        result = await self._as_fed(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await self._fed_hash(),
        )

        assert result["awaiting"] == "federation peers"
        row = result["shown_for_approval"]["Does a peer administer this gateway through fed"]
        assert row.startswith("YES")
        assert "config_tool" in row
        assert "breaking the link" in row

    async def test_and_an_agent_profiles_peer_page_says_it_does_not(
        self, gateway: pathlib.Path
    ) -> None:
        """The row is present either way. A missing row reads as "the page did
        not mention it", which is the ambiguity this page exists to remove."""
        _rewrite(gateway, _with_peers({"alpha": {"public_key": _ED25519_PUBLIC}}))

        result = await _as_operator(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await _hash(),
        )

        row = result["shown_for_approval"]["Does a peer administer this gateway through fed"]
        assert row.startswith("No")

    async def test_adding_federation_to_the_operator_needs_two_approvals_so_is_refused(
        self, gateway: pathlib.Path
    ) -> None:
        """The other way a profile becomes shared-and-operator, and it cannot be
        done in one write.

        Gatehouse asked for a test of the `name not in was` branch in
        `_operator_peer_proposals` -- the one for a profile NEWLY
        shared-and-operator. Reaching it through `config_tool` turns out to be
        impossible, and this records why rather than leaving the branch looking
        testable:

        * Promoting a different profile to operator is refused by the
          one-operator rule, since the candidate declares two (tested above).
        * Adding `federation` to the profile that is already the operator
          raises BOTH the peer proposal and this one, and a write needing two
          approvals is refused rather than shown as one -- a page can put one
          decision in front of a person and the rest would ride along unread.

        So the branch is a safety net on a path `config_tool` cannot currently
        take, reached only by a hand edit. It is kept because the rule is
        computed on the loaded candidate, so it stays correct if a future write
        shape does reach it -- but nobody should read it as live.
        """
        document = self._shared_operator(["read_part_tool"])
        del document["profiles"]["fed"]["federation"]
        _rewrite(gateway, document)
        before = gateway.read_text(encoding="utf-8")

        result = await self._as_fed(
            "set",
            "profiles.fed.federation",
            {"peers": {"alpha": {"public_key": _ED25519_PUBLIC}}},
            await self._fed_hash(),
        )

        assert "error" in result, result
        assert gateway.read_text(encoding="utf-8") == before

    async def test_more_admin_tools_than_a_page_can_show_is_refused_untouched(
        self, gateway: pathlib.Path
    ) -> None:
        """The tools are NAMED on the page, so the list is bounded like every
        other collapsed grant.

        Truncating is the wrong alternative: the approval binds to the digest of
        what was rendered, so a shortened list would take consent for tools the
        person never saw. Past the limit the write is refused and the change is
        made in the file, where a person reads a diff.
        """
        from trentina.tools.config import _MAX_PROPOSAL_ROWS

        at_limit = [f"admin{n}_tool" for n in range(_MAX_PROPOSAL_ROWS)]
        _rewrite(gateway, self._shared_operator(at_limit))

        fits = await self._as_fed(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await self._fed_hash(),
        )
        assert fits["staged"] is True
        assert (
            "admin0_tool"
            in fits["shown_for_approval"]["Does a peer administer this gateway through fed"]
        )

        pending.clear()
        _rewrite(gateway, self._shared_operator([*at_limit, "one_too_many_tool"]))
        before = gateway.read_text(encoding="utf-8")

        over = await self._as_fed(
            "set",
            "profiles.fed.federation.peers.beta",
            {"public_key": _SECOND_PUBLIC},
            await self._fed_hash(),
        )

        assert "error" in over, over
        assert "more than an approval page can show" in over["error"]
        assert gateway.read_text(encoding="utf-8") == before

    async def test_more_granted_profiles_than_a_page_can_show_is_refused(
        self, gateway: pathlib.Path
    ) -> None:
        """The other bound on the same page, and the reason it is only a bound.

        One write still cannot promote twenty-five SHARED profiles, although
        6.4.0 allows more than one written operator (#661): the write would
        move the operator profile and hand peers the admin tools, which is two
        decisions, so `TestOneApprovalPerWrite`'s rule refuses it first. Which
        is why this calls `_operator_peer_facts` directly and asserts only the
        refusal — there is no at-limit side to build through the tool.

        It is kept rather than deleted because the bound is what the page falls
        back on: the rule is computed on the loaded candidate, and the page must
        refuse to collapse a list it cannot show rather than grow one.
        """
        from trentina.gateway.config_guard import ConfigWriteError
        from trentina.tools.config import _MAX_PROPOSAL_ROWS, _operator_peer_facts

        _rewrite(gateway, self._shared_operator(["read_part_tool"]))
        after = (get_active_config() or pytest.fail("no active config")).config
        granted = {f"shared{n}": "config_tool" for n in range(_MAX_PROPOSAL_ROWS + 1)}

        with pytest.raises(ConfigWriteError) as refused:
            _operator_peer_facts(granted, after)
        assert "more than an approval page can show" in refused.value.payload["error"]


class TestAProfileWithNoKeyOfItsOwn:
    """6.1.0: a profile judges its own tool descriptions on its own key, so one
    with no `llm_keys` for its provider judges nothing at all — under `block`
    it is served no tool list.

    `_check_judges` has warned about this since RT #1505, and a warning goes to
    the journal. Since #633 the thing writing configs is an agent, which never
    reads one, so the write that leaves a profile in that state says so to the
    caller that made it.
    """

    @staticmethod
    def _with_keyless(provider: str = "gemini") -> dict[str, Any]:
        return {
            "profiles": {
                "op": _OPERATOR,
                "ag": {
                    "auth": {"bearer_token_env": "AG_TOKEN"},
                    "defense": {"provider": provider},
                    "backends": {
                        "memory": {"url": "https://memory.example/mcp", "tools_allow": ["*"]}
                    },
                },
            }
        }

    async def test_the_write_result_names_it(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, self._with_keyless())

        result = await _as_operator(
            "set", "profiles.ag.backends.memory.timeout_seconds", 30, await _hash()
        )

        assert result["applied"] is True
        assert result["no_llm_key"]["profiles"] == ["ag"]
        effect = result["no_llm_key"]["effect"]
        assert "no tools at all" in effect
        # The part an operator most needs: it loses its own admin tools,
        # because internal:// descriptions are judged too.
        assert "config_tool" in effect

    def test_a_profile_holding_its_own_key_is_not_named(self, gateway: pathlib.Path) -> None:
        """Asserted on the predicate rather than through a write: this file's
        `_rewrite` registers an EMPTY provider set, so no profile can hold
        `llm_keys` through the tool here — `llm_keys` may only name a
        configured provider."""
        from trentina.gateway.loader import keyless_profiles

        document = self._with_keyless()
        document["profiles"]["ag"]["llm_keys"] = {"gemini": {"api_key": "ag-key"}}
        document["llm_providers"] = {
            "gemini": {
                "enabled": True,
                "upstream": "https://generativelanguage.googleapis.com",
                "api_key_env": "OP_TOKEN",
            }
        }
        gateway.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")

        assert keyless_profiles(load_profiles(gateway).profiles) == []

    async def test_ollama_needs_no_key(self, gateway: pathlib.Path) -> None:
        """The one keyless provider, and the reason this is not a load error:
        a config can be legitimately keyless."""
        _rewrite(gateway, self._with_keyless(provider="ollama"))

        result = await _as_operator(
            "set", "profiles.ag.backends.memory.timeout_seconds", 30, await _hash()
        )

        assert result["applied"] is True
        assert "no_llm_key" not in result

    async def test_the_file_still_loads(self, gateway: pathlib.Path) -> None:
        """Deliberately a warning, not a refusal. Such a profile was already
        non-functional under block — every response reported l3_unavailable —
        so refusing the file surfaces an existing breakage rather than
        preventing a new one, and a config that never set llm_keys should learn
        why before it stops loading."""
        _rewrite(gateway, self._with_keyless())

        config = load_profiles(gateway)

        assert "ag" in config.profiles


class TestAllowingACredentialOut:
    """`credentials_allowed` turns the argument credential guard off for a kind
    on a tool (#862), so adding one waits for a person and taking one away
    does not (#883)."""

    def _with_allowance(self, allowance: Any) -> dict[str, Any]:
        backend: dict[str, Any] = {"url": "internal://web", "tools_allow": ["fetch_tool"]}
        if allowance is not None:
            backend["credentials_allowed"] = allowance
        return {
            "profiles": {
                "op": _OPERATOR,
                "ag": {
                    "auth": {"bearer_token_env": "AG_TOKEN"},
                    "backends": {"web": backend},
                    "defense": {"enforcement": "block"},
                },
            }
        }

    async def test_adding_a_kind_is_staged(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, self._with_allowance({"fetch_tool": ["jwt"]}))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set",
            "profiles.ag.backends.web.credentials_allowed.fetch_tool",
            ["jwt", "github_token"],
            await _hash(),
        )

        assert result["staged"] is True
        assert result["awaiting"] == "credential allowance"
        shown = result["shown_for_approval"]
        assert shown["credentials_allowed:ag.web.fetch_tool"] == (
            "github_token may leave in the arguments of fetch_tool"
            ", sent to internal://web (transport mcp, carrier from the url)"
        )
        assert gateway.read_text(encoding="utf-8") == before

    async def test_star_is_staged_as_any_credential(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, self._with_allowance(None))

        result = await _as_operator(
            "set", "profiles.ag.backends.web.credentials_allowed", ["*"], await _hash()
        )

        assert result["awaiting"] == "credential allowance"
        assert result["shown_for_approval"]["credentials_allowed:ag.web.*"] == (
            "any credential may leave in the arguments of every tool"
            ", sent to internal://web (transport mcp, carrier from the url)"
        )

    async def test_approving_it_persists_it(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, self._with_allowance(None))
        await _as_operator(
            "set", "profiles.ag.backends.web.credentials_allowed", ["jwt"], await _hash()
        )

        shown = pending.outstanding()[pending.Kind.CREDENTIAL_ALLOWANCE]
        await pending.approve(pending.Kind.CREDENTIAL_ALLOWANCE, pending.digest_of(shown))

        active = get_active_config() or pytest.fail("gone")
        assert active.config.profiles["ag"].backends["web"].credentials_allowed == {"*": ["jwt"]}

    async def test_removing_a_kind_applies_at_once(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, self._with_allowance({"fetch_tool": ["jwt", "github_token"]}))

        result = await _as_operator(
            "set",
            "profiles.ag.backends.web.credentials_allowed.fetch_tool",
            ["jwt"],
            await _hash(),
        )

        assert result["applied"] is True
        assert pending.outstanding() == {}

    async def test_narrowing_star_to_named_kinds_applies_at_once(
        self, gateway: pathlib.Path
    ) -> None:
        _rewrite(gateway, self._with_allowance(["*"]))

        result = await _as_operator(
            "set", "profiles.ag.backends.web.credentials_allowed", ["jwt"], await _hash()
        )

        assert result["applied"] is True

    async def test_a_tool_entry_under_a_backend_wide_kind_applies_at_once(
        self, gateway: pathlib.Path
    ) -> None:
        _rewrite(gateway, self._with_allowance({"*": ["jwt"]}))

        result = await _as_operator(
            "set",
            "profiles.ag.backends.web.credentials_allowed.fetch_tool",
            ["jwt"],
            await _hash(),
        )

        assert result["applied"] is True

    async def test_with_no_approver_a_widening_is_refused(
        self, gateway: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("TRENTINA_APPROVAL_PASSWORD_HASH", raising=False)
        _rewrite(gateway, self._with_allowance(None))
        before = gateway.read_text(encoding="utf-8")

        result = await _as_operator(
            "set", "profiles.ag.backends.web.credentials_allowed", ["jwt"], await _hash()
        )

        assert "no approval password" in result["error"]
        assert gateway.read_text(encoding="utf-8") == before
        assert pending.outstanding() == {}

    async def test_with_no_approver_a_narrowing_still_applies(
        self, gateway: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("TRENTINA_APPROVAL_PASSWORD_HASH", raising=False)
        _rewrite(gateway, self._with_allowance(["jwt", "github_token"]))

        result = await _as_operator(
            "set", "profiles.ag.backends.web.credentials_allowed", ["jwt"], await _hash()
        )

        assert result["applied"] is True


_PIN = {
    "public_key": _ED25519_PUBLIC,
    "perimeter_stamp": "v7:guard@abc:0.7",
    "judge": "openrouter/m/pack-1",
}

_PEERGW = {"url": "https://peergw.example/gateway/fed/mcp", "federated": {"trust_verdict": _PIN}}


def _inheriting(ag: dict[str, Any]) -> dict[str, Any]:
    """A file with a pinned base, a plain one, and ``ag`` as given."""
    return {
        "profile_bases": {
            "pinned": {"backends": {"peergw": _PEERGW}},
            "plain": {"defense": {"enforcement": "block"}},
        },
        "profiles": {
            "op": _OPERATOR,
            "ag": {
                "auth": {"bearer_token_env": "AG_TOKEN"},
                "backends": {"web": {"url": "internal://web", "tools_allow": ["fetch_tool"]}},
                "defense": {"enforcement": "block"},
                **ag,
            },
        },
    }


class TestTrustThroughInheritance:
    """Second-seat finding on a2248: a pin reached through ``extends:`` was
    applied unseen, because the pins were compared only when the write itself
    carried ``trust_verdict``. None of these writes does."""

    async def _staged(self, gateway: pathlib.Path, *write: Any) -> None:
        before = gateway.read_text(encoding="utf-8")
        result = await _as_operator(*write, await _hash())
        assert result.get("staged") is True, result
        assert result["awaiting"] == "federation trust"
        assert result["shown_for_approval"]["Backend to trust"] == "ag.peergw"
        assert gateway.read_text(encoding="utf-8") == before

    async def test_extending_a_pinned_base_is_staged(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, _inheriting({}))
        await self._staged(gateway, "set", "profiles.ag.extends", "pinned")

    async def test_chaining_a_base_onto_a_pinned_one_is_staged(self, gateway: pathlib.Path) -> None:
        _rewrite(gateway, _inheriting({"extends": "plain"}))
        await self._staged(gateway, "set", "profile_bases.plain.extends", "pinned")

    async def test_unsetting_a_backend_that_shadowed_a_pin_is_staged(
        self, gateway: pathlib.Path
    ) -> None:
        shadow = {"url": _PEERGW["url"], "federated": {}}
        _rewrite(
            gateway,
            _inheriting({"extends": "pinned", "backends": {"peergw": shadow}}),
        )
        await self._staged(gateway, "unset", "profiles.ag.backends.peergw", None)

    async def test_dropping_an_inherited_pin_applies_at_once(self, gateway: pathlib.Path) -> None:
        """Narrowing: this gateway goes back to scanning the peer itself."""
        _rewrite(gateway, _inheriting({"extends": "pinned"}))
        result = await _as_operator("unset", "profiles.ag.extends", None, await _hash())
        assert result.get("staged") is not True, result
        assert (
            "extends" not in yaml.safe_load(gateway.read_text(encoding="utf-8"))["profiles"]["ag"]
        )
