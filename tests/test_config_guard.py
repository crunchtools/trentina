"""config_guard (#633): the two writes that are not the operator's to make freely.

The operator is root on the gateway and these are not a privilege boundary —
there is none, by design. They exist because the operator is an LLM: moving who
administers the gateway, and accepting another gateway's security verdict, are
both easy to slip into a plausible-looking request and expensive to discover
later.
"""

from __future__ import annotations

import pytest
import yaml

from trentina.gateway.config_guard import (
    REDACTED,
    ConfigWriteError,
    check_write_request,
    echoes_redaction,
    egress_grants,
    equivalent,
    mask_inline_secrets,
    operator_profile,
    service_identity,
    trust_stays_human,
    widened,
)
from trentina.gateway.loader import GatewayConfig
from trentina.gateway.profile import Profile


def _profile(**overrides: object) -> Profile:
    body: dict[str, object] = {
        "name": "op",
        "role": "operator",
        "auth": {"bearer_token_env": "OP_TOKEN"},
        "backends": {},
    }
    body.update(overrides)
    return Profile.model_validate(body)


class TestServiceIdentity:
    """Which operator the gateway binds and reports as ITSELF (#661).

    The RESOLVED name, not the raw setting, because two different writes move
    it: naming a different profile, and promoting or demoting an operator while
    the setting is absent.
    """

    @staticmethod
    def _config(profiles: dict[str, Profile], named: str | None = None) -> GatewayConfig:
        return GatewayConfig(profiles=profiles, service_identity=named)

    def test_one_operator_needs_no_setting(self) -> None:
        assert service_identity(self._config({"op": _profile()})) == "op"

    def test_the_setting_decides_between_two(self) -> None:
        two = {"op": _profile(), "op2": _profile(name="op2")}
        assert service_identity(self._config(two, "op2")) == "op2"
        assert service_identity(self._config(two, "op")) == "op"

    def test_no_operator_at_all_resolves_to_nothing(self) -> None:
        agent = Profile.model_validate(
            {"name": "ag", "auth": {"bearer_token_env": "A"}, "backends": {}}
        )
        assert service_identity(self._config({"ag": agent})) is None

    def test_demoting_the_named_one_moves_it_without_the_setting_in_the_write(self) -> None:
        """The reason this compares the resolved name. `op` is named and loses
        the role; nothing wrote `service_identity`, and the identity moved."""
        before = {"op": _profile(), "op2": _profile(name="op2")}
        after = {"op": _profile(role="agent"), "op2": _profile(name="op2")}

        assert service_identity(self._config(before, "op")) == "op"
        assert service_identity(self._config(after, "op")) == "op2"


class TestOperatorProfile:
    def test_only_the_operator_is_in_it(self) -> None:
        agent = Profile.model_validate(
            {"name": "ag", "auth": {"bearer_token_env": "A"}, "backends": {}}
        )
        profile = operator_profile({"op": _profile(), "ag": agent})
        assert list(profile) == ["op"]

    def test_promoting_a_profile_changes_it(self) -> None:
        """The write that matters: a second root."""
        agent = Profile.model_validate(
            {"name": "ag", "auth": {"bearer_token_env": "A"}, "backends": {}}
        )
        before = operator_profile({"op": _profile(), "ag": agent})
        after = operator_profile(
            {"op": _profile(), "ag": agent.model_copy(update={"role": "operator"})}
        )
        assert before != after

    def test_removing_the_operator_changes_it(self) -> None:
        before = operator_profile({"op": _profile()})
        assert before != operator_profile({})

    def test_changing_the_operators_auth_changes_it(self) -> None:
        before = operator_profile({"op": _profile()})
        after = operator_profile({"op": _profile(auth={"bearer_token_env": "SOMEONE_ELSES"})})
        assert before != after

    def test_widening_the_operators_source_networks_changes_it(self) -> None:
        """The peer address picks the profile on those paths (#330), so this is
        a way to make another caller the operator without touching `role`."""
        narrow = _profile(
            client_egress={"hosts": ["example.com"], "source_networks": ["10.0.0.1/32"]}
        )
        wide = _profile(client_egress={"hosts": ["example.com"], "source_networks": ["10.0.0.0/8"]})
        assert operator_profile({"op": narrow}) != operator_profile({"op": wide})

    def test_changing_the_operators_oauth_changes_it(self) -> None:
        """`allowed_emails` is the profile for a web client that cannot hold a
        static bearer."""
        before = operator_profile({"op": _profile()})
        after = operator_profile(
            {
                "op": _profile(
                    oauth={"enabled": True, "allowed_emails": ["someone-else@example.com"]}
                )
            }
        )
        assert before != after

    def test_widening_the_operators_matrix_networks_changes_it(self) -> None:
        narrow = _profile(matrix_ingress={"source_networks": ["10.0.0.1/32"]})
        wide = _profile(matrix_ingress={"source_networks": ["10.0.0.0/8"]})
        assert operator_profile({"op": narrow}) != operator_profile({"op": wide})

    def test_an_unrelated_edit_leaves_it_alone(self) -> None:
        """Otherwise every ordinary write would be refused as a profile change."""
        before = operator_profile({"op": _profile()})
        after = operator_profile(
            {"op": _profile(backends={"web": {"url": "internal://web", "tools_allow": ["*"]}})}
        )
        assert before == after


class TestTrustStaysHuman:
    """`trust_verdict` makes this gateway serve another gateway's response
    without running its own layers, so the constitution's Human Approval rule
    lets an operator PROPOSE it and not apply it.

    This predicate answers "does this write need a person" — it is the caller,
    `tools/config._needs_approval`, that turns a False into a staged action.
    Before #637 the same False was a flat refusal."""

    @pytest.mark.parametrize(
        ("keys", "value"),
        [
            (("profiles", "a", "backends", "b", "federated", "trust_verdict"), {"x": 1}),
            (("profiles", "a", "backends", "b", "federated"), {"trust_verdict": {"x": 1}}),
            (("profiles", "a", "backends", "b"), {"federated": {"trust_verdict": {"x": 1}}}),
            (("profiles", "a"), {"backends": {"b": {"federated": {"trust_verdict": {}}}}}),
            (("profiles",), {"a": {"backends": {"b": {"federated": {"trust_verdict": {}}}}}}),
        ],
    )
    def test_setting_trust_is_refused_however_it_is_spelled(
        self, keys: tuple[str, ...], value: object
    ) -> None:
        assert not trust_stays_human("set", keys, value)

    def test_removing_trust_is_allowed_because_it_fails_closed(self) -> None:
        """Dropping it only makes this gateway scan more."""
        assert trust_stays_human(
            "unset", ("profiles", "a", "backends", "b", "federated", "trust_verdict"), None
        )
        assert trust_stays_human("unset", ("profiles", "a", "backends", "b"), None)

    def test_the_rest_of_federation_is_the_operators(self) -> None:
        """Minting keys, declaring the edge and naming peers are all the
        operator's. `peers` decides who may AUTHENTICATE — an access grant like
        any other, not a decision to believe someone's scan. Refusing it would
        make a federation ingress impossible to create through the API, because
        `federation.peers` is what authenticates one."""
        assert trust_stays_human(
            "set",
            ("profiles", "up", "federation"),
            {"peers": {"mypeer": {"public_key": "..."}}, "secondary_key_name": "sign"},
        )
        assert trust_stays_human(
            "set",
            ("profiles", "down", "backends", "peergw", "federated"),
            {"primary_key_name": "k"},
        )

    def test_an_ordinary_write_is_untouched(self) -> None:
        assert trust_stays_human("set", ("profiles", "a", "defense", "enforcement"), "block")


class TestMasking:
    def test_an_inline_api_key_is_redacted(self) -> None:
        text = (
            "profiles:\n  a:\n    llm_keys:\n      openrouter:\n"
            "        api_key: sk-the-real-secret\n"
        )
        masked = mask_inline_secrets(text)
        assert "sk-the-real-secret" not in masked
        assert REDACTED in masked

    def test_an_env_reference_is_left_alone(self) -> None:
        """A name is not a secret, and blanking it would make the file unreadable
        for the operator who has to maintain it."""
        text = "profiles:\n  a:\n    llm_keys:\n      openrouter:\n        api_key_env: OR_KEY\n"
        assert mask_inline_secrets(text) == text

    def test_a_file_with_no_inline_secret_is_returned_byte_for_byte(self) -> None:
        """No round trip at all when there is nothing to hide, so `get` hands
        back exactly what is on disk."""
        text = "# a comment\nprofiles:\n  a:\n    defense:\n      enforcement: block\n"
        assert mask_inline_secrets(text) is text

    def test_masking_keeps_the_rest_of_the_file(self) -> None:
        text = (
            "# keep me\nprofiles:\n  a:\n    llm_keys:\n      openrouter:\n"
            "        api_key: sk-secret\n    defense:\n      enforcement: block\n"
        )
        masked = mask_inline_secrets(text)
        assert "# keep me" in masked
        assert "enforcement: block" in masked


class TestWriteRequest:
    def test_a_well_formed_write_passes(self) -> None:
        check_write_request("set", ("profiles", "a"), "abc", "abc")

    def test_an_unknown_action_names_the_four(self) -> None:
        with pytest.raises(ConfigWriteError) as refused:
            check_write_request("delete", ("profiles", "a"), "abc", "abc")
        assert "get, set, unset or normalize" in refused.value.payload["error"]

    def test_a_write_needs_a_path(self) -> None:
        with pytest.raises(ConfigWriteError, match="need a path"):
            check_write_request("set", (), "abc", "abc")

    def test_a_write_needs_a_hash(self) -> None:
        """Required, not optional: without it a tool write composed against one
        version of the file lands on another, which is exactly what the file
        being the source of truth is supposed to prevent."""
        with pytest.raises(ConfigWriteError, match="expect_hash"):
            check_write_request("set", ("profiles", "a"), None, "abc")

    def test_a_stale_hash_is_refused_and_the_current_one_is_offered(self) -> None:
        with pytest.raises(ConfigWriteError) as refused:
            check_write_request("set", ("profiles", "a"), "old", "new")
        assert refused.value.payload["hash"] == "new"


class TestRedactionEcho:
    """`get` masks the one inline credential field, so read-change-write would
    otherwise store the placeholder as a real key."""

    def test_the_placeholder_as_a_value_is_caught(self) -> None:
        assert echoes_redaction(REDACTED)

    def test_the_placeholder_nested_in_a_write_is_caught(self) -> None:
        assert echoes_redaction({"llm_keys": {"openrouter": {"api_key": REDACTED}}})
        assert echoes_redaction(["a", REDACTED])

    def test_an_ordinary_value_passes(self) -> None:
        assert not echoes_redaction({"url": "https://example.com", "tools_allow": ["*"]})
        assert not echoes_redaction("sk-a-real-looking-key")


class TestEquivalent:
    """The gate on the one write whose bytes are meant to change."""

    def test_the_same_text_is_equivalent(self) -> None:
        text = "a: 1  # note\nb:\n  - x\n"
        assert equivalent(text, text) is True

    def test_reformatting_without_changing_meaning_passes(self) -> None:
        before = "a: 1\nb:\n    - x\n    - y\n"
        after = "a: 1\nb:\n  - x\n  - y\n"
        assert equivalent(before, after) is True

    def test_a_changed_value_is_refused(self) -> None:
        assert equivalent("a: 1\n", "a: 2\n") is False

    def test_a_dropped_key_is_refused(self) -> None:
        assert equivalent("a: 1\nb: 2\n", "a: 1\n") is False

    def test_a_reordered_sequence_is_refused(self) -> None:
        """Mapping order is presentation; sequence order is meaning."""
        assert equivalent("a:\n  - x\n  - y\n", "a:\n  - y\n  - x\n") is False

    def test_a_lost_comment_is_refused_even_though_the_meaning_holds(self) -> None:
        """The check safe_load alone cannot make: it discards every comment, so
        a dump that threw the documentation away would satisfy it completely."""
        before = "# why this file exists\na: 1\n"
        after = "a: 1\n"
        assert yaml.safe_load(before) == yaml.safe_load(after)
        assert equivalent(before, after) is False

    def test_a_lost_inline_comment_is_refused(self) -> None:
        assert equivalent("a: 1  # from the unit file\n", "a: 1\n") is False

    def test_a_comment_that_only_moved_is_allowed(self) -> None:
        """A comment travels with the line it is attached to, so position is
        not compared — only that every comment is still there."""
        before = "a: 1\n# about b\nb: 2\n"
        after = "# about b\nb: 2\na: 1\n"
        assert equivalent(before, after) is True

    def test_a_hash_inside_a_quoted_value_does_not_confuse_it(self) -> None:
        text = 'a: "not # a comment"\n'
        assert equivalent(text, text) is True


PIN_A = "SHA256:" + "A" * 43
PIN_B = "SHA256:" + "B" * 43


class TestSshEgressGrants:
    """#1000: an SSH service is a grant, and each host key pin is one of its own."""

    @staticmethod
    def _grants(*ssh: dict[str, object], hosts: tuple[str, ...] = ()) -> dict[str, str]:
        block = {"source_networks": ["10.0.0.1/32"], "hosts": list(hosts), "ssh": list(ssh)}
        return egress_grants({"op": _profile(client_egress=block)}, {}, {})

    def test_an_unpinned_service_is_granted_for_any_host_key(self) -> None:
        assert self._grants({"host": "git.example.com"}) == {
            "client_egress:op.ssh.git.example.com:22": (
                "git.example.com:22 over SSH, tunnelled and unread, any host key"
            )
        }

    def test_each_pin_is_a_grant_of_its_own(self) -> None:
        grants = self._grants(
            {"host": "git.example.com", "port": 2222, "host_keys": [PIN_A, PIN_B]}
        )
        where = "client_egress:op.ssh.git.example.com:2222"
        assert grants == {
            where: "git.example.com:2222 over SSH, tunnelled and unread, host key pinned",
            f"{where}.host_key.{PIN_A}": f"git.example.com:2222 host key {PIN_A}",
            f"{where}.host_key.{PIN_B}": f"git.example.com:2222 host key {PIN_B}",
        }

    def test_tls_hosts_and_ssh_services_sit_side_by_side(self) -> None:
        grants = self._grants({"host": "git.example.com"}, hosts=("api.example.com",))
        assert (
            grants["client_egress:op.api.example.com"]
            == "api.example.com:443, tunnelled and unread"
        )
        assert "client_egress:op.ssh.git.example.com:22" in grants

    def test_a_new_service_is_widened(self) -> None:
        before = self._grants({"host": "git.example.com"})
        after = self._grants({"host": "git.example.com"}, {"host": "git.example.com", "port": 2222})
        assert list(widened(before, after)) == ["client_egress:op.ssh.git.example.com:2222"]

    def test_adding_a_pin_is_widened(self) -> None:
        before = self._grants({"host": "git.example.com", "host_keys": [PIN_A]})
        after = self._grants({"host": "git.example.com", "host_keys": [PIN_A, PIN_B]})
        assert list(widened(before, after)) == [
            f"client_egress:op.ssh.git.example.com:22.host_key.{PIN_B}"
        ]

    def test_removing_one_of_two_pins_is_not(self) -> None:
        before = self._grants({"host": "git.example.com", "host_keys": [PIN_A, PIN_B]})
        after = self._grants({"host": "git.example.com", "host_keys": [PIN_A]})
        assert widened(before, after) == {}

    def test_removing_the_last_pin_is(self) -> None:
        """The destination goes from one server to any server, so its own value changes."""
        before = self._grants({"host": "git.example.com", "host_keys": [PIN_A]})
        after = self._grants({"host": "git.example.com"})
        assert list(widened(before, after)) == ["client_egress:op.ssh.git.example.com:22"]

    def test_replacing_a_pin_is_widened(self) -> None:
        before = self._grants({"host": "git.example.com", "host_keys": [PIN_A]})
        after = self._grants({"host": "git.example.com", "host_keys": [PIN_B]})
        assert list(widened(before, after)) == [
            f"client_egress:op.ssh.git.example.com:22.host_key.{PIN_B}"
        ]

    def test_withdrawing_a_service_is_not(self) -> None:
        before = self._grants({"host": "git.example.com", "host_keys": [PIN_A]})
        assert widened(before, {}) == {}
