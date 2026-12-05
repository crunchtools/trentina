"""Reading and writing the gateway's own configuration (#633): operator only.

``docs/operator.md`` describes an Operator agent's loop as "it edits
profiles.yaml, applies the edit with reload_profiles, and reads back what
applied and what needs a restart. None of this needs a shell." Until now the
first clause was not true: nothing in Trentina could edit the file, so the only
way an operator agent did it was with a shell it was not supposed to need.

The file stays the source of truth. It is not a view over a database and it is
not generated: a human maintains it, reviews it in a diff and keeps it in git,
and a hand edit still wins. ``expect_hash`` is what keeps the two writers
honest.

The order below is the point of the module. The candidate is validated by
LOADING it — from a real file, through ``loader.load_profiles``, the one schema
authority — before anything replaces anything, so a refusal has touched
nothing. The previous text is kept before the replace, so even a crash between
the two leaves it recoverable. And the reload is the existing
``reload_profiles``, not a second applier, so there stays one path by which a
profile change reaches the running gateway.

The rules live in ``gateway/config_guard.py``; this module is the sequence.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import yaml

from ..gateway import (
    approver,
    config_guard,
    config_patch,
    config_store,
    federation_link,
    pending,
)
from ..gateway.audit import _audit
from ..gateway.config_guard import ConfigWriteError
from ..gateway.errors import ProfileConfigError, ScopeError
from ..gateway.llm_proxy import validate_profile_llm_keys
from ..gateway.loader import get_active_config, keyless_profiles, load_profiles
from ..gateway.scope import require_caller, require_operator
from ..gateway.service import service_context, service_profile
from ..logsafe import exc_kind, redact_source, scrub
from ..outcomes import Outcome
from ..perimeter_db import perimeter_stamp
from .reload import reload_profiles

if TYPE_CHECKING:
    from ..gateway.loader import ActiveConfig, GatewayConfig
    from ..gateway.profile import Backend

logger = logging.getLogger(__name__)

#: One write at a time. Two writes that each validated against the same text
#: would both satisfy their own ``expect_hash``, and the second would land on a
#: file it never read.
_WRITE_LOCK = asyncio.Lock()

_CANDIDATE_PREFIX = ".profiles-candidate-"


def _live_config() -> tuple[ActiveConfig, Path, str]:
    """The running config, the file behind it, and that file's current text."""
    active = get_active_config()
    if active is None:
        raise ConfigWriteError({"error": "no gateway configuration is loaded"})
    live = Path(active.path)
    try:
        return active, live, live.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("config could not read the live file: %s", exc_kind(exc))
        raise ConfigWriteError({"error": "could not read the configuration"}) from exc


def _read_at(text: str, keys: tuple[str, ...]) -> Any:
    """The value at ``keys``, as plain Python.

    Reading is pyyaml's job and writing is ruamel's (``config_patch``). Reading
    here keeps ruamel's round-trip types — comment-carrying maps, quote-
    preserving strings — out of a tool result that has to serialize to JSON.
    """
    node = yaml.safe_load(text)
    try:
        checked = config_patch.checked_path(keys) if keys else ()
    except config_patch.ConfigPatchError as exc:
        raise ConfigWriteError({"error": str(exc)}) from None
    for key in checked:
        if not isinstance(node, dict) or key not in node:
            raise ConfigWriteError({"error": f"{key!r} is not set"})
        node = node[key]
    return node


def _read(keys: tuple[str, ...]) -> dict[str, Any]:
    """A ``get``: the file's hash, the masked value at ``keys``, and any block
    still written in the spelling before ``proxies:`` (#535).

    The deprecation warning goes to the journal, and the thing that writes this
    file since #633 is an agent that never reads one, so a read says it too.
    """
    active, _, current = _live_config()
    answer: dict[str, Any] = {
        "hash": config_store.config_hash(current),
        "value": _read_at(config_guard.mask_inline_secrets(current), keys),
    }
    if deprecated := active.config.deprecated_keys:
        answer["deprecated_keys"] = {
            "keys": list(deprecated),
            "effect": (
                "still loaded, and removed at the next major: write each under "
                "proxies: (top level for the instances, each profile's proxies: "
                "for its grants), one kind in one spelling"
            ),
        }
    return answer


def _candidate_loads(live: Path, text: str, providers: dict[str, Any]) -> GatewayConfig:
    """Load ``text`` as a configuration, or refuse. Nothing live is touched.

    Written to a real file beside the live one and loaded by path, because that
    is exactly what ``reload_profiles`` does moments later: validating the way
    the applier reads it leaves no gap between "it validated" and "it loaded".
    The staged file is random-named and 0600 from creation, and is removed
    whatever happens.
    """
    fd, staged_name = tempfile.mkstemp(dir=live.parent, prefix=_CANDIDATE_PREFIX, suffix=".yaml")
    staged = Path(staged_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        config = load_profiles(staged)
        validate_profile_llm_keys(providers, config.profiles)
    except ProfileConfigError as exc:
        # Its message names the file it read, which is this temporary one. The
        # operator needs the reason, not our scratch path.
        reason = str(exc).replace(str(staged), str(live))
        raise ConfigWriteError({"error": f"the change does not validate: {reason}"}) from None
    else:
        # The whole config, not just the profiles: the egress grants a person
        # approves live in `egress_upstreams` and `llm_providers`, which are
        # file-level sections rather than per-profile blocks.
        return config
    finally:
        staged.unlink(missing_ok=True)


def _reshaped(current: str, current_hash: str) -> tuple[str, dict[str, int]]:
    """Render a normalization of ``current``, or refuse to.

    The only write that changes bytes nobody asked to change, so it carries its
    own gate rather than the round-trip precondition every other write gets:

    1. The file must NOT already round-trip. On one that does, this would be a
       no-op dressed as a rewrite, and the honest answer is that there is
       nothing to do.
    2. The result must mean the same thing and keep every comment
       (``config_guard.equivalent``). This is the check that makes a deliberate
       reformat reviewable rather than a leap of faith.
    3. The result must round-trip. Without it, normalizing could hand back
       something no better than what it replaced, and the next write would
       refuse for the same reason as before.
    """
    if config_patch.round_trips(current):
        raise ConfigWriteError(
            {
                "error": (
                    "this file already reproduces itself exactly, so there is nothing "
                    "to normalize; set and unset work on it as they are"
                ),
                "hash": current_hash,
            }
        )
    candidate_text, reshaped = config_patch.normalized(current)
    if not config_guard.equivalent(current, candidate_text):
        raise ConfigWriteError(
            {
                "error": (
                    "normalizing this file would change what it says, not just how it "
                    "is written, so nothing was changed. Either a value moved or a "
                    "comment was lost. This needs a person to look at the file"
                ),
                "hash": current_hash,
            }
        )
    if not config_patch.round_trips(candidate_text):
        raise ConfigWriteError(
            {
                "error": (
                    "normalizing this file does not make it reproducible, so nothing "
                    "was changed and a later write would refuse for the same reason. "
                    "This needs a person to look at the file"
                ),
                "hash": current_hash,
            }
        )
    return candidate_text, reshaped


def _fingerprint(pem: str) -> str:
    """A short digest of a public key, for a person to compare by eye.

    The whole PEM on an approval page is a wall of base64 nobody checks; a
    fingerprint is what the other operator can read out loud.
    """
    return f"sha256:{hashlib.sha256(pem.encode('utf-8')).hexdigest()[:16]}"


#: A key absent from one side's profile, told apart from a key that is present
#: and ``None``. ``operator_profile`` emits the same four keys for every profile
#: today, so the two cannot differ — but this loop reads the union of both key
#: sets, which is a promise that they may, and ``dict.get`` alone would show
#: "absent" and "set to nothing" as the same unchanged field.
_MISSING = object()

#: The most one rendered profile field may run to. Every fragment inside it is
#: already held to ``checked_display``'s length, but it is the operator who
#: writes how MANY fragments there are — an OAuth allowlist is a list it
#: controls. Burying the one line that matters under a thousand that do not is
#: a way to get a change approved, so past this the write is refused rather
#: than shown unreadably.
_PROFILE_VALUE_CHARS = 2000


def _shown_value(value: Any) -> str:
    """One config field, as something a person can read off a page.

    Each fragment that came out of the file is checked on its own and the
    punctuation between them is ours. Checking the joined line instead would
    refuse a long but perfectly legitimate value — an OAuth allowlist with a
    dozen addresses — for being longer than one displayable string may be.

    Named for what it does rather than for the first page that needed it: the
    defense table renders through it too, and `_profile_value` read as though profile
    formatting were being applied to something else.
    """
    if value is None:
        return "not set"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(_shown_value(item) for item in value) if value else "empty"
    if isinstance(value, dict):
        shown = [
            f"{pending.checked_display(str(key), what='an operator profile field')}"
            f"={_shown_value(item)}"
            for key, item in sorted(value.items())
            if item is not None
        ]
        return ", ".join(shown) if shown else "nothing set"
    return pending.checked_display(str(value), what="an operator profile value")


def _profile_shown(value: Any, aspect: str) -> str:
    """One side of a changed aspect, or a refusal if it cannot be read."""
    if value is _MISSING:
        return "absent"
    rendered = _shown_value(value)
    if len(rendered) > _PROFILE_VALUE_CHARS:
        raise pending.PendingError(
            f"the operator profile's {aspect} is too long to show for approval; "
            "change it in the file, where a person can read the diff"
        )
    return rendered


def _profile_facts(
    before: dict[str, Any],
    after: dict[str, Any],
    bound_before: str | None = None,
    bound_after: str | None = None,
) -> dict[str, str]:
    """What a person needs to see about a profile change.

    Who holds it is not enough, and saying only that was a real hole.
    ``config_guard.operator_profile`` compares how a caller BECOMES the operator
    as well — ``auth``, ``oauth``, and the source networks that pick the
    profile — so a write can swap the credential that makes someone root
    while the profile's name never moves. Rendered as names alone that reaches a
    person as "josui, then josui": a no-op they have no reason to decline.
    It is also the shape that matters most, because moving the ROLE to a new
    profile is visible and changing the key behind an unchanged name is not.
    QE found it the hard way — told to decline, shown that page, approved.

    Since 6.4.0 more than one profile may hold the role, so there is one more
    thing to see: which of them the gateway binds and reports as itself. That
    row is rendered only when it MOVES — on a gateway with one operator it
    would otherwise say the same name twice, on a page whose whole value is
    that every line on it is worth reading.

    So every aspect that differs is named, with its before and its after,
    across the UNION of both sides. A profile entering the role needs that as
    much as one already in it: "josui, then ops" says the profile moved and
    nothing about how ops becomes root, and an OAuth block admitting an
    address nobody recognises is exactly the payload that line would hide.
    A side not holding the profile at all renders as ``absent``.

    No credential VALUE can arrive here. The secret-bearing fields in
    these models, ``auth.bearer_token``, ``auth.bearer_token_sha256`` and
    ``oauth.client_secret``, are
    declared ``Field(exclude=True)`` and so are absent from the dump
    ``operator_profile`` compares — asserted in ``tests/test_config_tool.py``,
    because a new secret field without that marker would otherwise reach a
    web page.
    """
    facts = {
        "Holds the operator role now": pending.checked_display(
            ", ".join(sorted(before)) or "nobody", what="the current operator profile"
        ),
        "Would hold it after this change": pending.checked_display(
            ", ".join(sorted(after)) or "nobody", what="the proposed operator profile"
        ),
    }
    # Only when it moves. More than one profile may hold the role since 6.4.0,
    # so "who holds it" and "which one the gateway reports as itself" are two
    # answers — but on the common change, where there is one operator and it is
    # both, a second row saying the same name twice is noise on a page whose
    # whole job is that every line on it is worth reading.
    if bound_before != bound_after:
        facts["The gateway reports itself as"] = (
            f"{pending.checked_display(bound_before or 'nobody', what='the bound operator')}, "
            f"then {pending.checked_display(bound_after or 'nobody', what='the bound operator')}"
        )
    for name in sorted(set(before) | set(after)):
        shown = pending.checked_display(name, what="an operator profile name")
        was, now = before.get(name, {}), after.get(name, {})
        for aspect in sorted(set(was) | set(now)):
            had, has = was.get(aspect, _MISSING), now.get(aspect, _MISSING)
            if had == has:
                continue
            facts[f"{shown}.{aspect} now"] = _profile_shown(had, aspect)
            facts[f"{shown}.{aspect} after this change"] = _profile_shown(has, aspect)
    facts["What this means"] = "Whoever holds the role is root on this gateway."
    return facts


#: The row that says whether the scanner and judge above were checked at the
#: link (#640). A fact like the rest, so it is inside the digest a person's
#: approval binds to: a verified proposal cannot be swapped for a supplied one.
LEARNED_FACT = "How the scanner and judge were learned"

#: What that row says when nothing checked them: every ``config_tool`` write,
#: and ``federation_trust`` when the peer did not attest.
AS_SUPPLIED = "As supplied by the operator agent. Not checked against the peer."


def _trust_facts(where: str, pin: dict[str, str]) -> dict[str, str]:
    """What a person needs to see about a trust pin.

    The stamp and the judge are the PEER's own strings, so they are held to a
    displayable shape before they reach a page where someone is deciding
    whether to believe that peer.
    """
    return {
        "Backend to trust": pending.checked_display(where, what="the backend name"),
        "Its key": _fingerprint(pin["public_key"]),
        "Its scanner": pending.checked_display(
            pin["perimeter_stamp"], what="the peer's perimeter stamp"
        ),
        "Its judge": pending.checked_display(pin["judge"], what="the peer's judge"),
        LEARNED_FACT: AS_SUPPLIED,
        "This gateway scans under": perimeter_stamp(),
        "What this means": (
            "Responses from this backend will be served WITHOUT this gateway running "
            "its own three layers over them. It does not pin the peer's own defense "
            "settings - only the scanner and judge above."
        ),
    }


#: The most rows one grant or downgrade proposal may render. Each is already
#: held to ``checked_display``'s length, but it is the operator that decides HOW
#: MANY there are: a write adding one host nobody recognises among forty
#: familiar ones is a way to get it approved. Past this the write is refused and
#: the operator is told to make it in the file, where a person reads a diff.
_MAX_PROPOSAL_ROWS = 24


def _too_many(what: str, rows: int) -> ConfigWriteError:
    return ConfigWriteError(
        {
            "error": (
                f"this write would need a person to approve {rows} {what} at once, which "
                f"is more than an approval page can show readably (the limit is "
                f"{_MAX_PROPOSAL_ROWS}), so nothing was changed. Make a change this large "
                "in the file, where a person can read it as a diff, or propose it in "
                "smaller writes"
            )
        }
    )


def _granted_facts(rendered: dict[str, str], *, naming: str, meaning: str) -> dict[str, str]:
    """One proposal's table: a checked row per grant, then what it means.

    Shared by the peer page and the egress page because they ask the same shape
    of question — here is a set of things being granted, each named and each
    with one value a person can check. ``rendered`` already holds the display
    value, because the two sides render differently: a peer's key becomes a
    fingerprint, an egress destination is the operator's own text and is
    checked. Written once after Gourmand caught the second copy.
    """
    facts = {
        pending.checked_display(where, what=naming): value
        for where, value in sorted(rendered.items())
    }
    facts["What this means"] = meaning
    return facts


def _operator_peer_facts(granted: dict[str, str], after: GatewayConfig) -> dict[str, str]:
    """What a person needs to see before a peer becomes an operator here.

    The tools are named rather than counted, because "7 admin tools" is not a
    thing anybody can consent to and `config_tool` is not the same decision as
    `quarantine_stats`. They are this gateway's own tool names, not a peer's
    text, so they need no fingerprinting — but they go through
    ``checked_display`` anyway, since the profile NAME beside them comes from
    the file and the row is rendered as one.

    The "What this means" row carries the three consequences
    ``docs/federation.md`` records, because the page is where the decision is
    actually made and a person reading it should not have to have read the docs.
    """
    if len(granted) > _MAX_PROPOSAL_ROWS:
        raise _too_many("federation operator grants", len(granted))
    facts = _granted_facts(
        {
            where: pending.checked_display(tools, what="an internal tool list")
            for where, tools in granted.items()
        },
        naming="a shared profile name",
        meaning=(
            "Every peer on that profile's federation link becomes an OPERATOR of "
            "this gateway and may call the tools listed above. Three things follow. "
            "The peer's signing key is now its admin credential too, so revoking "
            "admin means breaking the link. Admin responses cross on the trust pin "
            "if the peer has one, meaning this gateway judged them and the peer "
            "does not. And the role is transitive: a peer that shares a profile "
            "consuming this link passes it on."
        ),
    )
    for shared_name in sorted(granted):
        facts.update(_shared_profile_facts(shared_name, after))
    return facts


def _peer_facts(added: dict[str, str], after: GatewayConfig) -> dict[str, str]:
    """What a person needs to see about peers being admitted to a shared profile.

    One proposal for the whole write rather than one per peer, unlike a trust
    pin: a peer list is a list an operator legitimately writes in one go, and
    each entry is the same question asked of a different key. A pin is not —
    each is its own belief about its own scanner and judge.

    The key is shown as a fingerprint, which is the thing the operator at the
    other end can read down a phone. The whole PEM is a wall of base64 nobody
    checks by eye.

    Beside the keys, what the link actually hands over: which of the profile's
    backends cross, and which of those run on the profile's own sign-in. A derived
    ingress spends the PROFILE's OAuth grants, so admitting a peer to a profile that
    holds one means that peer's calls go out as the account a person authorized
    here. That is the consent this page exists to take, and a page showing only
    key fingerprints would not have asked for it.

    Stated from the configuration rather than from the grant store: "this
    backend runs on your sign-in" is true of the link whether or not a grant
    happens to exist at the moment someone reads the page, and reading the
    store here would make the description a race.
    """
    if len(added) > _MAX_PROPOSAL_ROWS:
        raise _too_many("federation peers", len(added))
    facts = _granted_facts(
        {where: _fingerprint(key) for where, key in added.items()},
        naming="a federation peer name",
        meaning=(
            "Each key above may authenticate to that profile's federation ingress as "
            "that peer, and reach whatever that profile's backends reach. It does NOT "
            "let the peer's own scan be believed in place of this gateway's - that "
            "is a separate approval."
        ),
    )
    shared = {where.partition(".")[0] for where in added}
    for shared_name in sorted(shared):
        facts.update(_shared_profile_facts(shared_name, after))
    return facts


def _rendered_destinations(offered: dict[str, Backend]) -> list[str]:
    """Each offered backend as ``<name> -> <scheme>://<authority><path>``.

    Named WITH its destination because an approval is bound to the facts shown
    (``pending.digest_of``) and covers nothing absent from them: two candidates
    differing only in where a backend points would otherwise render the same
    string and share a digest.

    Secret-bearing parts of the URL never render. Userinfo, query and fragment
    are replaced by one fingerprint of the whole URL, which still moves when
    they move. ``scrub`` puts an env reference back where the loader
    substituted a held secret into the path (#268), so a person sees which
    variable is in it and ``/admin`` still differs from ``/mcp``.
    """
    rendered = []
    for name in sorted(offered):
        url = offered[name].url
        split = urlsplit(url)
        source = offered[name].url_source
        if source is not None:
            # The whole URL is the credential (a2392): its origin and where it
            # comes from, and a fingerprint that moves when the value does.
            field, var = source
            where = f"{split.scheme}://{split.netloc} ({field} {var}, {redact_source(url)})"
            shown = pending.checked_display(where, what="a backend destination")
            rendered.append(f"{name} -> {shown}")
            continue
        host = split.hostname or "?"
        # `hostname` strips an IPv6 literal's brackets, and `port` can be 0.
        # Without both of these, two different destinations render the same
        # string — and a rendering that collides is a digest that collides.
        if ":" in host:
            host = f"[{host}]"
        authority = f"{host}:{split.port}" if split.port is not None else host
        where = f"{split.scheme}://{authority}{split.path}"
        # `urlsplit` reports a missing query or fragment as "" and missing
        # userinfo as None, so the two halves of this cannot be tested the
        # same way: `https://:secret@host/mcp` has `username == ""`, which is
        # falsy, and a password that would then never be fingerprinted.
        userinfo = split.username is not None or split.password is not None
        if split.query or split.fragment or userinfo:
            where = f"{where} ({redact_source(url)})"
        shown = scrub(where)
        rendered.append(f"{name} -> {pending.checked_display(shown, what='a backend destination')}")
    return rendered


def _shared_profile_facts(name: str, after: GatewayConfig) -> dict[str, str]:
    """What crosses the link for one profile: its backends, where they point, and
    its sign-ins.

    Both rows are always present, "none" included. A missing row reads as "the
    page did not mention it", which is exactly the ambiguity a person deciding
    this should not have to resolve.

    Each backend is named WITH its destination, because a person's approval is
    bound to the facts they were shown (``pending.digest_of``) and so covers
    nothing that is not in them. Backend names alone meant two candidates that
    shared a name list were the same proposal to that digest, and an operator
    is root over its own ``url`` fields — so "share era and wiki with this
    peer" could be agreed while ``wiki`` pointed somewhere the person never
    read. It is not a privilege the peer gains (it reaches a strict subset of
    what the profile's own agent does, and the agent could call a repointed
    backend itself) but it is consent given against an incomplete description,
    which is the one thing this page exists not to do.

    Scheme, host, port and path, because each of them changes where a call
    goes: the same host at ``/admin`` instead of ``/mcp``, or over ``http``
    instead of ``https``, is a different destination and has to read as one.
    What is NOT printed is a ``netloc``'s userinfo and a query, either of which
    can carry a credential — those are fingerprinted instead, so the digest
    still covers them even though the page does not show them.

    The path is ``logsafe.scrub``bed, and that is not belt-and-braces. These
    are the LOADED profiles, and ``loader._expand_backend_url`` substitutes
    ``${VAR}`` into a backend's path and query on purpose (#268): a
    token-in-URL backend keeps its credential in the environment rather than
    in ``profiles.yaml``, so by the time it reaches here the path holds the
    token's VALUE. The loader read it through ``read_secret_env``, which holds
    it, so ``scrub`` puts the reference back — ``/mcp/[REDACTED:WIKI_TOKEN]``.
    The person sees which variable is in the path, ``/admin`` still differs
    from ``/mcp``, and the digest still moves when the path moves.
    """
    profile = after.profiles[name]
    offered = federation_link.offerable_backends(profile)
    signed_in = sorted(name for name, backend in offered.items() if backend.auth is not None)
    label = pending.checked_display(name, what="a profile name")
    destinations = _rendered_destinations(offered)
    # Whether the peer becomes an OPERATOR here, on every page showing this
    # profile. Admitting a peer to an already-operator profile leaves the tool
    # list unchanged, so the operator proposal does not fire and this page is
    # the only one a person reads. Not a second proposal: a write needing two
    # approvals is refused, and this write is legitimate. Tool names come from
    # the file and are checked; the sentence around them is ours.
    admin = sorted(
        {
            pending.checked_display(tool, what="an internal tool name")
            for backend in profile.backends.values()
            if backend.is_internal
            for tool in backend.tools_allow
        }
    )
    # Bounded like every other collapsed grant on these pages. A list longer
    # than a page can show readably is not a list anybody consents to, and the
    # alternative -- truncating it -- would take consent for tools the person
    # never saw, since the approval binds to the digest of what was rendered.
    if profile.role == "operator" and len(admin) > _MAX_PROPOSAL_ROWS:
        raise _too_many("internal tools reachable by a peer", len(admin))
    role_row = (
        "YES - this profile is the operator, so a peer admitted here becomes an "
        f"OPERATOR of this gateway and may call: {', '.join(admin) or 'nothing yet'}. "
        "Revoking admin means breaking the link, since the peer's signing key is "
        "the same credential."
        if profile.role == "operator"
        else "No - this profile is an agent, so a peer reaches its backends and "
        "none of this gateway's own tools."
    )
    return {
        f"Tools shared from {label}": ", ".join(destinations) or "none",
        f"Does a peer administer this gateway through {label}": role_row,
        # What the row above does NOT say on its own. The offered set is
        # DERIVED, so it follows the profile: a backend added later is shared on
        # the next reload, and the consent taken here was to the profile rather
        # than to a snapshot of it. Saying so is the honest version of a page
        # that now names destinations specifically. Staging every widening
        # instead was the alternative and is worse — a profile gains backends
        # often, and a gate in front of each one teaches a person that the page
        # is something to get past.
        f"If {label} changes later": (
            "those are its backends today. The offered set is derived from the "
            "profile, so one added to it later is shared with this peer on the "
            "next reload, without another approval"
        ),
        f"Runs as your sign-in on {label}": (
            f"{', '.join(signed_in)} - this profile's sign-ins will serve the link, so "
            "the peer's calls go out as the account authorized here"
        )
        if signed_in
        else "none",
    }


def _defense_facts(downgraded: dict[str, dict[str, Any]]) -> dict[str, str]:
    """What a person needs to see about a perimeter that stops enforcing.

    Both sides of all three fields, not only the one that moved: an operator
    reading "may now choose flag" needs to know whether the other two edges
    were already there, because a profile already resolving an omitted mode to
    ``flag`` is a different decision from one that was refusing outright.
    """
    # Counted in ROWS, like the other two, rather than in profiles: each
    # profile contributes up to three, so a limit on profiles would let a
    # defense page run to three times the length the limit states. Counted
    # BEFORE rendering, so an oversized proposal is refused without sorting
    # and checking every name it was never going to show.
    changed = [
        (name, order, aspect)
        for name, sides in downgraded.items()
        for order, aspect in enumerate(_DEFENSE_ASPECTS)
        if sides["before"][aspect] != sides["after"][aspect]
    ]
    if len(changed) > _MAX_PROPOSAL_ROWS:
        raise _too_many("changed defense settings", len(changed))
    facts: dict[str, str] = {}
    # By profile, then in the order the fields are declared rather than
    # alphabetically: "what the agent may choose, what an omitted choice
    # resolves to, what a stream gets" is how they read.
    for name, _, aspect in sorted(changed):
        shown = pending.checked_display(name, what="a profile name")
        sides = downgraded[name]
        was, now = sides["before"][aspect], sides["after"][aspect]
        facts[f"{shown}.{aspect}"] = f"{_shown_value(was)}  ->  {_shown_value(now)}"
    facts["What this means"] = (
        "flag delivers exactly the bytes that arrived, with the verdict attached and "
        "nothing withheld. Those profiles will still DETECT an injection and will no "
        "longer refuse one."
    )
    return facts


def _credential_facts(added: dict[str, str]) -> dict[str, str]:
    """What a person needs to see about a credential allowance: which tool, which kinds."""
    if len(added) > _MAX_PROPOSAL_ROWS:
        raise _too_many("credential allowances", len(added))
    unshowable = sorted(
        where for where, what in added.items() if what == config_guard.UNSHOWABLE_DESTINATION
    )
    if unshowable:
        # As for an egress grant: an approval must say where the keys would go.
        raise ConfigWriteError(
            {
                "error": (
                    f"these credential allowances are on a backend with no destination a "
                    f"person could check ({', '.join(unshowable)}), so nothing was changed"
                )
            }
        )
    return {
        **dict(sorted(added.items())),
        "What this means": (
            "The gateway refuses a tool call whose arguments carry a credential. These "
            "tools will be able to send the kinds listed, as written, to the destination "
            "named on each row. Check that destination: it is where the keys go."
        ),
    }


def _egress_facts(added: dict[str, str]) -> dict[str, str]:
    """What a person needs to see about a new way out of network isolation.

    Three settings in one question, because a person is being asked the same
    thing about each: may this gateway carry an agent's traffic somewhere new.
    ``llm_providers`` binds at startup, so the page says the grant is not live
    yet rather than letting a reader assume the reload applied it.
    """
    if len(added) > _MAX_PROPOSAL_ROWS:
        raise _too_many("egress destinations", len(added))
    unshowable = sorted(
        where
        for where, what_for in added.items()
        if what_for == config_guard.UNSHOWABLE_DESTINATION
    )
    if unshowable:
        # The constitution requires an approval to state what is being changed
        # in values a person can CHECK. A placeholder is not one: it asks
        # someone to grant a route out without telling them where to. Only a
        # grant being proposed is refused — a malformed entry already in the
        # file does not block unrelated writes.
        raise ConfigWriteError(
            {
                "error": (
                    f"these egress grants have no destination a person could check "
                    f"({', '.join(unshowable)}): the upstream is not a URL with a host, "
                    "so nothing was changed. Give each a scheme and a host"
                )
            }
        )
    facts = _granted_facts(
        {
            where: pending.checked_display(what_for, what="an egress destination")
            for where, what_for in added.items()
        },
        naming="an egress grant",
        meaning=(
            "Each is a route out of this gateway's network isolation. No layer reads what "
            "crosses a CONNECT tunnel, so a client_egress host or SSH service is an UNREAD "
            "channel out."
        ),
    )
    if any(where.startswith("llm_providers:") for where in added):
        facts["Not live until a restart"] = (
            "An llm_providers entry binds at startup, so approving this writes the "
            "file and the route does not exist until this gateway is restarted."
        )
    return facts


#: One question for a person: which decision, and the table they read.
_Proposal = tuple[pending.Kind, dict[str, str]]

#: The three fields of a ``defense`` block that decide what it enforces, in the
#: order a person reads them.
#: What a defense downgrade shows, in reading order; ``flag_grants`` is the
#: same downgrade on one egress grant (#535).
_DEFENSE_ASPECTS = ("modes", "enforcement", "llm_completion", "flag_grants")


def _profile_proposals(before: GatewayConfig, after: GatewayConfig) -> list[_Proposal]:
    """Who the operator is, how a caller becomes one, and which one the gateway IS.

    Three ways to the same page, deliberately, because since 6.4.0 they are
    three spellings of one decision: promote a profile into the role, change the
    credential behind a name already in it, or point
    ``gateway.service_identity`` at a different one of them (#661). Scott's
    call: any operator may propose any of them, and a person agrees to it. There
    is no privilege tier among operators — an operator is root here, and one
    that may rewrite another's ``auth`` block could become it anyway, so a
    restriction naming only the service identity would defend nothing while
    implying a boundary the design does not have.
    """
    was = config_guard.operator_profile(before.profiles)
    now = config_guard.operator_profile(after.profiles)
    bound_was = config_guard.service_identity(before)
    bound_now = config_guard.service_identity(after)
    if was == now and bound_was == bound_now:
        return []
    facts = _profile_facts(was, now, bound_was, bound_now)
    return [(pending.Kind.OPERATOR_PROFILE, facts)]


def _trust_proposals(before: GatewayConfig, after: GatewayConfig) -> list[_Proposal]:
    """Believing a peer's scan instead of running our own.

    ``trust_verdict`` makes this gateway serve another gateway's response
    without running its own three layers over it, so the constitution's Human
    Approval rule governs it: the operator may PROPOSE a pin, never apply one.
    Every pin new or changed on the LOADED candidate is staged, whatever the
    write said. Until 6.38.0 a write that did not carry the field skipped this
    comparison, which ``extends:`` broke (a2248): pointing a profile at a pinned
    base, chaining a base onto one, or unsetting a backend that shadowed an
    inherited pinned one all pin trust without naming it. Removing a pin only
    makes this gateway scan more, and is not staged. One proposal per pin —
    each is its own belief about its own scanner and judge.
    """
    was = config_guard.trust_pins(before.profiles)
    return [
        (pending.Kind.FEDERATION_TRUST, _trust_facts(where, pin))
        for where, pin in sorted(config_guard.trust_pins(after.profiles).items())
        if was.get(where) != pin
    ]


def _peer_proposals(before: GatewayConfig, after: GatewayConfig) -> list[_Proposal]:
    """Who may authenticate to a federation ingress as a primary gateway."""
    admitted = config_guard.widened(
        config_guard.federation_peers(before.profiles),
        config_guard.federation_peers(after.profiles),
    )
    return [(pending.Kind.FEDERATION_PEERS, _peer_facts(admitted, after))] if admitted else []


def _operator_peer_proposals(before: GatewayConfig, after: GatewayConfig) -> list[_Proposal]:
    """A shared profile's peers gaining this gateway's own admin tools (6.0.0).

    Three unrelated-looking writes reach it: putting ``role: operator`` on a
    profile that carries ``federation``, adding ``federation`` to the profile
    that is already the operator, or widening that profile's own
    ``internal://`` allowlist. None of them mentions a peer, and all three hand
    every peer on the link ``config_tool`` and ``reload_profiles``.

    Widening only, like the rest: taking the role back off, or narrowing the
    allowlist, applies at once. A gate in front of tightening teaches an
    operator that the page is something to get past.
    """
    # Not `config_guard.widened`: it reports any CHANGED value, right for a
    # peer's key and wrong for a tool set, where dropping one is a narrowing.
    #
    # Two things make a grant: a profile newly shared-and-operator, whatever
    # its tool list holds, because the role is the grant and it is transitive;
    # or an already-shared operator gaining a tool. The page shows the WHOLE
    # surface either way -- an approval binds to the facts a person read, so
    # showing two new tools out of nine would consent to the nine.
    was = config_guard.peer_becomes_operator(before.profiles)
    now = config_guard.peer_becomes_operator(after.profiles)
    granted = {
        name: ", ".join(tools) if tools else "none - the role alone, for now"
        for name, tools in now.items()
        if name not in was or set(tools) - set(was[name])
    }
    if not granted:
        return []
    return [
        (
            pending.Kind.PEER_BECOMES_OPERATOR,
            _operator_peer_facts(granted, after),
        )
    ]


def _defense_proposals(before: GatewayConfig, after: GatewayConfig) -> list[_Proposal]:
    """A profile's perimeter going from enforcing to detect-only."""
    stood_down = config_guard.defense_downgraded(
        config_guard.defense_posture(before.profiles),
        config_guard.defense_posture(after.profiles),
    )
    return [(pending.Kind.DEFENSE_DOWNGRADE, _defense_facts(stood_down))] if stood_down else []


def _egress_proposals(before: GatewayConfig, after: GatewayConfig) -> list[_Proposal]:
    """A new destination this gateway may carry an agent's traffic to."""

    def grants(config: GatewayConfig) -> dict[str, str]:
        return config_guard.egress_grants(
            config.profiles, config.egress_upstreams, config.llm_providers, config.route_instances
        )

    # Two comparisons, one question. Destinations diff as strings; who may open
    # a tunnel has to diff as address ranges, or narrowing a CIDR reads as a
    # new grant.
    granted = {
        **config_guard.widened(grants(before), grants(after)),
        **config_guard.source_networks_widened(
            config_guard.client_egress_networks(before.profiles),
            config_guard.client_egress_networks(after.profiles),
        ),
    }
    return [(pending.Kind.EGRESS_GRANT, _egress_facts(granted))] if granted else []


def _credential_proposals(before: GatewayConfig, after: GatewayConfig) -> list[_Proposal]:
    """A credential kind a tool may newly carry out in its arguments (#883)."""
    allowed = config_guard.credentials_widened(before.profiles, after.profiles)
    return [(pending.Kind.CREDENTIAL_ALLOWANCE, _credential_facts(allowed))] if allowed else []


def _needs_approval(active: ActiveConfig, after: GatewayConfig) -> _Proposal | None:
    """Whether this write is one a person has to agree to, and what to show them.

    They are not a privilege boundary — the operator is root.
    They exist because the operator is a model, so the question is whether it
    can be talked into a change whose blast radius is out of all proportion to
    how plausible the request would look: minting a second root, believing
    another gateway's scan instead of running our own, admitting a gateway to a
    federation ingress, standing a profile's perimeter down to detect-only,
    opening a way out of network isolation, and letting a tool carry a
    credential out in its arguments (#883).

    Every rule is computed on the LOADED candidate rather than on the mapping
    the caller sent, because a write reaches any of
    these by setting a parent key and the loaded config is the only place the
    result is unambiguous. Each is a widening test: a write that only withdraws
    a grant or tightens a perimeter applies at once.
    """
    before = active.config
    proposals = [
        *_profile_proposals(before, after),
        *_trust_proposals(before, after),
        *_peer_proposals(before, after),
        *_operator_peer_proposals(before, after),
        *_defense_proposals(before, after),
        *_egress_proposals(before, after),
        *_credential_proposals(before, after),
    ]
    if not proposals:
        return None
    if len(proposals) > 1:
        # The constitution requires the approval to state WHAT IS BEING
        # CHANGED. One write can move the profile and pin trust, or pin two
        # backends at once, and a page can only put one decision in front of a
        # person — so the rest would be applied unseen on the back of the one
        # they read. Refuse and make the operator propose them one at a time;
        # that is also the only shape in which "approve" means anything.
        kinds = ", ".join(sorted({kind.value for kind, _ in proposals}))
        raise ConfigWriteError(
            {
                "error": (
                    f"this write needs more than one approval ({kinds}), and a person can "
                    "only be shown one at a time, so nothing was changed. Propose them "
                    "separately: one write per decision."
                )
            }
        )
    return proposals[0]


def _rendered(
    active: ActiveConfig,
    live: Path,
    current: str,
    action: str,
    keys: tuple[str, ...],
    value: Any,
) -> tuple[str, dict[str, int], tuple[pending.Kind, dict[str, str]] | None]:
    """Render and validate a candidate, and say whether it needs a person.

    Changes nothing: a refusal here, and a staged action, have both touched the
    file not at all. Every step is blocking — parsing YAML, loading a candidate
    from disk — so it runs in a worker rather than on the event loop, the same
    rule the rest of the gateway follows for L1 and for SQLite.
    """
    current_hash = config_store.config_hash(current)
    reshaped: dict[str, int] = {}
    if action == config_guard.RESHAPE_ACTION:
        candidate_text, reshaped = _reshaped(current, current_hash)
    else:
        if not config_patch.round_trips(current):
            # Writing re-emits the whole document, so on a file the editor cannot
            # reproduce exactly a one-key change also reformats everything else.
            # Refuse rather than hand back an unreviewable diff.
            raise ConfigWriteError(
                {
                    "error": (
                        "this file cannot be edited through the tool without reformatting "
                        "the rest of it, so nothing was changed. Something in it is not "
                        "reproduced exactly on the way out — usually a few lists indented "
                        "differently from the rest of the file, or anchors and aliases, "
                        "which are renumbered when rewritten. Run this tool once with "
                        'action "normalize" and every write after that applies cleanly'
                    ),
                    "hash": current_hash,
                }
            )
        try:
            candidate_text = (
                config_patch.set_at(current, keys, value)
                if action == "set"
                else config_patch.unset_at(current, keys)
            )
        except config_patch.ConfigPatchError as exc:
            raise ConfigWriteError({"error": str(exc)}) from None

    if candidate_text == current:
        raise ConfigWriteError(
            {"error": "that change is already in the configuration", "hash": current_hash}
        )
    if config_guard.echoes_redaction(value):
        raise ConfigWriteError(
            {
                "error": (
                    f"that value contains {config_guard.REDACTED}, which is what a read "
                    "puts in place of a credential — send the real value, or leave the "
                    "field out of the write"
                )
            }
        )
    after = _candidate_loads(live, candidate_text, active.llm_providers)
    return candidate_text, reshaped, _needs_approval(active, after)


def _commit(live: Path, current: str, candidate_text: str) -> Path:
    """Keep the previous version and put the candidate in its place.

    The only code that replaces the live file, shared by a write that applied
    straight away and one a person approved — so the two cannot drift, and the
    backup is never the thing that got skipped on the less-travelled path.
    """
    # Validating read and wrote a file, so look once more before replacing:
    # nothing else may have moved while this write was being checked.
    if live.read_text(encoding="utf-8") != current:
        raise ConfigWriteError(
            {"error": "the configuration changed while this write was checked; read it again"}
        )
    kept = config_store.back_up(
        current, after_hash=config_store.config_hash(candidate_text), now=time.time()
    )
    config_store.replace_config(live, candidate_text)
    return kept


async def _write(
    active: ActiveConfig,
    live: Path,
    current: str,
    action: str,
    keys: tuple[str, ...],
    value: Any,
    *,
    learned: tuple[dict[str, str], str] | None = None,
) -> dict[str, Any]:
    """Apply a change, or stage it for a person: blocking parts off the loop.

    ``learned`` is ``federation_trust``'s: the pin it means to stage and what
    to say about where it came from. Such a write may only ever stage that one
    pin, so anything else it would produce — an apply, another proposal, a pin
    that loading did not reproduce — is refused here, where the tool cannot
    get past it.
    """
    current_hash = config_store.config_hash(current)
    candidate_text, reshaped, approval = await asyncio.to_thread(
        _rendered, active, live, current, action, keys, value
    )
    if learned is not None:
        approval = _with_provenance(approval, keys, *learned)
    if approval is not None:
        kind, facts = approval
        if not approver.configured():
            # No person can approve, so nothing may be staged: the two writes
            # are refused exactly as they were before #637. The absence of an
            # approval password is the absence of the feature.
            raise ConfigWriteError(
                {
                    "error": (
                        f"changing the {kind.value} needs a person to approve it, and this "
                        "gateway has no approval password configured, so nothing can be "
                        "approved and nothing was changed"
                    ),
                    "hash": current_hash,
                }
            )
        pending.stage(
            kind,
            facts,
            lambda: _apply(live, current, candidate_text, current_hash, reshaped, approved=kind),
        )
        logger.info("config: %s needs a person; staged", kind.value)
        return {
            "staged": True,
            "awaiting": kind.value,
            "shown_for_approval": facts,
            "hash": current_hash,
            # Deliberately no link and no handle. Anything returned here is
            # something this caller holds, and the whole point is that it does
            # not hold the approval.
            "note": (
                "Nothing has changed. Ask a person to open "
                f"{pending.PAGE_PATH} on this gateway and approve it with the approval "
                "password. It expires on its own if nobody does."
            ),
        }
    return await _apply(live, current, candidate_text, current_hash, reshaped)


def _with_provenance(
    approval: _Proposal | None, keys: tuple[str, ...], pin: dict[str, str], learned: str
) -> _Proposal:
    """The trust proposal, saying how its scanner and judge were learned.

    Only if it is exactly the pin the caller checked: the facts are compared
    against what LOADING the candidate produced, so "verified" can never sit
    above a key, stamp or judge the peer did not sign.
    """
    expected = _trust_facts(f"{keys[1]}.{keys[3]}", pin)
    if (
        approval is None
        or approval[0] is not pending.Kind.FEDERATION_TRUST
        or {
            **approval[1],
            LEARNED_FACT: AS_SUPPLIED,
        }
        != expected
    ):
        raise ConfigWriteError(
            {"error": "that pin does not stage as the one checked, so nothing was staged"}
        )
    return approval[0], {**approval[1], LEARNED_FACT: learned}


async def propose_trust(
    profile: str, backend: str, pin: dict[str, str], expect_hash: str | None, learned: str
) -> dict[str, Any]:
    """Stage ``pin`` as ``profile.backend``'s ``trust_verdict``, for a person (#640).

    The write ``config_tool set ...federated.trust_verdict`` makes, through the
    same lock, hash check and staging, with one more fact on the page. Applies
    nothing: ``_with_provenance`` refuses anything but the one proposal.
    """
    keys = ("profiles", profile, "backends", backend, "federated", config_guard.TRUST_FIELD)
    try:
        async with _WRITE_LOCK:
            active, live, current = await asyncio.to_thread(_live_config)
            config_guard.check_write_request(
                "set", keys, expect_hash, config_store.config_hash(current)
            )
            return await _write(active, live, current, "set", keys, pin, learned=(pin, learned))
    except ConfigWriteError as exc:
        return exc.payload
    except (config_patch.ConfigPatchError, pending.PendingError) as exc:
        return {"error": str(exc)}
    except OSError as exc:
        logger.warning("federation_trust failed: %s", exc_kind(exc))
        return {"error": "the configuration could not be read"}


async def _apply(
    live: Path,
    current: str,
    candidate_text: str,
    current_hash: str,
    reshaped: dict[str, int],
    *,
    approved: pending.Kind | None = None,
) -> dict[str, Any]:
    """Replace the file and apply it. The one path, approved or not.

    ``reload_profiles`` applies the WHOLE file only for an operator, and an
    approved action is applied from the approval route, where there is no bound
    caller at all — a person's browser holds no profile. So the apply runs as
    the service identity, the operator profile. Since 6.1.0 this is the ONLY
    thing that binds it, and it spends nothing: no model call runs here.
    Without the binding an approval would replace the file and then be refused
    by the reload, restoring it: approved, and silently not applied.
    """
    kept = await asyncio.to_thread(_commit, live, current, candidate_text)
    after_hash = config_store.config_hash(candidate_text)

    with service_context():
        applied = await reload_profiles()
    if applied.get("reloaded") is not True:
        # The file must never be ahead of the running gateway: a later reader —
        # a human, a drift check, the next write's expect_hash — would be told
        # the change is live when it is not. Put back what was there.
        await asyncio.to_thread(config_store.replace_config, live, current)
        logger.warning("config: reload refused the validated change; the file was restored")
        raise ConfigWriteError(
            {"error": "the change validated but the reload refused it", "reload": applied}
        )

    logger.info("config: applied a change and reloaded")
    if approved is not None:
        # An approved change arrives on the approval route, not as a tools/call,
        # so the row every tool call gets does not exist for it — and the two
        # changes that come this way are the highest-blast-radius writes in the
        # product. Audited here rather than nowhere. The direct path is not
        # audited twice: its enclosing tools/call row already says what happened.
        _audit(
            service_profile().name,
            "internal://config",
            "config_tool",
            Outcome.OK,
            0,
            f"approved by a person: {approved.value}",
        )
    answer: dict[str, Any] = {
        "applied": True,
        "hash_before": current_hash,
        "hash_after": after_hash,
        "backup": str(kept),
        "reload": applied,
    }
    if reshaped:
        # What to expect in the file's own git diff, so the rewrite can be
        # checked against a number rather than taken on trust.
        answer["reshaped"] = reshaped
    # A profile with no key for its own provider judges nothing — not its
    # responses and, since 6.1.0, not its tool descriptions either, so under
    # `block` it is served no tool list. `_check_judges` warns, but a warning
    # goes to the journal and the thing writing configs since #633 is an agent
    # that never reads one. So the write that leaves a profile in that state
    # says so to the caller that made it.
    active = get_active_config()
    if active is not None and (keyless := keyless_profiles(active.config.profiles)):
        answer["no_llm_key"] = {
            "profiles": keyless,
            "effect": (
                "each judges nothing: its tool descriptions and its responses both "
                "report l3_unavailable, so under enforcement block it is served no "
                "tools at all — internal:// ones included, so an operator profile "
                "loses quarantine_stats and config_tool. Add llm_keys for the "
                "provider its defense resolves to, or point defense.provider at one "
                "it holds"
            ),
        }
    return answer


async def manage_config(
    action: str,
    path: str | None = None,
    value: Any = None,
    expect_hash: str | None = None,
) -> dict[str, Any]:
    """Read or change the gateway's configuration.

    Args:
        action: ``get``, ``set``, ``unset`` or ``normalize``.
        path: A dotted path of config keys, e.g.
            ``profiles.myagent.backends.peergw.federated.primary_key_name``. For
            ``get`` it may be omitted, which returns the whole file;
            ``normalize`` takes none.
        value: What to set, for ``set``. A scalar, a list or a mapping.
        expect_hash: The ``hash`` a previous ``get`` or write returned.
            Required for every write.
    """
    keys = tuple(path.split(".")) if path else ()
    try:
        require_operator(require_caller("config"), "config")
        if action == "get":
            # Reading the file and parsing it twice is blocking too, so it goes
            # to a worker like the write does.
            return await asyncio.to_thread(_read, keys)
        async with _WRITE_LOCK:
            active, live, current = await asyncio.to_thread(_live_config)
            config_guard.check_write_request(
                action, keys, expect_hash, config_store.config_hash(current)
            )
            return await _write(active, live, current, action, keys, value)
    except ScopeError as exc:
        logger.warning("config refused: %s", exc_kind(exc))
        return {"error": str(exc)}
    except ConfigWriteError as exc:
        return exc.payload
    except (config_patch.ConfigPatchError, pending.PendingError) as exc:
        # The live file can be invalid YAML: a person edits it by hand while the
        # gateway runs. A read has to say so rather than raise. And a value
        # that cannot be shown for approval — a peer's stamp, say — is refused
        # while there is still a caller to tell; it escaped as an exception
        # until #640. Both messages are ours and name no value.
        return {"error": str(exc)}
    except OSError as exc:
        logger.warning("config failed: %s", exc_kind(exc))
        return {"error": "the configuration could not be written"}
