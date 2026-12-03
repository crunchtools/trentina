"""Profile inheritance: ``extends:`` and ``profile_bases:`` (a2248).

Until 6.38.0 the only way for two profiles to share anything was a YAML anchor,
and anchors do not survive the people who copy a profile by hand. One gateway's
Max seat kept a hand-copied allowlist that drifted until it lacked every Sheets
tool its siblings had. Now a file can declare bases once and have each seat
name the one it extends::

    profile_bases:
      max:
        llm_keys: {...}
        backends:
          google-workspace: {url: ..., tools_allow: [...]}
      vertex:
        extends: max
        backends:
          redhat-jira: {url: ...}
    profiles:
      max-1:
        extends: max
        auth: {bearer_token_env: MAX_1_TOKEN}
        client_egress: {source_networks: [10.0.1.0/24]}

A base is not a profile: it has no endpoint, no credentials and no name an
agent can connect as. A base may extend another base; a profile may extend only
a base, so editing one live profile never moves another.

Resolution happens on the document, before a single ``Profile`` is built, so
every rule downstream sees each profile flat, exactly as if it had been written
out by hand. That is the whole of how this meets the two places that reason
about a profile as a unit:

* ``config_guard`` compares the LOADED profiles before and after a write. An
  edit to a base that widens egress, admits a credential or downgrades a
  defense is therefore judged once for every profile that inherits it, and
  held for approval by the same rule as the hand-written edit would be.
* ``federation_link`` derives an ingress from a built ``Profile``. Its
  ``CARRIED`` and ``DROPPED`` tables apply to the flattened profile unchanged.
  ``federation`` itself is a seat's own: it names the audience a peer signs
  for, and two seats inheriting one would collide on one ingress.

Every field of ``Profile`` is decided here, by name: inherited under one of
three rules, or kept by the seat. ``test_profile_extends.py`` fails on a field
in none of them, so a field added to ``Profile`` later is not inherited because
nobody thought about it.
"""

from __future__ import annotations

import json
from functools import partial
from typing import TYPE_CHECKING, Any

from .errors import ProfileConfigError

if TYPE_CHECKING:
    from collections.abc import Callable

#: The key a profile or base names its base with.
EXTENDS = "extends"

#: The top-level section bases are declared in. The loader reads it here and
#: nowhere else; a base is never built into a ``Profile``.
BASES = "profile_bases"

#: Fields whose value is a mapping of named entries. The seat's entries are
#: laid over the base's by name: a name only the base has is inherited, a name
#: both have takes the seat's entry (``backends`` merges further, below), and a
#: name the seat sets to null is removed. A profile's ``proxies:`` is not here:
#: every reader resolves after it is normalized (``loader.flattened``), when it
#: is ``client_egress``, ``egress_http``, ``git`` and ``route_grants``.
BY_NAME = frozenset({"backends", "llm_keys", "git", "egress_http", "route_grants"})

#: ``client_egress`` is a grant of destinations plus where the seat connects
#: from. Destinations (``hosts``, ``ssh``) are unioned, base first. Where it
#: connects from (``source_networks``) is the one thing that differs by host,
#: so a seat that writes it replaces the base's rather than adding to it.
CLIENT_EGRESS = frozenset({"client_egress"})

#: Fields the seat replaces whole when it writes them, and inherits otherwise.
#: A block is not merged key by key: a ``defense`` that is half the base's and
#: half the seat's is a posture nobody wrote down.
REPLACED = frozenset(
    {
        "defense",
        "preprocess",
        "declare_modes",
        "short_names",
        "session_mark_cooldown_seconds",
        "semantic_request_guards",
        "semantic_response_guards",
        "tool_discovery",
    }
)

#: Fields that belong to one seat, which a base may not write at all: who the
#: seat is (``auth``, ``oauth``, ``role``, ``federation``), a listener bound for
#: that one profile, or a thing it planted (a honeytoken in two profiles leaves
#: a trip ambiguous). ``role`` is the sharpest: a base marked operator would make
#: every seat on it root, and ``config_guard`` would see one write move many.
#: ``federation_of`` is loader-derived; ``orchestrated`` is accepted and unread.
SEAT_ONLY = frozenset(
    {
        "name",
        "auth",
        "oauth",
        "role",
        "federation",
        "federation_of",
        "alert_ingress",
        "matrix_ingress",
        "matrix_bridge",
        "bridges",
        "honeypot",
        "honeytokens",
        "orchestrated",
    }
)

#: Inside a backend both profiles name, these allowlists are unioned, base
#: first; every other backend field the seat writes replaces the base's.
#: ``tools_deny`` wins over ``tools_allow``, so a seat narrows what it
#: inherited by denying, never by restating the allowlist.
_UNIONED_BACKEND_FIELDS = ("tools_allow", "tools_deny")

INHERITED = BY_NAME | CLIENT_EGRESS | REPLACED


def _union(base: list[Any], seat: list[Any]) -> list[Any]:
    """``base`` then each entry of ``seat`` it lacks, in order. Entries are
    keyed by their JSON, since an ``ssh`` destination is a mapping."""
    out = list(base)
    seen = {json.dumps(item, sort_keys=True, default=str) for item in out}
    for item in seat:
        if (key := json.dumps(item, sort_keys=True, default=str)) not in seen:
            seen.add(key)
            out.append(item)
    return out


def _merge_backend(base: dict[str, Any], seat: dict[str, Any]) -> dict[str, Any]:
    merged = {**base, **seat}
    for key in _UNIONED_BACKEND_FIELDS:
        if isinstance(base.get(key), list) and isinstance(seat.get(key), list):
            merged[key] = _union(base[key], seat[key])
    return merged


def _merge_entries(base: dict[str, Any], seat: dict[str, Any], *, backends: bool) -> dict[str, Any]:
    merged = dict(base)
    for name, entry in seat.items():
        inherited = base.get(name)
        if entry is None:
            merged.pop(name, None)
        elif backends and isinstance(inherited, dict) and isinstance(entry, dict):
            merged[name] = _merge_backend(inherited, entry)
        else:
            merged[name] = entry
    return merged


def _merge_client_egress(base: dict[str, Any], seat: dict[str, Any]) -> dict[str, Any]:
    merged = {**base, **seat}
    for key in ("hosts", "ssh"):
        if isinstance(base.get(key), list) and isinstance(seat.get(key), list):
            merged[key] = _union(base[key], seat[key])
    return merged


def _merger(key: str) -> Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None:
    """How ``key`` combines when base and seat both write it as a mapping;
    None for a field the seat's value replaces."""
    if key in BY_NAME:
        return partial(_merge_entries, backends=key == "backends")
    if key in CLIENT_EGRESS:
        return _merge_client_egress
    return None


def merge(base: dict[str, Any], seat: dict[str, Any]) -> dict[str, Any]:
    """``seat`` laid over the resolved ``base``, both without ``extends``.

    A field the seat sets to null is removed whatever its rule, so the
    profile's default applies rather than the base's value.
    """
    merged = {key: value for key, value in base.items() if key in INHERITED}
    for key, value in seat.items():
        inherited = merged.pop(key, None)
        combine = _merger(key)
        if value is None:
            continue
        if combine and isinstance(inherited, dict) and isinstance(value, dict):
            merged[key] = combine(inherited, value)
        else:
            merged[key] = value
    return merged


def _resolve_base(
    name: str, bases: dict[str, Any], done: dict[str, dict[str, Any]], chain: tuple[str, ...]
) -> dict[str, Any]:
    if name in chain:
        loop = " -> ".join((*chain[chain.index(name) :], name))
        raise ProfileConfigError(f"{BASES}: {loop} extends itself")
    body = bases[name]
    if not isinstance(body, dict):
        raise ProfileConfigError(
            f"{BASES}.{name}: body must be a mapping, got {type(body).__name__}"
        )
    if seat_only := sorted(set(body) & SEAT_ONLY):
        raise ProfileConfigError(
            f"{BASES}.{name}: {', '.join(seat_only)} belong to one profile and a base "
            "may not set them; write them on each profile that extends it"
        )
    if unknown := sorted(set(body) - INHERITED - {EXTENDS}):
        raise ProfileConfigError(
            f"{BASES}.{name}: {', '.join(unknown)} is not a profile field a base can carry"
        )
    own = {key: value for key, value in body.items() if key != EXTENDS}
    if EXTENDS in body:
        parent = _base_named(body[EXTENDS], bases, done, (*chain, name), f"{BASES}.{name}")
        own = merge(parent, own)
    done[name] = own
    return own


def _base_named(
    parent: Any,
    bases: dict[str, Any],
    done: dict[str, dict[str, Any]],
    chain: tuple[str, ...],
    where: str,
) -> dict[str, Any]:
    if not isinstance(parent, str):
        raise ProfileConfigError(f"{where}.{EXTENDS}: must name one base")
    if parent not in bases:
        raise ProfileConfigError(
            f"{where}.{EXTENDS}: {parent!r} is not in {BASES}; a profile extends a "
            "base, never another profile"
        )
    if parent in done:
        return done[parent]
    return _resolve_base(parent, bases, done, chain)


def resolve(document: dict[str, Any]) -> dict[str, Any]:
    """``document`` with each profile that names a base flattened onto it.

    Returns the document unchanged when it uses no inheritance, and a shallow
    copy otherwise: ``profiles`` is a new mapping and each extending profile a
    new body, so the caller's data is never written through. ``profile_bases``
    stays in the document; nothing downstream reads it.

    Raises:
        ProfileConfigError: ``profile_bases`` is not a mapping; a base is not a
            mapping, writes a seat-only or unknown field, or names a base that
            is missing or that leads back to itself; a profile names something
            that is not a base.
    """
    bases = document.get(BASES, {})
    if not isinstance(bases, dict):
        raise ProfileConfigError(f"{BASES} must be a mapping of base name to base")
    profiles = document.get("profiles")
    if not isinstance(profiles, dict):
        profiles = {}
    done: dict[str, dict[str, Any]] = {}
    # Every base, used or not: a broken base fails the file now, not on the
    # day a profile first extends it.
    for name in bases:
        if name not in done:
            _resolve_base(name, bases, done, ())
    flattened = {
        name: merge(
            _base_named(body[EXTENDS], bases, done, (), f"profiles.{name}"),
            {key: value for key, value in body.items() if key != EXTENDS},
        )
        for name, body in profiles.items()
        if isinstance(body, dict) and EXTENDS in body
    }
    if not flattened:
        return document
    return {**document, "profiles": {**profiles, **flattened}}
