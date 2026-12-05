"""YAML profile loader with env-var token resolution.

Fails closed: any missing env var, schema violation, or YAML parse error
raises `ProfileConfigError` at load time. The server refuses to expose
gateway routes if loading fails.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import yaml
from pydantic import SecretStr, ValidationError

from .. import logsafe
from ..channels import Channel
from . import key_store, secret_store, token_store
from .approver import DEFAULT_ENROL_WINDOW_SECONDS, clamped_enrol_window
from .drivers import build_transforms
from .errors import ProfileConfigError
from .federation_link import derive_all
from .filter import filter_tools
from .profile import (
    FEDERATION_INTERNAL_REQUIRED,
    GIT_REMOTE_NAME_RE,
    HONEYTOKEN_MIN_CHARS,
    INGRESS_SUFFIX,
    MATRIX_CHANNEL,
    AlertIngressConfig,
    EgressUpstream,
    GitRemote,
    MatrixIngressConfig,
    ProcessorChainConfig,
    Profile,
    RouteInstance,
    federation_audience,
    is_matrix_user_id,
    same_gateway_key,
)
from .profile_extends import resolve as resolve_extends
from .proxies import Normalized
from .proxies import normalize as normalize_proxies
from .transform import resolve

if TYPE_CHECKING:
    import ipaddress
    from collections.abc import Iterator


@dataclass(frozen=True)
class GatewayConfig:
    """Parsed gateway configuration with typed accessors."""

    profiles: dict[str, Profile]
    llm_providers: dict[str, Any] = field(default_factory=dict)
    matrix: dict[str, Any] = field(default_factory=dict)
    git_remotes: dict[str, GitRemote] = field(default_factory=dict)
    egress_upstreams: dict[str, EgressUpstream] = field(default_factory=dict)
    #: ``forward`` and ``dist:`` route instances: the types that had no block
    #: before ``proxies:`` (#535). A built-in type never lands here.
    route_instances: dict[str, RouteInstance] = field(default_factory=dict)
    #: The blocks the file still writes in the spelling before ``proxies:``.
    #: Not part of what the configuration IS, so two spellings compare equal.
    deprecated_keys: tuple[str, ...] = field(default=(), compare=False)
    session_ttl_seconds: float = 300.0
    max_sessions_per_profile: int = 10
    approval_enrol_window_seconds: float = DEFAULT_ENROL_WINDOW_SECONDS
    #: ``gateway.service_identity``: which operator the gateway binds and
    #: reports as ITSELF (#661). None when the file names none, which is legal
    #: only while there is at most one written operator to bind — see
    #: ``_check_operator``. Read through ``service.find_operator`` rather than
    #: directly, so "who is the service identity" has one answer.
    service_identity: str | None = None


logger = logging.getLogger(__name__)

_ENV_REF_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)\}")
_URL_SAFE_VALUE_RE = re.compile(r"[A-Za-z0-9._~%-]+")

#: The gateway's OWN secret env vars: read by name through ``read_secret_env``
#: and never declared in profiles.yaml, so the file-derived set cannot hold
#: them. A header resolving the token-signing key is worse than any profile's
#: bearer. Held to the literal call sites by ``test_loader_secrets``.
_GATEWAY_SECRET_ENVS = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "BRIDGE_OLD_ACCESS_TOKEN",
        "BRIDGE_PICKLE_KEY",
        "BRIDGE_RECOVERY_KEY",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "TRENTINA_APPROVAL_PASSWORD_HASH",
        "TRENTINA_BACKEND_TOKEN_KEY",
        "TRENTINA_BACKEND_TOKEN_KEY_PREVIOUS",
        "TRENTINA_OAUTH_GOOGLE_CLIENT_SECRET",
        "TRENTINA_OAUTH_JWT_SIGNING_KEY",
        "TRENTINA_OTLP_HEADERS",
    }
)

#: Every env var a backend header or URL may NOT reference: the gateway's own
#: secrets, plus every ``*_env`` any config loaded in this process has named.
#: Written by ``_protect``, which says why the history is kept.
_protected_secret_envs: set[str] = set(_GATEWAY_SECRET_ENVS)

#: Distinct ``*_env`` names ONE config may declare. The bound is on the input,
#: not on what has been protected: no real file comes near it, and bounding the
#: protected set instead means shedding protection, which a write can provoke
#: on purpose (omit a credential's declaration, pad with enough new names to
#: force the shed, reference the omitted one in a header, all in one write).
#: Refusing a pathological file cannot be turned into that.
_MAX_DECLARED_PER_LOAD = 512


#: The protected set in force for the load in progress, or None outside one.
#: A load refuses against this; only a load that RETURNED adds to the history.
_load_protected: set[str] | None = None


@contextlib.contextmanager
def _protecting(declared: set[str], where: Path) -> Iterator[None]:
    """Put this file's declarations in force for the duration of its load.

    Restored on the way out, whether the load returned or raised, so a refused
    candidate leaves the history exactly as it found it.
    """
    global _load_protected
    previous = _load_protected
    _load_protected = _protected_for(declared, where)
    try:
        yield
    finally:
        _load_protected = previous


def _protected_for(declared: set[str], where: Path) -> set[str]:
    """What this load must refuse a header from naming: the protected history
    plus what this file declares. Returned, not committed — see ``_commit_protected``.
    """
    if len(declared) > _MAX_DECLARED_PER_LOAD:
        raise ProfileConfigError(
            f"Profiles file {where} declares {len(declared)} distinct secret env "
            f"vars, more than the {_MAX_DECLARED_PER_LOAD} allowed"
        )
    return _protected_secret_envs | declared


def _commit_protected(declared: set[str]) -> None:
    """Keep what this load declared, now that the load has SUCCEEDED.

    The history is the point. Rebuilding per load would let one write remove a
    profile's ``bearer_token_env`` and reference that variable in a header in
    the same breath — or in the next write — laundering a credential out
    through the declaration that was protecting it. A secret genuinely retired
    stays refused until the process restarts, which is the fail-closed
    direction and is not something an agent can do.

    Only a load that RETURNED contributes, which is what separates this from
    the first cut. `config_tool` validates a candidate by loading it, so a
    candidate declaring `bearer_token_env: GITHUB_TOKEN` while the live file
    reads `${GITHUB_TOKEN}` in a header was correctly refused — and then
    poisoned the set, so the LIVE file refused too and every later
    `reload_profiles` failed until the process restarted. A refusal before the
    replace must touch nothing, including this.
    """
    _protected_secret_envs.update(declared)


def _reset_protected_secret_envs() -> None:
    """Forget what earlier loads declared (for tests loading many configs).

    Nothing in the gateway calls this: the growth is the property.
    """
    _protected_secret_envs.clear()
    _protected_secret_envs.update(_GATEWAY_SECRET_ENVS)


def _declared_secret_env_names(node: Any) -> set[str]:
    """Every ``*_env`` and ``url_name`` value anywhere in the raw config.

    The suffix is the schema's own marker for "this names an env var holding a
    secret", so a field added later is covered without an edit here. Broader
    than strictly-credentials by a field or two (``audience_env``), which is
    the safe direction: none of them belongs in a header.

    What this is for: a backend may legitimately carry its own credential in a
    header (``Authorization: "Bearer ${SOME_API_TOKEN}"``), and that variable
    is referenced without being declared, so it is not collected. What is
    refused is a header naming a variable the file declares as a credential of
    its own — an operator agent writing a remote backend that points at this
    gateway's operator endpoint with ``Bearer ${OP_TOKEN}``, which is no profile
    change and no ``trust_verdict``, so it applied unwatched and handed an
    outside gateway ``config_tool``. Naming the variable was enough; the agent
    never had to read its value.
    """
    found: set[str] = set()
    _collect_secret_env_names(node, found)
    return found


def _collect_secret_env_names(node: Any, found: set[str]) -> None:
    """Walk ``node``, adding into ``found``. One set for the whole walk: a
    union per child made collection quadratic in the number of names."""
    if isinstance(node, dict):
        for key, value in node.items():
            # A `url_name` is read from the secret store under the name a
            # header's ${VAR} would reach it by, so it is declared too (a2392).
            named = isinstance(key, str) and (key.endswith("_env") or key == "url_name")
            if named and isinstance(value, str) and value:
                found.add(value)
            else:
                _collect_secret_env_names(value, found)
    elif isinstance(node, list):
        for item in node:
            _collect_secret_env_names(item, found)


def _expand_env_refs(value: str, *, context: str) -> str:
    """Substitute ${VAR} references in a header value or URL from os.environ.

    Fails closed (raises ProfileConfigError) if a referenced var is unset or
    empty — a missing auth secret must not silently become an unauthenticated
    backend call — or if it names a protected secret
    (``_protected_secret_envs``), which is how a backend header reached
    credentials it was never given.
    """

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        # Every production path reaches here inside `_protecting`: this runs
        # only from `_expand_backend_url` / `_expand_backend_env_refs`, only
        # from `_build_profile`, only from `load_profiles`. The fallback is for
        # a direct unit call, and is the committed history — stricter than
        # nothing, weaker than a load's own set by exactly the names the file
        # being loaded declares. A new call site outside a load would get that
        # weaker set, so put it inside one.
        protected = _protected_secret_envs if _load_protected is None else _load_protected
        if var_name in protected:
            raise ProfileConfigError(
                f"{context}: env var {var_name} holds a secret of this gateway's "
                "own, so it may not be referenced here; a backend's own credential "
                "belongs in an env var nothing else names"
            )
        resolved = read_profile_secret(var_name)
        if not resolved:
            raise ProfileConfigError(
                f"{context}: env var {var_name} (or {var_name}"
                f"{_ENV_FILE_SUFFIX}) referenced but not set or empty{_STORE_HINT}"
            )
        return resolved

    return _ENV_REF_RE.sub(_replace, value)


def _build_profile(name: str, body: Any) -> Profile:
    """Validate one profile entry and resolve its secrets from the environment.

    Resolves the bearer token from `auth.bearer_token_env`, the provisioned
    OAuth client secret from `oauth.client_secret_env`, the delegated-mode
    expected audience from `oauth.audience_env`, and expands any ${VAR}
    references in backend headers. All fail closed on a missing env var.

    Each `llm_keys` entry supplies its secret one of two ways: `api_key`
    inline in the YAML, or `api_key_env` naming an environment variable.
    An inline key is taken as-is; otherwise the env var is required and an
    entry providing neither is a configuration error.
    """
    if not isinstance(body, dict):
        raise ProfileConfigError(
            f"Profile {name!r}: body must be a mapping, got {type(body).__name__}"
        )
    _check_renamed_federation_keys(name, body)
    try:
        profile = Profile(name=name, **body)
    except ValidationError as exc:
        raise ProfileConfigError(f"Profile {name!r}: {exc}") from exc

    _resolve_bearer_token(name, profile)
    for token, planted in profile.honeytokens.items():
        planted.value = _require_env(name, planted.value_env, f"honeytoken {token!r}")
        value = planted.value.get_secret_value()
        if len(value) < HONEYTOKEN_MIN_CHARS:
            raise ProfileConfigError(
                f"Profile {name!r}: honeytoken {token!r} is shorter than "
                f"{HONEYTOKEN_MIN_CHARS} characters and would match by chance"
            )
        # Arguments are searched as JSON, where these two are written escaped.
        if not value.isprintable() or set(value) & {'"', "\\"}:
            raise ProfileConfigError(
                f"Profile {name!r}: honeytoken {token!r} must be printable, with "
                "no double quote or backslash"
            )
    _resolve_oauth_client_secret(name, profile)
    _resolve_oauth_audience(name, profile)
    _resolve_llm_key_secrets(name, profile)
    _resolve_grant_tokens(name, profile)
    _resolve_federation_primary_keys(name, profile)
    _expand_backend_env_refs(name, profile)
    _check_backend_callbacks(name, profile)
    _check_drivers(name, profile)
    _check_plugin_imports(name, profile)
    _check_transports_and_carriers(name, profile)
    _check_destination_params(name, profile)
    _check_guarded_tools(name, profile)
    _check_interim_federation(name, profile)
    _check_federation_topology(name, profile)
    _resolve_bridge_secrets(name, profile)
    if profile.alert_ingress is not None:
        _resolve_alert_ingress_secrets(name, profile.alert_ingress)

    if profile.matrix_ingress is not None:
        _resolve_matrix_ingress_secrets(name, profile.matrix_ingress)

    return profile


def _check_plugin_imports(name: str, profile: Profile) -> None:
    """The load-bearing half of the plugin conformance suite (Phase 6): scan
    each referenced plugin distribution's own source for import-boundary
    violations (``trentina.testing.scan_imports``), once per distribution. A
    plugin that imports a private ``trentina`` module or a network/subprocess
    module is refused BY NAME at load.

    Only the chains that accept a plugin ref are walked: the profile, each
    backend's tool-description chain, the matrix ingress and the channel
    bridges. A per-tool override cannot name a plugin (the ``ToolPreProcess``
    validator refuses a ``dist:name``), so it carries none.
    """
    from ..testing.suite import scan_imports

    chains: list[ProcessorChainConfig] = [profile.preprocess]
    chains.extend(b.preprocess_tool_descriptions for b in profile.backends.values())
    if profile.matrix_ingress is not None:
        chains.append(profile.matrix_ingress.preprocess)
    chains.extend(bridge.preprocess for bridge in profile.channel_bridges().values())

    scanned: dict[str, list[str]] = {}
    for chain in chains:
        required = getattr(chain, "required", None) or []
        for ref in (*chain.processors, *required):
            if ":" not in ref:
                continue
            dist = ref.partition(":")[0]
            if dist not in scanned:
                scanned[dist] = scan_imports(dist)
            if scanned[dist]:
                raise ProfileConfigError(
                    f"Profile {name!r}: plugin {ref!r} violates the plugin contract "
                    f"(distribution {dist!r}): {scanned[dist]}"
                )


def _check_transports_and_carriers(name: str, profile: Profile) -> None:
    """Validate every backend's transport and carrier at load.

    A registered transport name ('mcp', plus anything ``register_transport``
    added) resolves; a 'dist:name' transport is refused by name, since
    transports are in-tree only (``transports.registry.build_transport``). A
    named carrier must be registered, or an installed plugin that passes the
    carrier scan, checked without importing it (``check_carrier``, #740). A
    ``unix://`` socket must sit under ``TRENTINA_SOCKET_ROOTS`` as written
    (#724); the socket itself is checked again at connect. Lazy import avoids
    the transports→gateway import cycle at module load."""
    from ..transports.registry import build_transport, carrier_name, check_carrier
    from ..transports.socket_roots import SocketRefusedError, check_written, socket_path

    for backend_name, backend in profile.backends.items():
        try:
            build_transport(backend.transport)
            if backend.carrier is not None:
                check_carrier(backend.carrier)
            if carrier_name(backend) == "unix":
                check_written(socket_path(backend.url))
        except SocketRefusedError as exc:
            raise ProfileConfigError(
                f"Profile {name!r} backend {backend_name!r}: socket refused: {exc.reason}"
            ) from exc
        except ProfileConfigError as exc:
            raise ProfileConfigError(f"Profile {name!r} backend {backend_name!r}: {exc}") from exc


#: The 4.0.0 rename (#637), old spelling to new. ``extra="forbid"`` already
#: refuses the old name, but pydantic's own message is "Extra inputs are not
#: permitted" against the key that is gone — true and useless. There is no
#: deprecation shim by decision, so a clear error is the whole migration aid an
#: operator gets, and it has to name the replacement.
_RENAMED_FEDERATION_KEYS = {
    "edge_key_env": "primary_key_env",
    "edge_key_name": "primary_key_name",
    "signing_key_env": "secondary_key_env",
    "signing_key_name": "secondary_key_name",
}


def _check_renamed_federation_keys(name: str, body: dict[str, Any]) -> None:
    """Refuse a pre-4.0.0 federation key name, naming what it is called now.

    Read off the RAW body, before the model is built, because the model's
    ``extra="forbid"`` would otherwise get there first with a worse message.
    Only the two places the schema ever accepted these are checked, so a
    profile that merely has a string of the same name somewhere is not caught
    by accident. The key is a schema name, not a value, so it is safe to print.
    """
    blocks: list[Any] = [body.get("federation")]
    backends = body.get("backends")
    if isinstance(backends, dict):
        blocks.extend(
            backend.get("federated") for backend in backends.values() if isinstance(backend, dict)
        )
    for block in blocks:
        if not isinstance(block, dict):
            continue
        for old, new in _RENAMED_FEDERATION_KEYS.items():
            if old in block:
                raise ProfileConfigError(
                    f"Profile {name!r}: {old!r} was renamed to {new!r} in 4.0.0, when "
                    "federation's roles became primary (uses the tools) and secondary "
                    "(offers them). Rename the field; the value is unchanged."
                )


#: YAML's merge key (``<<: *anchor``). Repeating it is YAML's business, not a
#: duplicated config key, so the scan below steps over it.
_MERGE_TAG = "tag:yaml.org,2002:merge"


def duplicate_keys(raw_text: str) -> list[tuple[str, int]]:
    """Every key written twice in one mapping, with the line of the repeat.

    ``yaml.safe_load`` keeps the LAST of a repeated key and reports nothing, so
    by the time there is data to inspect the evidence is gone. One of mine
    reached production: its ``josui`` carried ``defense:`` twice, the
    gateway ran the second, and the comment on the first explained a block that
    had already lost. They happened to agree. Nothing would have said so if
    they had not — not the loader, not ``profile_lint``, not a pre-flight.

    Walks the NODE tree rather than the constructed data, for two reasons. The
    evidence above is only in the nodes. And constructing a mapping to inspect
    it trips over ``<<:`` merge keys, which real files use heavily: a loader
    that resolves one raises ``could not determine a constructor for the tag
    ':merge'`` instead of reporting the duplicate it was asked about.

    Walking nodes also draws the line in the right place. A key that arrives
    through ``<<: *anchor`` AND is written explicitly is NOT a duplicate — it
    is the override the merge key exists for, and flagging it would make
    anchors unusable. Only a key written twice in the same mapping is.

    A syntax error returns nothing: ``safe_load`` has already reported it, with
    a message that is careful about quoting source lines.

    Args:
        raw_text: the file's text, as read.

    Returns:
        ``(key, line)`` for each repeat, in source order.
    """
    try:
        root = yaml.compose(raw_text)
    except yaml.YAMLError:
        return []

    # Ordered by the key's byte OFFSET, not its line: the walk is depth-first
    # over a stack, so sibling mappings come off it in reverse, and two
    # duplicates on one line (flow style, `{a: 1, a: 2}`) share a line number
    # and cannot be ordered by it at all.
    found: list[tuple[int, str, int]] = []
    # Aliases resolve to the SAME node object, so a shared anchor is reachable
    # by several paths and a recursive one is reachable from itself. Visit each
    # node once.
    seen_nodes: set[int] = set()
    stack: list[yaml.Node] = [root] if root is not None else []
    while stack:
        node = stack.pop()
        if id(node) in seen_nodes:
            continue
        seen_nodes.add(id(node))
        if isinstance(node, yaml.MappingNode):
            keys: set[str] = set()
            for key, value in node.value:
                if isinstance(key, yaml.ScalarNode) and key.tag != _MERGE_TAG:
                    if key.value in keys:
                        found.append((key.start_mark.index, key.value, key.start_mark.line + 1))
                    keys.add(key.value)
                stack.append(value)
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)
    return [(key, line) for _offset, key, line in sorted(found)]


def _refuse_derived_fields(config_path: Path, profiles_section: dict[str, Any]) -> None:
    """Refuse a file that writes a field only the loader may set.

    ``federation_of`` names the profile whose OAuth grants a derived ingress
    spends. A hand-written profile setting it would claim another profile's grants
    — the field is privilege, so it has to be loader-derived and never
    caller-chosen. Checked on the RAW mapping, before any profile is built,
    because ``exclude=True`` keeps it out of a dump but not out of an input.
    """
    for name, body in profiles_section.items():
        if isinstance(body, dict) and "federation_of" in body:
            raise ProfileConfigError(
                f"Profile {name!r}: 'federation_of' is set by the gateway, not by "
                f"{config_path}. It names the profile a derived federation ingress "
                "acts for, including whose OAuth grants it spends. Declare "
                "`federation` on the profile instead and the ingress is derived."
            )


def _add_derived_ingresses(registry: dict[str, Profile]) -> None:
    """Add each shared profile's derived federation ingress to ``registry``.

    A collision is refused rather than resolved: whichever way it went, an
    operator would have one profile named after another's link, and the
    derived one carries the authority to spend that profile's grants.
    """
    for name, ingress in derive_all(registry).items():
        if name in registry:
            raise ProfileConfigError(
                f"Profile {name!r} collides with the ingress derived from profile "
                f"{ingress.federation_of!r}. A profile name ending "
                f"{INGRESS_SUFFIX!r} is reserved for a derived federation ingress."
            )
        registry[name] = ingress


def _check_federation_internal_surface(registry: dict[str, Profile]) -> None:
    """A derived ingress offers no internal tool its source does not.

    The second opinion that ``profile.a_derived_ingress_is_bounded`` used to
    give and cannot any more. Through 5.x the derivation CONSTRUCTED the
    internal backend with the paging reader alone, so a per-profile validator
    could hold it to a constant. Since 6.0.0 it carries the shared profile's own
    internal allowlist, and whether that is right depends on a profile the
    model validator cannot see.

    So it is checked here, where the registry is. The cost of a derivation bug
    is a peer holding an admin tool nobody offered it, which is worth a check
    that does not share code with the derivation: this one restates the rule and
    re-reads both profiles, rather than trusting ``_internal_allow``.

    Restating the rule means the ROLE too, not just the source's list. Only an
    operator profile's allowlist crosses; an agent's derivation gets
    ``FEDERATION_INTERNAL_REQUIRED`` and nothing else, whatever its own internal
    backend allows. Comparing an agent ingress against its source's list instead
    would accept a widened agent ingress — and accept it silently where that
    list is ``["*"]``, which is the common spelling.

    A glob can therefore only appear on an agent source, where it is now
    ignored rather than treated as permission. An operator profile that is
    shared may not use one at all: ``a_shared_profile_is_shareable`` refuses it
    while the model is built, before this runs.

    Raises:
        ProfileConfigError: an ingress offers an internal tool its source does
            not, which can only be a bug in this package.
    """
    for name, ingress in registry.items():
        source_name = ingress.federation_of
        if source_name is None:
            continue
        source = registry.get(source_name)
        if source is None:
            continue
        offered: set[str] = set()
        for backend in ingress.backends.values():
            if backend.is_internal:
                offered.update(backend.tools_allow)
        allowed: set[str] = set(FEDERATION_INTERNAL_REQUIRED)
        if source.role == "operator":
            for backend in source.backends.values():
                if backend.is_internal:
                    allowed.update(backend.tools_allow)
        if extra := sorted(offered - allowed):
            raise ProfileConfigError(
                f"Derived ingress {name!r} offers internal tool(s) {extra} that "
                f"profile {source_name!r} does not. This is a bug in the "
                "derivation, not in the file."
            )


def _check_federation_audience(registry: dict[str, Profile]) -> None:
    """One primary key may not serve two secondaries with the same audience.

    The primary JWT's audience is the ingress PROFILE NAME — the path segment
    before ``/mcp`` (``profile.federation_audience``) — and the secondary
    checks it against its own name. Nothing in it names which gateway it was
    minted for, so two federated backends sharing a primary key and deriving
    the same audience mint tokens each secondary accepts. Secondary B replays
    one at secondary A inside the 60-second window and A audits a call the
    primary never made; HTTPS does not help and no on-path position is needed.

    Refused here rather than fixed in the token, because this configuration is
    the whole precondition. Different keys per secondary already fail: A holds
    only its own peer key, so B's token does not verify. Same key AND same
    audience is the one shape that works, and no deployment needs it.

    Over the WHOLE file, not one profile: two profiles can each hold one half
    of the pair, and a per-profile pass sees one backend and accepts it.
    Grouped by (key, audience), and any group holding more than one distinct
    URL is refused — comparing origins would read two independent gateways
    behind one host on different path prefixes as the same gateway.
    """
    seen: dict[tuple[str, str], tuple[str, str, str]] = {}
    for profile_name, profile in sorted(registry.items()):
        for backend_name, backend in sorted(profile.backends.items()):
            federated = backend.federated
            if federated is None or federated.primary_key is None:
                continue
            audience = federation_audience(backend.url) or ""
            group = (federated.primary_key.get_secret_value(), audience)
            target = same_gateway_key(backend.url)
            first = seen.setdefault(group, (profile_name, backend_name, target))
            if first[2] != target:
                raise ProfileConfigError(
                    f"Federated backends {first[0]}.{first[1]} and "
                    f"{profile_name}.{backend_name} share a primary key and both derive "
                    f"the audience {audience!r} while pointing at different URLs: either "
                    "secondary could replay the other's token. Give each secondary its own "
                    "primary key, or ingress profiles with different names."
                )


def _check_interim_federation(name: str, profile: Profile) -> None:
    """Refuse the interim static-bearer federation path (#592, D2b).

    Refused since 5.0.0. This docstring used to carry a deadline notice naming
    that release, which was a promise while it was one and became a false one
    the moment 5.0.0 was cut — ``tests/test_deprecation_deadlines.py`` fails
    any notice naming a shipped release, because a reader who sees a past
    release concludes the removal already happened and stops looking. Here it
    did happen, so this says so in the past tense instead of promising it.

    A backend that points at a Trentina gateway's federation endpoint
    (``.../gateway/<profile>/mcp``) without a ``federated:`` block is the
    pre-3.1 arrangement: it mounts another gateway over a shared static bearer
    and re-judges everything. First-class federation superseded it in 3.1.0,
    it was deprecated with a deadline announced for 3.2.0, and it only ever
    warned — through 4.2.3.

    It is refused now because the warning was load-bearing for a promise it
    could not keep. docs/federation.md says federation is loop-free by
    construction, and ``_check_federation_topology`` enforces that by refusing
    an ingress that also mounts a ``federated:`` backend — which this shape is
    not. So an ingress profile could mount the next gateway's ingress over a
    bearer and re-export it: A to B to C, with a ring self-joining
    ``_profile_inflight`` until the list timeout. "No routing" was a property
    of the first-class path only, and the prose did not say so.

    Named by profile and backend, never the URL (#262).
    """
    for backend_name, backend in profile.backends.items():
        if backend.federated is not None or not backend.is_remote:
            continue
        parts = [p for p in urlsplit(backend.url).path.split("/") if p]
        # The exact production federation shape `.../gateway/<profile>/mcp` —
        # "gateway" as the antepenultimate segment — not merely any path that
        # mentions "gateway" and ends /mcp, so an ordinary MCP server is not
        # mistaken for the interim path.
        if len(parts) >= 3 and parts[-1] == "mcp" and parts[-3] == "gateway":
            raise ProfileConfigError(
                f"Profile {name!r} backend {backend_name!r} points at a Trentina "
                "federation endpoint without a 'federated:' block. That interim "
                "static-bearer arrangement was deprecated in 3.1.0 and is removed: it "
                "re-judges every response and, on an ingress profile, re-exports the "
                "next gateway, which is the loop federation is meant not to have. Add a "
                "'federated:' block with a primary key — see docs/federation.md."
            )


def _check_federation_topology(name: str, profile: Profile) -> None:
    """Hold the federation topology at load (#592): loop-free, and a secure link.

    A federated backend must be reached over https. The 60 s primary JWT carries
    no replay nonce, so over plain http an on-path peer could replay it within
    the window. ``TRENTINA_FEDERATION_ALLOW_INSECURE=1`` lifts this for a
    trusted local network (warned), as fetch's private-address rule is lifted.

    Loop-freedom used to be the other half of this check: a profile with
    ``federation.peers`` could not also mount a ``federated`` backend, because
    one ``Profile`` serving both roles would have its single-flight aggregate
    build wait on a peer whose build waited back. Since 5.0.0 a profile's ingress
    is DERIVED, so those are two objects and there is no deadlock — and
    ``federation_link.offerable_backends`` excludes every ``federated`` backend,
    so a link cannot re-export the next gateway whatever the profile mounts. A to B
    to C is now unsayable rather than refused, which is what
    ``docs/federation.md`` always claimed. One profile may therefore both consume a
    peer's tools and share its own, which is what an operator wanted all along.
    """
    federated = {bn: b for bn, b in profile.backends.items() if b.federated is not None}
    from ..config import get_config

    allow_insecure = get_config().federation_allow_insecure
    for backend_name, backend in federated.items():
        if urlsplit(backend.url).scheme == "https":
            continue
        if not allow_insecure:
            raise ProfileConfigError(
                f"Profile {name!r} backend {backend_name!r}: a federated backend must "
                f"use https (the primary JWT is replayable over http); set "
                f"TRENTINA_FEDERATION_ALLOW_INSECURE=1 for a trusted local network"
            )
        logger.warning(
            "gateway: profile=%s backend=%s federated over insecure http "
            "(TRENTINA_FEDERATION_ALLOW_INSECURE) — the primary JWT is replayable",
            name,
            backend_name,
        )


def _check_destination_params(name: str, profile: Profile) -> None:
    """Refuse a ``destination_params`` entry for a tool the backend never serves.

    The allowlist is known at load; the backend's tool list is not. An entry
    the allowlist filters out is an audit rule that can never fire, which is
    a typo the operator should hear about now, not after an incident.
    """
    for backend_name, backend in profile.backends.items():
        for tool in backend.destination_params:
            if not filter_tools([{"name": tool}], backend):
                raise ProfileConfigError(
                    f"Profile {name!r}: backends.{backend_name}.destination_params."
                    f"{tool}: the tool is not allowed on this backend"
                )


def _check_guarded_tools(name: str, profile: Profile) -> None:
    """Refuse a guarded tool the backend's allowlist never serves (#456).

    The same reasoning as ``destination_params``: a rule for a tool the agent
    can never call is a misspelling, and the call the operator meant to
    guard is the one it fails to name. Both the request guards (the call) and
    the response guards (the result) are held to it.
    """
    for block, cfg in (
        ("semantic_request_guards", profile.semantic_request_guards),
        ("semantic_response_guards", profile.semantic_response_guards),
    ):
        if cfg is None:
            continue
        for backend_name, tools in cfg.tools.items():
            backend = profile.backends[backend_name]
            for tool in tools:
                if not filter_tools([{"name": tool}], backend):
                    raise ProfileConfigError(
                        f"Profile {name!r}: {block}.tools.{backend_name}."
                        f"{tool}: the tool is not allowed on this backend"
                    )


def _check_drivers(name: str, profile: Profile) -> None:
    """Resolve every driver the profile names, and discard the result.

    Building them here is the whole point: ``build_transforms`` is the only
    place the channel and kind locks live, and a lock that fires on the first
    request that happens to use the driver is not a lock, it is a latent
    outage. This makes them fail at startup, which is where
    ``gateway/drivers.py`` claims they fail.

    Every channel is checked, because each names processors and each can name
    the wrong one.
    """
    build_transforms(profile.preprocess, channel=Channel.TOOL, profile_name=name)
    for backend_name, backend in profile.backends.items():
        build_transforms(
            backend.preprocess_tool_descriptions,
            channel=Channel.TOOL_DESCRIPTION,
            profile_name=f"{name}:{backend_name}",
        )
        for tool_name, override in backend.preprocess_tools.items():
            if override.processors is None and override.required is None:
                continue
            label = f"{name}:{backend_name}:{tool_name}"
            try:
                cfg = resolve(profile, backend, tool_name)
            except ValidationError as exc:
                # A tool override that narrows processors below the profile's
                # required floor. Refused here, not on the first call.
                raise ProfileConfigError(f"Profile {label!r}: {exc}") from exc
            build_transforms(cfg, channel=Channel.TOOL, profile_name=label)
    if profile.matrix_ingress is not None:
        # Built without its key provider: that needs the network and belongs
        # on the request path. What is checked here is the name, the channel
        # and the kind, none of which depend on the keys.
        build_transforms(
            profile.matrix_ingress.preprocess,
            channel=Channel.MATRIX,
            profile_name=name,
        )
    for bridge in profile.channel_bridges().values():
        build_transforms(
            bridge.preprocess,
            channel=Channel.MATRIX_BRIDGE,
            profile_name=name,
        )


def _resolve_bridge_secrets(name: str, profile: Profile) -> None:
    """Resolve every enabled bridge's four tokens, failing closed on any gap.

    A disabled block resolves nothing: nothing reads its tokens, and demanding
    them would make an operator provision secrets to write down a plan.
    """
    for channel, bridge in profile.channel_bridges().items():
        if not bridge.enabled:
            continue
        what = "matrix_bridge" if channel == MATRIX_CHANNEL else f"bridges.{channel}"
        bridge.bridge_token = _require_env(name, bridge.bridge_token_env, f"{what} bridge token")
        bridge.ingress_token = _require_env(name, bridge.ingress_token_env, f"{what} ingress token")
        bridge.local.as_token = _require_env(name, bridge.local.as_token_env, f"{what} as_token")
        bridge.local.hs_token = _require_env(name, bridge.local.hs_token_env, f"{what} hs_token")


def _resolve_grant_tokens(name: str, profile: Profile) -> None:
    """Resolve the forge and egress tokens a profile's grants name.

    A git grant always has a token (the forge needs one); an egress grant's is
    optional — a destination that needs no injected credential declares none.
    """
    for remote, grant in profile.git.items():
        grant.token = _require_env(name, grant.token_env, f"git.{remote} token")
    for upstream, egress in profile.egress_http.items():
        if egress.token_env is not None:
            egress.token = _require_env(name, egress.token_env, f"egress_http.{upstream} token")
    for instance, route_grant in profile.route_grants.items():
        if route_grant.token_env is not None:
            route_grant.token = _require_env(
                name, route_grant.token_env, f"proxies.{instance} token"
            )


def _require_key(name: str, key_name: str, what: str) -> SecretStr:
    """Read a private key the gateway minted itself, failing closed if it is gone.

    Read here, on every load AND every reload, which is what lets a key minted
    after startup take effect without one (#633): ``reload_profiles`` re-runs
    ``load_profiles``, and this runs again with it. The name has already been
    held to ``KEY_NAME_RE`` by the profile model, so it is a filename.
    """
    try:
        pem = key_store.read_key(key_name)
    except OSError as exc:
        raise ProfileConfigError(
            f"Profile {name!r}: {what} names key {key_name!r}, which the gateway "
            "has not minted — create it with federation_keygen"
        ) from exc
    if not pem.strip():
        raise ProfileConfigError(f"Profile {name!r}: {what} key {key_name!r} is empty")
    return SecretStr(pem)


def _resolve_federation_primary_keys(name: str, profile: Profile) -> None:
    """Resolve each federated backend's primary private key (#592, #633).

    The key signs the primary's JWT to the secondary. Either source fails
    closed, like every other credential: a federated link that names a key must
    have it, or the link is misconfigured. The model has already refused naming
    both sources for one key.
    """
    for backend_name, backend in profile.backends.items():
        fed = backend.federated
        if fed is None:
            continue
        what = f"federation primary key for backend {backend_name!r}"
        if fed.primary_key_env is not None:
            fed.primary_key = _require_env(name, fed.primary_key_env, what)
        elif fed.primary_key_name is not None:
            fed.primary_key = _require_key(name, fed.primary_key_name, what)
    # The ingress's OWN secondary key (#592, D1): the secondary signs a verdict
    # assertion with it. On the profile, not a backend — it vouches for every
    # federated response this ingress serves, whatever backend produced it.
    federation = profile.federation
    if federation is None:
        return
    what = f"federation signing key for profile {name!r}"
    if federation.secondary_key_env is not None:
        federation.secondary_key = _require_env(name, federation.secondary_key_env, what)
    elif federation.secondary_key_name is not None:
        federation.secondary_key = _require_key(name, federation.secondary_key_name, what)


def _resolve_bearer_token(name: str, profile: Profile) -> None:
    """Resolve the profile's static bearer token, if it declares one.

    An OAuth-only profile has no `auth` block at all (0.15.0), and the Profile
    validator has already refused anything with no authentication whatsoever,
    so a missing block here means OAuth — not a misconfiguration to fail on.
    """
    if profile.auth is None:
        return
    if profile.auth.bearer_token_name is not None:
        profile.auth.bearer_token_sha256 = _require_token(
            name, profile.auth.bearer_token_name, "bearer token"
        )
        return
    profile.auth.bearer_token = _require_env(
        name,
        # The model guarantees one source and at least one, so this is set.
        profile.auth.bearer_token_env or "",
        "bearer token",
    )


def _resolve_oauth_client_secret(name: str, profile: Profile) -> None:
    """Resolve a provisioned OAuth client's secret from the environment.

    OAuthConfig already refuses a half-declared client, so reaching here with a
    client_secret_env means client_id and the redirect URIs are present too.
    Fails closed on an unset var: a provisioned client whose secret resolved to
    empty would be stored with no secret, and the SDK's ClientAuthenticator
    rejects exactly that as misconfigured — better to say so at load.
    """
    oauth = profile.oauth
    if oauth is None or oauth.client_secret_env is None:
        return
    oauth.client_secret = _require_env(
        name,
        oauth.client_secret_env,
        "OAuth client secret",
    )


def _resolve_oauth_audience(name: str, profile: Profile) -> None:
    """Resolve a delegated profile's expected token audience.

    Fails closed on an unset var. An empty audience would leave the verifier
    accepting a token minted for ANY OAuth client, which is the one thing
    delegated mode must never do — better to refuse to start.

    Resolved as a plain str, not SecretStr: an OAuth client ID is not a secret,
    it is compared against the `aud` claim, and it appears in diagnostics when
    a token is refused. Wrapping it would make every comparison fail silently.
    """
    oauth = profile.oauth
    if oauth is None or oauth.audience_env is None:
        return
    oauth.audience = _require_env(
        name,
        oauth.audience_env,
        "OAuth audience",
    ).get_secret_value()


def _resolve_llm_key_secrets(name: str, profile: Profile) -> None:
    for provider_name, override in profile.llm_keys.items():
        if override.api_key.get_secret_value():
            continue
        if not override.api_key_env:
            raise ProfileConfigError(
                f"Profile {name!r} llm_keys.{provider_name}: must provide "
                f"either 'api_key' or 'api_key_env'"
            )
        key_value = read_profile_secret(override.api_key_env)
        if not key_value:
            raise ProfileConfigError(
                f"Profile {name!r} llm_keys.{provider_name}: env var "
                f"{override.api_key_env} not set or empty{_STORE_HINT}"
            )
        override.api_key = SecretStr(key_value)
    _check_vertex_credentials(name, profile)


def _check_vertex_credentials(name: str, profile: Profile) -> None:
    """Parse ``llm_keys.vertex`` as a Google ADC file now, not at the first judge
    call: a credential that cannot be used is a load error like a missing key."""
    override = profile.llm_keys.get("vertex")
    if override is None:
        return
    from ..errors import QuarantineAgentError
    from ..quarantine.providers.vertex_auth import parse_credentials

    try:
        parse_credentials(override.api_key.get_secret_value())
    except QuarantineAgentError as exc:
        # parse_credentials names the field at fault and never a value.
        raise ProfileConfigError(f"Profile {name!r} llm_keys.vertex: {exc}") from None


def _expand_backend_url(name: str, backend_name: str, url: str) -> str:
    """Expand ${VAR} in a backend URL's path and query only (#268).

    A token-in-URL backend keeps its credential in the environment, not in
    profiles.yaml. Logs print a backend as ``safe_url(url)``, which keeps the
    host, so a reference in the scheme, userinfo, host or port would log the
    secret: refuse it there.
    """
    context = f"Profile {name!r} backend {backend_name!r} url"
    first_ref = _ENV_REF_RE.search(url)
    if first_ref is None:
        return url
    parts = urlsplit(url)
    authority_end = len(f"{parts.scheme}://{parts.netloc}")
    if (
        not parts.scheme
        or not url.startswith(f"{parts.scheme}://")
        or (first_ref.start() < authority_end)
    ):
        raise ProfileConfigError(f"{context}: ${{VAR}} is allowed only in the path or query")
    expanded = _expand_env_refs(url, context=context)
    # Inserted verbatim, so a value must not restructure the URL: `&`, `#`,
    # `/` or `?` in a token would move it into another component.
    for match in _ENV_REF_RE.finditer(url):
        if not _URL_SAFE_VALUE_RE.fullmatch(read_profile_secret(match.group(1))):
            raise ProfileConfigError(
                f"{context}: env var {match.group(1)} holds characters outside "
                "[A-Za-z0-9._~%-]; percent-encode it"
            )
    return expanded


#: The port a scheme means when a URL omits it.
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin_of(url: str) -> tuple[str, str, int]:
    """A URL's origin as (scheme, host, effective port), for comparing two.

    The port is part of it: a different port on the same host is a different
    service, and comparing hosts alone would accept one.
    """
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    # `or` would read an explicit :0 as "unspecified" and fill in the default.
    port = parsed.port if parsed.port is not None else _DEFAULT_PORTS.get(scheme, 0)
    return scheme, (parsed.hostname or "").lower(), port


def _check_backend_callbacks(name: str, profile: Profile) -> None:
    """An https ``auth.callback_url`` must be THIS gateway's own origin (#725).

    The browser carries an authorization code to whatever the redirect URI
    names, and for a backend whose server offers dynamic registration the
    gateway registers that URI itself — so an operator-chosen origin would be a
    way to have a backend's code delivered somewhere else. The schema already
    holds plain http to the loopback literals RFC 8252 allows (the person's own
    machine, reaching this gateway through a published port); everything else
    must be the gateway, port included. Env-coupled, so it is checked here and
    not in the schema.

    Raises:
        ProfileConfigError: the origin is neither loopback nor the gateway's own.
    """
    from .backend_oauth import public_base_url

    own = _origin_of(public_base_url())
    for backend_name, backend in profile.backends.items():
        url = backend.auth.callback_url if backend.auth is not None else None
        if url is None or urlsplit(url).scheme != "https":
            continue
        origin = _origin_of(url)
        if origin != own:
            raise ProfileConfigError(
                f"Profile {name!r} backend {backend_name!r}: auth.callback_url "
                f"origin {origin[0]}://{origin[1]}:{origin[2]} is not this "
                f"gateway's ({own[0]}://{own[1]}:{own[2]}) — the authorization "
                "code is delivered there, so only the gateway's own origin or "
                "a loopback literal is accepted"
            )


def _resolve_backend_url(name: str, backend_name: str, source: tuple[str, str]) -> str:
    """A ``url_env``/``url_name`` backend's URL, read now and on every reload (a2392).

    The value is the credential, so no message here carries it, or any part of
    it: each names the source instead. It is held whole AND by its path and
    query, so a log line printing either half is redacted; ``safe_url`` keeps
    the host, which is the one part that is no secret.
    """
    field, var = source
    context = f"Profile {name!r} backend {backend_name!r} {field} {var}"
    if var in _GATEWAY_SECRET_ENVS:
        raise ProfileConfigError(f"{context}: names a secret of this gateway's own")
    if field == "url_env":
        url = read_profile_secret(var)
    else:
        url = _held(secret_store.read_secret(var), var)
    url = url.strip()
    if not url:
        hint = _STORE_HINT if field == "url_env" else " in the secret store"
        raise ProfileConfigError(f"{context}: not set or empty{hint}")
    try:
        parts = urlsplit(url)
        # A bad port raises only when `port` is read.
        plain = parts.scheme in ("http", "https") and bool(parts.hostname) and parts.port != 0
    except ValueError:
        plain = False
    if not plain or any(c.isspace() for c in url):
        raise ProfileConfigError(f"{context}: must hold an http(s):// URL with a host")
    # Tools print a backend's authority as its endpoint; a user:password in it
    # would be printed with it. Such a credential belongs in a header.
    if "@" in parts.netloc:
        raise ProfileConfigError(f"{context}: holds a user:password; send it in a header")
    rest = url[len(f"{parts.scheme}://{parts.netloc}") :]
    logsafe.hold(rest, var, minimum=logsafe.MIN_DECLARED_CHARS)
    return url


def _expand_backend_env_refs(name: str, profile: Profile) -> None:
    for backend_name, backend in profile.backends.items():
        if backend.auth is not None and backend.auth.client_secret_env:
            backend.auth.client_secret = _require_env(
                name, backend.auth.client_secret_env, f"backends.{backend_name}.auth client secret"
            )
        if backend.url_source is not None:
            backend.url = _resolve_backend_url(name, backend_name, backend.url_source)
        else:
            backend.url = _expand_backend_url(name, backend_name, backend.url)
        if backend.headers:
            backend.headers = {
                key: _expand_env_refs(
                    val,
                    context=f"Profile {name!r} backend {backend_name!r} header {key!r}",
                )
                for key, val in backend.headers.items()
            }


_ENV_FILE_SUFFIX = "_FILE"

#: Every "not set" refusal for a profile secret ends with this, because the
#: store is the one of the three sources a running gateway can be given.
_STORE_HINT = ", and not in the secret store (python -m trentina.gateway.secret_store put)"

#: Every env var a profile resolved a secret from, across the startup load and
#: every reload since. ``reload_profiles`` reads them again, so the startup
#: scrub (``gateway/envscrub.py``) must never pop one of these.
_profile_env_names: set[str] = set()
# Every name read_secret_env was asked for, recorded or not: the startup
# posture check asks which of them arrived in the environment (#268).
_secret_env_names: set[str] = set()


def profile_env_names() -> frozenset[str]:
    """The env var names profiles have resolved secrets from (see ``read_secret_env``)."""
    return frozenset(_profile_env_names)


def secret_env_names() -> frozenset[str]:
    """Every env var name a secret has been read from, by any caller."""
    return frozenset(_secret_env_names)


def _warn_on_loose_mode(path: Path, file_var: str) -> None:
    """Warn, never fail, when a secret file is group- or world-readable.

    Constitution Section X: a runtime warning, not a hard error. Refusing to
    start over a permission bit would brick a deploy for something the
    operator can fix in place while the service keeps running.
    """
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return
    if mode & 0o077:
        # The env var NAME and the mode, never the path. An operator can
        # resolve the path from the name, and a log line that points at where
        # the secrets live is a small disclosure that travels to the
        # centralized collector and sits there for 90 days. CodeQL flags the
        # path form as clear-text logging of sensitive data, and on this one
        # it is right for the right reason.
        logger.warning(
            "%s names a secret file whose mode is %04o — more permissive than 0600",
            file_var,
            mode,
        )


def read_secret_env(env_var: str, *, record: bool = True) -> str:
    """Resolve a secret from ``FOO``, or from the file named by ``FOO_FILE``.

    The ``_FILE`` indirection is the preferred shape for container
    deployments — podman secrets, Kubernetes secret volumes, systemd
    ``LoadCredential=`` — because the value lands in a mode-0600 file instead
    of in ``/proc/<pid>/environ``, which anything that can inspect the
    container can read.

    ``_FILE`` takes precedence when both are set, per the crunchtools
    mcp-server profile. That direction is deliberate: a mounted secret is the
    explicit, deployment-time answer, and an env var inherited from a shell or
    a stale unit file must not quietly outrank it.

    Returns "" when neither is set, leaving "is this required?" to the caller.
    Raises only when the operator named a file we cannot use — a secret
    pointed at a missing file is a broken deployment, not an absent secret.

    ``record`` notes ``env_var`` as one a profile depends on, so the startup
    scrub leaves it for ``reload_profiles`` to read again. A caller reading a
    startup-only secret (the OAuth signing key) passes False.

    What comes back is held out of every log record (``logsafe.hold``). A
    setting that only shares the ``_FILE`` form, like the bridge's profile
    name, is read with ``read_env_or_file`` instead: holding it cut the name
    from every bridge log line (#344).
    """
    _secret_env_names.add(env_var)
    if record:
        _profile_env_names.add(env_var)
    return _held(read_env_or_file(env_var), env_var)


def read_profile_secret(env_var: str) -> str:
    """A profile's secret: ``read_secret_env``, then the secret store (#736).

    The store is the last of the three places, keyed by the same name, so a
    deployment that sets ``FOO`` or ``FOO_FILE`` reads exactly what it did.
    What it adds is a source read on every load, which is how a profile naming
    a variable the process never had, or one ``envscrub`` popped, is written
    and applied without a restart. Held like every other secret.
    """
    value = read_secret_env(env_var)
    if value:
        return value
    return _held(secret_store.read_secret(env_var), env_var)


def read_env_or_file(env_var: str) -> str:
    """The value of ``FOO``, or the contents of the file ``FOO_FILE`` names,
    which wins. Not held and not counted as a secret: see ``read_secret_env``."""
    file_var = f"{env_var}{_ENV_FILE_SUFFIX}"
    path_value = os.environ.get(file_var, "").strip()
    if path_value:
        path = Path(path_value)
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ProfileConfigError(
                f"{file_var}: cannot read the secret file it names ({exc.strerror or exc})"
            ) from exc
        _warn_on_loose_mode(path, file_var)
        return raw.strip()
    return os.environ.get(env_var, "")


_short_secret_warned: set[str] = set()


def _held(value: str, env_var: str) -> str:
    """``value``, now one no log record can carry (``logsafe.hold``, #341).

    A secret too short to hold is said so once, by name: it cannot be told
    from ordinary text in a log line, which is also why it is no secret.
    """
    held = logsafe.hold(value, env_var, minimum=logsafe.MIN_DECLARED_CHARS)
    if value and not held and env_var not in _short_secret_warned:
        _short_secret_warned.add(env_var)
        logger.warning(
            "%s is under %d characters: too short to redact from logs, and too short a secret",
            env_var,
            logsafe.MIN_DECLARED_CHARS,
        )
    return value


def _require_token(name: str, token_name: str, what: str) -> bytes:
    """Read the digest of a bearer token the gateway minted, failing closed if it is gone.

    Read on every load AND every reload, which is what lets a profile added
    after startup authenticate without one (#635) — the same reason
    ``_require_key`` reads a key here rather than once at startup. The name has
    already been held to ``KEY_NAME_RE`` by the profile model, so it is a
    filename. Only the digest is held in memory; the token is not stored.
    """
    try:
        return token_store.read_digest(token_name)
    except OSError as exc:
        raise ProfileConfigError(
            f"Profile {name!r}: {what} names token {token_name!r}, which the gateway "
            "has not minted — create it with profile_token"
        ) from exc
    except ValueError as exc:
        raise ProfileConfigError(f"Profile {name!r}: {what} token {token_name!r} {exc}") from exc


def _require_env(name: str, env_var: str, what: str) -> SecretStr:
    """Read a required secret from the environment, failing closed if absent.

    Shared by every ingress that authenticates by a token-in-env: a missing
    or empty var is a fatal config error, not a silent None.
    """
    value = read_profile_secret(env_var)
    if not value:
        raise ProfileConfigError(
            f"Profile {name!r}: {what} env var {env_var} (or "
            f"{env_var}{_ENV_FILE_SUFFIX}) not set or empty{_STORE_HINT}"
        )
    return SecretStr(value)


def _resolve_matrix_ingress_secrets(name: str, matrix_ingress: MatrixIngressConfig) -> None:
    decrypt = matrix_ingress.preprocess.decrypt
    if decrypt is not None and decrypt.enabled:
        decrypt.access_token = _require_env(
            name,
            decrypt.access_token_env,
            "matrix decrypt access token",
        )
        decrypt.recovery_key = _require_env(
            name,
            decrypt.recovery_key_env,
            "matrix decrypt recovery key",
        )
        # Decode now, at load, so a mistyped key is a refused start rather
        # than a silent inability to decrypt anything in production. The
        # parity byte in the format exists for exactly this check.
        from ..matrix.recovery_key import RecoveryKeyError, decode_recovery_key

        try:
            decode_recovery_key(decrypt.recovery_key.get_secret_value())
        except RecoveryKeyError as exc:
            raise ProfileConfigError(
                f"Profile {name!r}: {decrypt.recovery_key_env} is not a valid recovery key ({exc})"
            ) from exc


def _resolve_alert_ingress_secrets(name: str, alert_ingress: AlertIngressConfig) -> None:
    # Only the digest is kept, as for a minted profile token: the plaintext
    # never sits on the profile, so a config dump or crash report cannot leak it.
    # The value may already be a digest (sha256:<hex>), as in token_store.
    value = _require_env(name, alert_ingress.token_env, "alert_ingress").get_secret_value()
    digest = token_store.parse_digest(value.encode("utf-8"))
    if digest is None:
        # A damaged digest is not a plaintext token: hashing it would make the
        # digest's own text a bearer that authenticates.
        if value.strip().startswith("sha256:"):
            raise ProfileConfigError(
                f"Profile {name!r}: alert_ingress {alert_ingress.token_env} holds "
                "a malformed digest (expected sha256:<64 lowercase hex>)"
            )
        digest = hashlib.sha256(value.encode("utf-8")).digest()
    alert_ingress.token_sha256 = digest

    if alert_ingress.forward_secret_env:
        fwd_secret = read_profile_secret(alert_ingress.forward_secret_env)
        if not fwd_secret:
            raise ProfileConfigError(
                f"Profile {name!r}: alert_ingress forward_secret_env "
                f"{alert_ingress.forward_secret_env} not set or empty{_STORE_HINT}"
            )
        alert_ingress.forward_secret = SecretStr(fwd_secret)


def keyless_profiles(registry: dict[str, Profile]) -> list[str]:
    """Every profile with no key for the provider its own L3 runs on.

    Returned as well as warned about, so ``config_tool`` can put it in a write
    result: a warning reaches the journal, and since #633 the thing writing
    configs is an agent that never reads one.
    """
    from .service import judge_of

    out = []
    for name, profile in registry.items():
        provider, _model = judge_of(profile)
        if provider != "ollama" and provider not in profile.llm_keys:
            out.append(name)
    return out


def _check_judges(registry: dict[str, Profile]) -> None:
    """Warn about a profile with no key for the provider its L3 runs on.

    Each gateway ingress binds the calling profile (RT #1505), and
    ``resolve_profile_llm`` refuses to bill any key but the profile's own, so
    such a profile's L3 reports ``l3_unavailable`` and block refuses what it
    judges. Since 6.1.0 that includes its TOOL DESCRIPTIONS, which the operator
    used to judge on its behalf — so under ``block`` such a profile is served
    no tool list at all, not merely unjudged responses.

    Still a warning rather than a load error. The profile was already
    non-functional under ``block``, so refusing the file surfaces an existing
    breakage rather than preventing a new one, and a config that never set
    ``llm_keys`` should learn why before it stops loading. What closes the gap
    the warning leaves is ``config_tool`` reporting it in the write result
    (``keyless_profiles``), where the agent that wrote the config will see it.
    """
    from .service import judge_of

    _check_vertex_judges(registry)
    for name in keyless_profiles(registry):
        provider, _model = judge_of(registry[name])
        logger.warning(
            "profile %r judges with provider %r but has no llm_keys.%s: its L3 will "
            "report l3_unavailable, for its tool DESCRIPTIONS as well as its "
            "responses, so under block it is served NO tools — internal:// ones "
            "included. An l3_unavailable verdict is never persisted "
            "either, so it re-runs L1 and L2 over every description on every "
            "list. Add the key, or set defense.provider to one it holds",
            name,
            provider,
            provider,
        )


def _check_vertex_judges(registry: dict[str, Profile]) -> None:
    """Refuse a profile whose L3 runs on vertex with no ``defense.vertex``.

    ``DefenseConfig`` refuses ``provider: vertex`` without a target, but a
    profile that leaves ``defense.provider`` unset inherits
    TRENTINA_MODEL_PROVIDER, which only the loader can see. Unrefused, every
    L3 call that profile made would fail at runtime.
    """
    from .service import judge_of

    for name, profile in registry.items():
        provider, _model = judge_of(profile)
        if provider == "vertex" and profile.defense.vertex is None:
            raise ProfileConfigError(
                f"Profile {name!r} judges with provider 'vertex' (from "
                "TRENTINA_MODEL_PROVIDER) but has no defense.vertex (project, "
                "region). Add defense.vertex, or set defense.provider to another "
                "provider"
            )


def _check_operator(registry: dict[str, Profile], service_identity: str | None) -> None:
    """More than one operator is allowed; which one the gateway IS is not guessed.

    Through 6.3.0 a second written operator was a load error, because the
    operator was also whose key the gateway's own model calls ran on and a
    second one would have made that a matter of file order — the defect #138
    removed. 6.1.0 moved every such call onto the listing profile's own key, so
    nothing bills the operator any more and two agents administering one gateway
    costs nothing (#661).

    What two operators would still leave to dict order is which one the gateway
    binds and reports as ITSELF: the profile in an approved config write's audit
    row, and ``quarantine_stats``' ``perimeter.judge``. So the rule inverts
    rather than disappearing — more than one operator is fine, and more than one
    with no ``gateway.service_identity`` naming one of them is refused. Both
    names are in the message, because the fix is to choose between them and a
    refusal that named neither would not say what to choose from. Defaulting to
    the first instead would be #138 again under a new spelling.

    The setting must name a profile that is here, holds the role, and was
    WRITTEN: a derived federation ingress carries its source's role since 6.0.0
    but is not a profile anybody chose, so it can never be the identity this
    gateway claims.

    The key requirement outlives the reason it was written for. Since 6.1.0 the
    operator pays for nobody else's judging, so a missing key costs only its own
    tools — but the operator's tools are the ADMIN set, served by ``internal://``
    and judged like any other description (only a decoy's are exempt). Under the
    default ``block`` a keyless operator is therefore served no
    ``quarantine_stats``, no ``config_tool`` and no ``reload_profiles``: a
    gateway nobody can repair through the API, when an API is how configs are
    written since #633. Every other keyless profile degrades to something its
    operator can still fix; this one degrades to a hand edit and a restart. So
    it stays a refusal, which on a reload keeps the running config
    (``reload_profiles``) and puts the reason in the one message a person
    running the container is sure to read.

    That reason is per-PROFILE, not per-gateway: each operator reaches the admin
    tools on its own credential and judges its own descriptions on its own key.
    So every written operator is held to it, not only the one the setting names
    — a keyless second operator is an admin seat that cannot administer.
    """
    from .service import judge_of, written_operators

    # WRITTEN profiles only. Since 6.0.0 a derived ingress carries its source's
    # role, so a shared operator profile and its derivation are both operators
    # and counting them would refuse every such file. The derivation is not a
    # second identity; it is the same one reached by a peer.
    operators = sorted(written_operators(registry), key=lambda p: p.name)
    names = [p.name for p in operators]
    if service_identity is not None and service_identity not in names:
        raise ProfileConfigError(
            f"gateway.service_identity names {service_identity!r}, which is not a profile "
            f"in this file with role: operator. It must name one of: "
            f"{', '.join(names) or 'none — no profile declares role: operator'}. A derived "
            f"federation ingress carries its source's role but is not a profile anybody "
            f"wrote, so it can never be the identity this gateway reports as its own"
        )
    if len(operators) > 1 and service_identity is None:
        raise ProfileConfigError(
            f"{len(operators)} profiles declare role: operator ({', '.join(names)}), so "
            f"set gateway.service_identity to whichever one the gateway should bind and "
            f"report as itself — it names the profile in an approved config write's audit "
            f"row and in quarantine_stats' perimeter.judge. More than one operator is "
            f"allowed; picking one of them by file order is not"
        )
    for operator in operators:
        provider, _model = judge_of(operator)
        if provider != "ollama" and provider not in operator.llm_keys:
            raise ProfileConfigError(
                f"operator profile {operator.name!r} judges with provider {provider!r} but "
                f"has no llm_keys.{provider}; its own admin tools are internal:// and are "
                f"judged like any other description, so under block it would be served no "
                f"quarantine_stats, config_tool or reload_profiles and the gateway could "
                f"not be administered through the API. Add the key, or set defense.provider "
                f"to one it holds"
            )


def _gateway_service_identity(gateway: dict[str, Any]) -> str | None:
    """``gateway.service_identity``: a profile name, or None (#661).

    Shape only. Whether the name resolves to a written operator is
    ``_check_operator``'s question, and it cannot be asked here: the profiles do
    not exist yet. A non-string is fatal rather than ignored — a list or a
    mapping here is somebody's idea of naming two identities, and silently
    falling back to the one-operator default would bind a profile they did not
    choose.
    """
    raw = gateway.get("service_identity")
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise ProfileConfigError(
            "gateway.service_identity must be the name of one profile that declares role: operator"
        )
    return raw.strip()


def matrix_other_agents(matrix: dict[str, Any]) -> frozenset[str]:
    """``matrix.other_agent_user_ids``: agents the gateway does not bridge (#264).

    Matrix IDs of agents that are not a profile here (Ashigaru, say), treated
    exactly like another bridged profile's ``public_user_id``: their events
    are dropped and no room holding one is relayed into. Absent is empty. A
    malformed list is fatal, and the error counts entries rather than
    echoing them.
    """
    raw = matrix.get("other_agent_user_ids", [])
    if not isinstance(raw, list) or not all(isinstance(v, str) for v in raw):
        raise ProfileConfigError("matrix.other_agent_user_ids must be a list of Matrix user IDs")
    bad = sum(1 for v in raw if not is_matrix_user_id(v, historical=True))
    if bad:
        raise ProfileConfigError(
            f"matrix.other_agent_user_ids: {bad} entries are not Matrix user IDs"
        )
    return frozenset(raw)


def _check_matrix_networks(registry: dict[str, Profile]) -> None:
    """No two profiles' ``matrix_ingress.source_networks`` overlap (#330).

    The caller's address is the only thing that picks its profile, so an
    address two profiles both claim would be one agent able to act as the
    other, whichever the proxy happened to try first.
    """
    seen: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    for name, profile in sorted(registry.items()):
        if profile.matrix_ingress is None:
            continue
        for net in profile.matrix_ingress.source_networks:
            for other, prior in seen:
                if net.version == prior.version and net.overlaps(prior):
                    raise ProfileConfigError(
                        f"Profiles {other!r} and {name!r}: matrix_ingress.source_networks "
                        f"overlap ({prior} and {net}); one agent per network"
                    )
            seen.append((name, net))


def _check_egress_networks(registry: dict[str, Profile]) -> None:
    """No profile's ``client_egress.source_networks`` reach another's (#442).

    The same rule as ``_check_matrix_networks``, for the same reason: the
    address is what picks the profile. It is also held against the other
    profiles' Matrix networks, because one network is one agent whichever
    listener it calls. A profile may use one network for both of its own.
    """
    claims = [
        (name, block.source_networks)
        for name, profile in sorted(registry.items())
        for block in (profile.client_egress, profile.matrix_ingress)
        if block is not None
    ]
    for name, profile in sorted(registry.items()):
        if profile.client_egress is None:
            continue
        for net in profile.client_egress.source_networks:
            for other, prior_nets in claims:
                if other == name:
                    continue
                for prior in prior_nets:
                    if net.version == prior.version and net.overlaps(prior):
                        raise ProfileConfigError(
                            f"Profiles {other!r} and {name!r}: client_egress.source_networks "
                            f"overlap another profile's network ({prior} and {net}); "
                            "one agent per network"
                        )


def _load_git_remotes(section: Any, registry: dict[str, Profile]) -> dict[str, GitRemote]:
    """Parse ``git_remotes`` and hold every profile's ``git`` block to it (#453).

    Checked here, not where the route is registered, so a reload refuses the
    same file a restart would: a grant for a remote nobody configured would
    otherwise be a token loaded for an upstream that does not exist.

    Raises:
        ProfileConfigError: the section is not a mapping, a name or an entry
            does not validate, a profile names a remote that is not here, or
            shows a namespace that remote does not hide.
    """
    if section is None:
        section = {}
    if not isinstance(section, dict):
        raise ProfileConfigError("git_remotes must be a mapping of remote name to upstream")
    remotes: dict[str, GitRemote] = {}
    for name, body in section.items():
        if not isinstance(name, str) or not GIT_REMOTE_NAME_RE.match(name):
            raise ProfileConfigError("git_remotes: a remote name must match ^[a-z][a-z0-9-]*$")
        if not isinstance(body, dict):
            raise ProfileConfigError(f"git_remotes.{name}: must be a mapping")
        try:
            remotes[name] = GitRemote(**body)
        except ValidationError as exc:
            reasons = "; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'entry'}: {e['msg']}" for e in exc.errors()
            )
            raise ProfileConfigError(f"git_remotes.{name}: {reasons}") from exc
    _check_git_grants(remotes, registry)
    return remotes


def _check_git_grants(remotes: dict[str, GitRemote], registry: dict[str, Profile]) -> None:
    """Hold every profile's ``git`` block to the remotes the file configures.

    Raises:
        ProfileConfigError: a profile names a remote that is not here, or
            shows a namespace that remote does not hide.
    """
    for profile_name, profile in sorted(registry.items()):
        for remote in profile.git:
            if remote not in remotes:
                raise ProfileConfigError(
                    f"Profile {profile_name!r} git names remote {remote!r}, "
                    "which is not a git_remotes entry"
                )
            if set(profile.git[remote].show_refs) - set(remotes[remote].hidden_refs):
                # A namespace the remote never hid shows nothing: a typo that
                # reads as a grant.
                raise ProfileConfigError(
                    f"Profile {profile_name!r} git.{remote}.show_refs lists a "
                    "namespace that remote does not hide"
                )


def _load_egress_upstreams(section: Any, registry: dict[str, Profile]) -> dict[str, EgressUpstream]:
    """Parse ``egress_upstreams`` and hold every profile's ``egress_http`` to it (#511).

    Checked here, not where the route is registered, so a reload refuses the
    same file a restart would: a grant for an upstream nobody configured would
    be a token loaded for a destination that does not exist.

    Raises:
        ProfileConfigError: the section is not a mapping, a name or an entry
            does not validate, or a profile names an upstream that is not here.
    """
    if section is None:
        section = {}
    if not isinstance(section, dict):
        raise ProfileConfigError("egress_upstreams must be a mapping of name to upstream")
    upstreams: dict[str, EgressUpstream] = {}
    for name, body in section.items():
        if not isinstance(name, str) or not GIT_REMOTE_NAME_RE.match(name):
            raise ProfileConfigError("egress_upstreams: a name must match ^[a-z][a-z0-9-]*$")
        if not isinstance(body, dict):
            raise ProfileConfigError(f"egress_upstreams.{name}: must be a mapping")
        try:
            upstreams[name] = EgressUpstream(**body)
        except ValidationError as exc:
            reasons = "; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'entry'}: {e['msg']}" for e in exc.errors()
            )
            raise ProfileConfigError(f"egress_upstreams.{name}: {reasons}") from exc
    for profile_name, profile in sorted(registry.items()):
        _check_egress_grants(profile_name, profile, upstreams)
    return upstreams


def _check_egress_grants(
    profile_name: str, profile: Profile, upstreams: dict[str, EgressUpstream]
) -> None:
    """A profile's ``egress_http`` grants must name a configured upstream, and a
    credential and a token go together (#511)."""
    for upstream_name, grant in profile.egress_http.items():
        upstream = upstreams.get(upstream_name)
        if upstream is None:
            raise ProfileConfigError(
                f"Profile {profile_name!r} egress_http names upstream {upstream_name!r}, "
                "which is not an egress_upstreams entry"
            )
        # An upstream expecting a credential with a grant that names no token
        # would send unauthenticated and hand back the upstream's 401; a grant
        # naming a token for an upstream that injects none would hold a secret
        # never sent. Both are operator mistakes, refused at load.
        if (upstream.credential is not None) != (grant.token_env is not None):
            raise ProfileConfigError(
                f"Profile {profile_name!r} egress_http.{upstream_name}: a token_env and the "
                "upstream's credential must both be set or both absent"
            )


def _check_route_plugins(instances: dict[str, RouteInstance]) -> None:
    """Every ``dist:`` route type an instance names is installed and passes the
    route scan, checked WITHOUT importing it: this runs on a candidate no person
    may have approved yet (#535). Mounting, at startup, imports it."""
    from ..transports.registry import check_route_plugin

    for ref in sorted({i.type for i in instances.values() if ":" in i.type}):
        check_route_plugin(ref)


def _check_route_grants(registry: dict[str, Profile], instances: dict[str, RouteInstance]) -> None:
    """A route grant names only what its instance has: an origin key it
    declares, and a token only where the instance has a ``credential:`` slot to
    send it in. Either mistake would load and quietly do nothing — the token
    above all, since a ``forward`` instance never takes one (#535)."""
    for name, profile in registry.items():
        for key, grant in profile.route_grants.items():
            instance = instances[key]
            if unknown := sorted(set(grant.origins) - set(instance.origins)):
                raise ProfileConfigError(
                    f"profiles.{name}.proxies.{key}: origins {unknown} are not the instance's"
                )
            if grant.token_env is not None and instance.credential is None:
                raise ProfileConfigError(
                    f"profiles.{name}.proxies.{key}: token_env, but the instance has no "
                    "credential: to send it in (a forward instance never takes one)"
                )


def flattened(document: dict[str, Any]) -> Normalized:
    """``proxies:`` read into the blocks the gateway reads (#535), then
    ``extends:`` resolved onto each profile (a2248).

    The one order, for every reader of the file: the loader, the lint and the
    credential replay. Resolving first would merge a base's ``proxies:``
    grant as one opaque entry, so its connect grant's hosts would REPLACE the
    seat's instead of joining them, and each reader would see a different seat.

    Raises:
        ProfileConfigError: as ``proxies.normalize`` and ``profile_extends.resolve``.
    """
    normalized = normalize_proxies(document)
    return replace(normalized, document=resolve_extends(normalized.document))


def load_profiles(path: Path | str) -> GatewayConfig:
    """Load gateway configuration from YAML.

    Returns a ``GatewayConfig`` with typed accessors for profiles,
    llm_providers, and matrix configuration sections.

    Raises:
        ProfileConfigError: file missing, YAML invalid, schema violated, or a
            secret a profile needs (its bearer token, a bridge's tokens, any
            other ``*_env`` it names) is unset, empty or in an unreadable
            ``_FILE``.
    """
    config_path = Path(path)
    if not config_path.is_file():
        raise ProfileConfigError(f"Profiles file not found: {config_path}")

    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProfileConfigError(f"Cannot read profiles file {config_path}: {exc}") from exc

    try:
        cfg_data: Any = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        # The problem and its position only: str(exc) quotes the offending
        # source line, which in this file can be a line holding a secret.
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        problem = getattr(exc, "problem", None) or type(exc).__name__
        # from None: a chained cause would print the snippet in a traceback.
        raise ProfileConfigError(f"Invalid YAML in {config_path}{where}: {problem}") from None

    if duplicates := duplicate_keys(raw_text):
        where = ", ".join(f"{key!r} at line {line}" for key, line in duplicates)
        raise ProfileConfigError(
            f"Duplicate key in {config_path}: {where}. YAML keeps the LAST of a "
            "repeated key and discards the earlier one silently, so the block a "
            "reader sees first is not the block that runs. Delete whichever "
            "should not apply."
        )

    if not isinstance(cfg_data, dict):
        raise ProfileConfigError(f"Profiles file {config_path} must contain a top-level mapping")

    # `proxies:` read into the blocks every rule reads, one home per fact (#535).
    normalized = flattened(cfg_data)
    cfg_data = normalized.document
    _check_route_plugins(normalized.route_instances)

    profiles_section = cfg_data.get("profiles")
    if not isinstance(profiles_section, dict) or not profiles_section:
        raise ProfileConfigError(
            f"Profiles file {config_path} must contain a non-empty 'profiles' mapping"
        )

    # Before a single profile is built: expanding a backend header or URL
    # refuses a reference into this set, and which names are in it is a
    # property of the WHOLE file, not of the profile being built. Collected
    # here rather than as profiles load, which would make the refusal depend
    # on the order profiles appear in. In force for this load only until the
    # load succeeds — `_commit_protected` says why.
    declared = _declared_secret_env_names(cfg_data)
    _refuse_derived_fields(config_path, profiles_section)

    # Read BEFORE the profiles are built, because `_check_operator` needs
    # `service_identity` and it is a registry-wide check. The rest of this
    # section is read again below, where the GatewayConfig is assembled;
    # pulling one value forward is cheaper than moving every setting's
    # defaulting up here, away from the constructor that documents it.
    gateway_section = cfg_data.get("gateway", {})
    if not isinstance(gateway_section, dict):
        gateway_section = {}
    service_identity = _gateway_service_identity(gateway_section)

    with _protecting(declared, config_path):
        registry: dict[str, Profile] = {
            name: _build_profile(name, body) for name, body in profiles_section.items()
        }
        # Derived BEFORE every registry-wide check, so an ingress is held to the
        # audience rule, the judge rule and the rest exactly as a written
        # profile is. A derived name that collides with a written one is
        # refused rather than silently winning either way.
        _add_derived_ingresses(registry)
        _check_operator(registry, service_identity)
        _check_federation_internal_surface(registry)
        _check_federation_audience(registry)
        _check_judges(registry)
        _check_matrix_networks(registry)
        _check_egress_networks(registry)
        _check_route_grants(registry, normalized.route_instances)
        git_remotes = _load_git_remotes(cfg_data.get("git_remotes"), registry)
        egress_upstreams = _load_egress_upstreams(cfg_data.get("egress_upstreams"), registry)

    _commit_protected(declared)

    logger.info(
        "gateway: loaded %d profile(s): %s",
        len(registry),
        ", ".join(sorted(registry)),
    )

    llm_section = cfg_data.get("llm_providers", {})
    matrix_section = cfg_data.get("matrix", {})
    if isinstance(matrix_section, dict):
        matrix_other_agents(matrix_section)  # validated here, bound at startup
    return GatewayConfig(
        profiles=registry,
        llm_providers=llm_section if isinstance(llm_section, dict) else {},
        matrix=matrix_section if isinstance(matrix_section, dict) else {},
        git_remotes=git_remotes,
        egress_upstreams=egress_upstreams,
        route_instances=normalized.route_instances,
        deprecated_keys=normalized.older_spelling,
        service_identity=service_identity,
        session_ttl_seconds=float(gateway_section.get("session_ttl_seconds", 300.0)),
        max_sessions_per_profile=int(gateway_section.get("max_sessions_per_profile", 10)),
        # Clamped at load rather than at use, so what the file says and what
        # the gateway will do cannot differ (see approver.clamped_enrol_window).
        approval_enrol_window_seconds=clamped_enrol_window(
            float(
                gateway_section.get("approval_enrol_window_seconds", DEFAULT_ENROL_WINDOW_SECONDS)
            )
        ),
    )


@dataclass(frozen=True)
class ActiveConfig:
    """What the running gateway loaded, and what it wired at startup.

    ``config.profiles`` is the SAME dict object every route handler, the
    compression module and the circuit-breaker wiring were handed at startup,
    and each of them reads it per request. Mutating that dict in place is
    therefore the whole swap — nothing has to be re-registered. Replacing it
    with a new dict would leave every holder pointing at the old one, which is
    exactly the silent no-op this machinery exists to prevent.

    The remaining fields record what CANNOT be changed by a reload, because
    they were bound into closures when the routes were registered: the LLM
    provider set, and whether the alert, matrix and OAuth routes exist at all.
    A reload compares against them so it can say what it did not apply, instead
    of reporting success over a change that went nowhere. The client-egress
    listener is in this set too: it is a second socket, bound before serving,
    and only when some profile asked for it. OAuth is in this set
    because the provider and its authorization-server routes bind at startup —
    turning ``oauth.enabled`` on for a profile in the YAML and reloading cannot
    conjure a provider that boot did not build. The ``/proxy/git`` route (#453) is
    registered only when the file had a ``git_remotes`` section at startup;
    once it is, the remotes and every profile's ``git`` block are read per
    request and so do reload.
    """

    path: Path
    config: GatewayConfig
    llm_providers: dict[str, Any]
    alert_route_registered: bool
    oauth_route_registered: bool
    #: The perimeter routes and listeners mounted at startup, by name (#535).
    #: A route the file gains later is not served until a restart.
    routes_mounted: frozenset[str] = frozenset()
    #: The extra backend-OAuth callback paths mounted at startup (#725). A
    #: path a backend's ``auth.callback_url`` gains later is not served until
    #: a restart, and a reload says so rather than reporting success.
    backend_callback_paths: frozenset[str] = frozenset()

    @property
    def egress_listener_configured(self) -> bool:
        """Whether the CONNECT listener binds: a profile asked for it (#442)."""
        return "egress" in self.routes_mounted


_active: ActiveConfig | None = None


def mounted_callback_paths(config: GatewayConfig) -> frozenset[str]:
    """The extra backend-OAuth callback paths ``config`` mounts (#725): the one
    predicate the routes are mounted by, so the two cannot disagree."""
    from .backend_oauth import callback_paths

    return callback_paths(config.profiles.values())


def mounted_routes(config: GatewayConfig, providers: dict[str, Any]) -> frozenset[str]:
    """The perimeter routes and listeners ``config`` mounts, by name: the one
    predicate the registry mounts by, so the two cannot disagree."""
    from ..transports.registry import configured, listener_configured, plugin_types

    routes = {
        name
        for name in ("http", "git", "llm", "matrix", "forward")
        if configured(name, config, providers)
    }
    listener = {"egress"} if listener_configured(config) else set()
    plugins = {ref.partition(":")[2] for ref in plugin_types(config)}
    return frozenset(routes | listener | plugins)


def register_active_config(
    path: Path,
    config: GatewayConfig,
    llm_providers: dict[str, Any] | None = None,
    oauth_route_registered: bool = False,
) -> None:
    """Record the running configuration so it can be reloaded in place.

    Called once at startup, after the routes are registered, and again by
    each successful reload.
    """
    global _active
    _active = ActiveConfig(
        path=path,
        config=config,
        llm_providers=llm_providers if llm_providers is not None else {},
        alert_route_registered=any(p.alert_ingress is not None for p in config.profiles.values()),
        oauth_route_registered=oauth_route_registered,
        routes_mounted=mounted_routes(config, llm_providers or {}),
        backend_callback_paths=mounted_callback_paths(config),
    )


def get_active_config() -> ActiveConfig | None:
    """Return the running configuration, or None if the gateway is not up."""
    return _active


def replace_active_config(config: GatewayConfig) -> None:
    """Swap the scalar config after a reload, keeping the startup wiring facts.

    Raises:
        RuntimeError: no active config; a reload cannot precede startup.
    """
    global _active
    if _active is None:
        raise RuntimeError("replace_active_config called before register_active_config")
    _active = ActiveConfig(
        path=_active.path,
        config=config,
        llm_providers=_active.llm_providers,
        alert_route_registered=_active.alert_route_registered,
        oauth_route_registered=_active.oauth_route_registered,
        routes_mounted=_active.routes_mounted,
        backend_callback_paths=_active.backend_callback_paths,
    )


def reset_active_config() -> None:
    """Forget the running configuration (for testing)."""
    global _active
    _active = None
