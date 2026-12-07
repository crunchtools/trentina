"""The MCP transport and the gateway's JSON-RPC surface.

Trentina 3.0's one in-tree transport. ``route_jsonrpc`` dispatches a profile's
JSON-RPC (``initialize`` / ``ping`` / ``tools/list`` / ``tools/call``, and
``trentina/attest`` on a federation ingress, #640), and a
``tools/call`` runs through ``orchestrator.crossing`` driving this module's
``McpServerFace`` + ``McpDispatch``:

* ``McpServerFace.parse``   — resolve the target, re-check the allowlist, answer
  a decoy or ``read_part`` here, resolve the mode and preprocess switch,
  normalize the arguments, and run the argument guards. The REQUEST edge.
* ``McpDispatch.carry``      — ``_dispatch`` (remote backend or internal
  tool), with the backend-error refusal.
* ``McpServerFace.deliver`` — the response guards, then the RESPONSE edge as
  stages (``_assemble``: Arrived → Transformed → Judged → disposed), with the
  one audit row written by ``_finish_delivery``.
* ``McpServerFace.wrap``    — the JSON-RPC success envelope.

``_assemble`` runs the response edge over ``core.stages``; the paged branch
delegates to ``parts._hold_paged`` / ``parts._deliver_part`` until a later PR
collapses the two paging holds into one Part mechanism. The hand-rolled
``gateway/router.py`` that owned this path was deleted in PR3b (Trentina 3.0
Phase 7); the ``tools/list`` aggregate it held is in ``gateway/aggregate.py``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

# This transport owns the gateway's ``tools/call`` path; its collaborators are
# imported from their own gateway modules. This is the one place the transport
# layer couples to the gateway's internals.
from mcp_types.version import (
    HANDSHAKE_PROTOCOL_VERSIONS,
    LATEST_HANDSHAKE_VERSION,
)

from .. import __version__
from ..core.stages import Arrived, Assembled, IngressDecision, Transformed
from ..defense import Provenance
from ..errors import ModeNotPermittedError, TransformNotPermittedError
from ..gateway import (
    aggregate,
    attestation,
    audit,
    discovery,
    field_select,
    gatekeeper,
    paging,
    parts,
    request_edge,
    results,
    session_marks,
    tool_pins,
    vsa,
)
from ..gateway.backend import cache_owner, cached_tool, call_backend_tool, loggable_tool
from ..gateway.context import (
    PartsOffer,
    current_call,
    current_federated_verdict,
    current_select,
    current_session,
    profile_context,
)
from ..gateway.decoy import leaked_tokens
from ..gateway.destination import Destination, destination_of
from ..gateway.errors import NEEDS_AUTH_REASON, NEEDS_AUTH_SECONDARY_REASON, BackendCallError
from ..gateway.filter import filter_tools
from ..gateway.guards import _response_text as _response_guard_text
from ..gateway.guards import check_response_guards
from ..gateway.internal import call_internal_tool
from ..gateway.internal_edge import READ_NEXT_KEY
from ..gateway.modes_policy import (
    MODE_PARAM,
    effective_mode,
    mode_instructions,
    policy_for,
    resolve_call,
    resolve_preprocess,
    resolve_select,
)
from ..gateway.names import NAMESPACE_SEP, served_name
from ..gateway.parts import _part_reader
from ..gateway.service import judge_stamp
from ..gateway.sessions import session_registry
from ..gateway.surface import held_total, wire_bytes, wire_digest
from ..gateway.transform import transform_response
from ..logsafe import exc_kind, redact_source
from ..modes import refusal_body
from ..orchestrator import crossing, judge_response
from ..outcomes import Outcome, classify_exception
from ..perimeter_db import perimeter_stamp
from ..reserved import PINS_KEY, REFUSAL_KEY, WARNING_KEY, with_stripped
from ..transforms.policy import PREPROCESS_PARAM
from .base import Dispatch, Early, Face, Transport
from .jsonrpc import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_METHOD_NOT_FOUND,
    _err,
    _ok,
    _refused,
    _response_guard_refusal,
)

if TYPE_CHECKING:
    from ..gateway.args import Normalized
    from ..gateway.backend import BackendCall
    from ..gateway.profile import Backend, Profile
    from ..gateway.transform import TransformOutcome
    from ..modes import Mode, ModePolicy
    from ..transforms.policy import PreProcessPolicy

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class McpCrossing:
    """One ``tools/call`` request's context: who, which JSON-RPC id, what params.

    Built by ``router._route_tools_call`` for an ``orchestrated`` profile and
    handed to ``crossing``. ``params`` has already been checked to be a mapping
    and is not a discovery/``call_tool`` meta name (those are answered before
    the crossing), so it is exactly what ``router._tools_call`` receives.
    """

    profile: Profile
    req_id: Any
    params: dict[str, Any]


@dataclass(frozen=True)
class McpParsed:
    """A resolved, guarded, normalized ``tools/call`` ready to carry.

    Everything ``_dispatch`` and ``_deliver`` need, resolved once on the
    request edge: the routed backend and tool, the forwarded arguments, the
    resolved mode policy / mode / extraction prompt, the preprocess policy and
    switch, the normalization record, and where the call was pointed.
    """

    backend_name: str
    tool_name: str
    backend: Backend
    forwarded: dict[str, Any]
    policy: ModePolicy
    mode: Mode
    prompt: str | None
    preprocess: PreProcessPolicy
    requested: Any
    minify: bool | None
    normalized: Normalized
    dest: Destination | None
    # The ``trentina_select`` paths (#915), or None for a call without one.
    select: tuple[tuple[str, ...], ...] | None = None


@dataclass(frozen=True)
class McpCarried:
    """What the carrier brought back: the raw backend result and its start time.

    ``t0`` is set the instant before the dispatch (as in ``router._tools_call``)
    so the response edge's audit row measures the same wall clock the
    hand-rolled path did.
    """

    call_result: Any
    t0: float


def _result_document(call_result: Any) -> str:
    """The raw result as one text blob for the semantic response guard.

    The same text the literal response guard read (every text block joined, and
    an embedded ``resource``'s ``text``), plus each resource's OTHER delivered
    fields (``uri``, ``mimeType``) and the structured content, every piece
    serialized — so the judge sees everything the agent would receive, not only
    the joined text. ``_response_text`` reads only a resource's ``text``, but
    the agent is handed the whole resource dict; a backend could hide
    policy-restricted data (a credential in a resource ``uri``) in a field that
    extractor drops, so those fields are judged too. Empty when the result
    carries nothing to judge.
    """
    parts: list[str] = []
    text = _response_guard_text(call_result.content)
    if text:
        parts.append(text)
    for block in call_result.content or []:
        if not isinstance(block, dict) or block.get("type") != "resource":
            continue
        resource = block.get("resource")
        if not isinstance(resource, dict):
            continue
        # Everything delivered except the ``text`` already joined above — the
        # ``uri`` and ``mimeType`` the agent also sees. ``_has_uninspectable_content``
        # has already refused any resource carrying a binary ``blob``.
        meta = {k: v for k, v in resource.items() if k != "text"}
        if meta:
            parts.append(json.dumps(meta, sort_keys=True, ensure_ascii=False, default=str))
    structured = call_result.structured_content
    if structured is not None:
        parts.append(json.dumps(structured, sort_keys=True, ensure_ascii=False, default=str))
    return "\n".join(parts)


def _has_uninspectable_content(call_result: Any) -> bool:
    """True when any content block carries something the judge cannot read as text.

    The judge reads only text — a ``text`` block whose ``text`` is a string, or
    a ``resource`` block that is a text resource we can read whole. Every other
    block (an image, audio, a binary resource ``blob``, a ``resource_link``, an
    unknown type, a non-dict shape, or a ``text``/``resource`` block too
    malformed to read) is content the operator's policy cannot be checked
    against, so a guarded response holding any is failed closed — refused —
    rather than judged on the text around it. An allowlist, not a denylist: a
    block we do not explicitly read as text fails closed, so neither a new MCP
    block type nor a malformed block can open a hole here.
    """
    for block in call_result.content or []:
        if not isinstance(block, dict):
            return True
        kind = block.get("type")
        if kind == "text":
            # Inspectable only when the text is actually a string: a missing or
            # non-string ``text`` extracts to nothing, which would reach the
            # judge as an empty document and pass the policy unchecked.
            if isinstance(block.get("text"), str):
                continue
            return True
        if kind == "resource":
            resource = block.get("resource")
            # A text resource we can read whole: a dict, a string ``text``, and
            # no binary ``blob``. Its ``uri``/``mimeType`` are judged by
            # ``_result_document``; a ``blob`` is binary the judge cannot read.
            if (
                isinstance(resource, dict)
                and isinstance(resource.get("text"), str)
                and "blob" not in resource
            ):
                continue
            return True
        return True
    return False


def _federated_continuation(
    profile: Profile,
    backend: Backend,
    backend_name: str,
    tool_name: str,
    call_result: BackendCall,
    result: dict[str, Any],
    *,
    mode: Mode,
    prompt: str | None,
    provenance: Provenance,
    reduced: TransformOutcome | None,
    arrived: Arrived,
) -> dict[str, Any]:
    """Hold a federated peer's remaining parts and mark the delivered part 1 (#592, B2).

    A federated peer delivered part 1 (judged by the caller) and holds the rest
    under its own handle, named in ``call_result.meta._trentina_part``. Hold a
    proxy under that handle and attach OUR continuation marker to ``result``, so
    the agent's ``read_part`` forwards to the peer rather than the rest being
    orphaned. Part 1 was under ``whole_tokens``, so it was never re-paged — no
    double paging. Returns ``result`` unchanged when the response is not a
    federated peer's paged part, or when this profile cannot read a part 2.
    """
    if backend.federated is None:
        return result
    secondary = paging.federated_secondary(backend_name, call_result.meta)
    reader = _part_reader(profile)
    if secondary is None or reader is None:
        return result
    paged = paging.hold_federated(
        paging.Origin(
            profile=profile.name,
            backend=backend_name,
            tool=tool_name,
            label=served_name(profile, backend_name, tool_name) or tool_name,
            is_error=arrived.is_error,
            acted=arrived.acted,
        ),
        secondary,
        mode=effective_mode(profile, mode),
        prompt=prompt,
        provenance=provenance,
        l3_context=results._l3_context(backend, reduced)
        if reduced is not None
        else backend.l3_briefing,
        hidden=reduced.hidden if reduced is not None else None,
    )
    if paged is None:
        return result
    paged.delivered.add(1)
    marker = paging.marker(paged, 1)
    marker[READ_NEXT_KEY] = paging.footer(paged, 1, reader)
    return paging.with_part_marker(result, marker, reader=reader)


#: The untrusted reasons worth a log line (#592, D2a): the rest — absent, a
#: hash/mode mismatch, a stale assertion — re-judge quietly. `judge_mismatch`
#: is here because the judge is pinned SEPARATELY from the perimeter stamp
#: precisely to catch a peer that swapped to a weaker L3 (`vsa.check_trust`),
#: which is no quieter an event than swapping its L2.
_LOGGED_UNTRUSTED = frozenset({"bad_signature", "stamp_mismatch", "judge_mismatch"})

#: (profile, backend, reason, stamp) a mismatch was already warned for, so a
#: peer that changed its policy warns once rather than on every call. A
#: log-dedup; dropped and re-warned once if it grows past this many entries.
_WARNED_STAMPS_MAX = 4096
_warned_stamps: set[tuple[str, str, str, str]] = set()

#: The reasons deduped by the PEER's stamp rather than logged every time.
_DEDUPED_UNTRUSTED = frozenset({"stamp_mismatch", "judge_mismatch"})


def _log_untrusted(
    profile: Profile, backend_name: str, reason: str, envelope: Any, public_key: str
) -> None:
    """Note why a federated response was NOT trusted and will be re-judged (#592).

    A bad signature (a peer whose key does not verify), a stamp mismatch (the
    secondary changed its L2 policy and the operator has not re-pinned) and a
    judge mismatch (it changed its L3 — the reason the judge is pinned apart
    from the stamp) are logged. Everything else is the quiet common case.

    The two mismatches dedupe on the PEER's stamp, not on the pin: keying on
    the pin warned once per pin for the life of the process, so a peer that
    drifted twice was reported once. The backend name is config, not
    caller-chosen, so it is loggable; the peer's own text never is, which is
    why its stamp is a dedup key here and not part of the message.
    """
    if reason not in _LOGGED_UNTRUSTED:
        return
    if reason in _DEDUPED_UNTRUSTED:
        # Only here: `_peer_stamp` verifies the envelope a SECOND time, and the
        # other reasons neither need it nor (for a bad signature) could use it.
        key = (profile.name, backend_name, reason, _peer_stamp(envelope, reason, public_key))
        if key in _warned_stamps:
            return
        # A log-dedup, not state anything reads: if it grows past a sane bound
        # (many distinct stamps over a long uptime) drop it and re-warn once,
        # rather than leak memory.
        if len(_warned_stamps) >= _WARNED_STAMPS_MAX:
            _warned_stamps.clear()
        _warned_stamps.add(key)
    logger.info(
        "gateway: federated verdict not trusted profile=%s backend=%s reason=%s",
        profile.name,
        backend_name,
        reason,
    )


def _peer_stamp(envelope: Any, reason: str, public_key: str) -> str:
    """The stamp or judge the PEER claimed, for the log dedup only.

    Read by verifying the envelope a second time, which happens only on the
    two mismatch paths: `check_trust` does not hand back an assertion it
    refused, and a caller that received one would be holding a verdict it was
    told not to use. Signature-verified, so this is the peer's own signed
    claim and not an unauthenticated string — and it is never logged, only
    hashed into the dedup key.
    """
    assertion = vsa.verify_assertion(envelope, public_key)
    if assertion is None:
        return ""
    field = "judge" if reason == "judge_mismatch" else "perimeter_stamp"
    return str(assertion.get(field) or "")


def _deliver_trusted(
    arrived: Arrived,
    call_result: BackendCall,
    verdict: dict[str, Any],
    *,
    mode: Mode,
    policy: ModePolicy | None,
    stripped: int,
    ok: Outcome,
) -> Assembled:
    """Deliver a response on the peer's TRUSTED verdict, the layers not re-run
    (#592, D2a). Clean → delivered; flagged under block → refused as a defense
    block would; flagged under flag → delivered with the warning the verdict's
    closed fields state. The transform is skipped too, so nothing unjudged is
    reshaped before delivery.

    The warning is RE-PROJECTED through ``vsa.verdict_summary`` instead of
    copied out of the assertion. The peer signed that mapping, but the peer
    also chose its contents, and the rule is that a warning an agent reads
    carries gateway-authored fields only: re-projecting keeps the closed set
    and drops anything else it put there.

    ``flagged_by`` is already None or one of the three layer names:
    ``_federated_trust`` re-judges instead of reaching here when it is anything
    else. It must not be narrowed to None locally — an unknown layer read as
    "not flagged" would deliver, under block, content whose own signed verdict
    says a layer flagged it.

    No warning BLOCK is appended. The peer appended its own before signing, so
    it is inside ``content_sha256`` and already in ``arrived.content_blocks``;
    a second would tell the agent twice and deliver bytes the digest does not
    cover."""
    summary = vsa.verdict_summary(verdict, str(verdict.get("mode") or mode.value))
    flagged_by = summary["flagged_by"]
    warning = {k: v for k, v in summary.items() if k != "mode"} if flagged_by else None
    result: dict[str, Any] = {"content": arrived.content_blocks, "isError": arrived.is_error}
    if arrived.structured is not None:
        result["structuredContent"] = arrived.structured
    if flagged_by and mode.value == "block":
        refusal = refusal_body(
            f"flagged by {flagged_by}", mode, flagged_by=str(flagged_by), policy=policy
        )
        blocked = results._blocked_result(
            IngressDecision(warning=warning, blocked=True, refusal=refusal)
        )
        return Assembled(
            results._executed(blocked, call_result.is_error) if arrived.acted else blocked,
            Outcome.BLOCKED_DEFENSE,
            f"trusted federated verdict: flagged by {flagged_by}",
            warning=warning,
            stripped=stripped,
        )
    if warning is not None:
        result[WARNING_KEY] = warning
    return Assembled(result, ok, warning=warning, stripped=stripped)


#: The peer's tool a primary names when a peer backend needs a sign-in.
_BACKEND_AUTH_TOOL = "backend_auth_tool"


def _peer_refusal(backend: Backend, call_result: BackendCall) -> dict[str, Any] | None:
    """The refusal a federated peer mirrored into ``_meta``, if there is one."""
    if backend.federated is None:
        return None
    meta = call_result.meta if isinstance(call_result.meta, dict) else None
    refusal = meta.get(REFUSAL_KEY) if meta else None
    return refusal if isinstance(refusal, dict) else None


def _federated_needs_auth_refusal(
    profile: Profile,
    backend: Backend,
    backend_name: str,
    call_result: BackendCall,
    *,
    stripped: int,
) -> Assembled | None:
    """A federated peer has no grant for the profile this primary calls it as.

    Authored here for the same reason as the hold refusal, and because only this
    gateway knows what the peer's ``backend_auth`` is served as: the peer's own
    wording names a tool that, here, signs in to something else. Nothing of the
    peer's reaches this text, since it skips the layers. ``status`` names the
    backend, through the pipeline.
    """
    refusal = _peer_refusal(backend, call_result)
    if refusal is None or refusal.get("reason") != NEEDS_AUTH_REASON:
        return None
    tool = served_name(profile, backend_name, _BACKEND_AUTH_TOOL)
    if tool is None:
        fix = (
            "Its sign-in tool is not available here: the secondary's ingress must "
            f"list {_BACKEND_AUTH_TOOL}, and this gateway must approve it."
        )
    else:
        fix = (
            f'Call {tool} with action="status" to see which backend needs it, then '
            'action="start" for that backend, and send the link it returns to your human.'
        )
    detail = f"This tool's backend on {backend_name!r} is not authorized for this gateway's link."
    result = {
        "content": [
            {
                "type": "text",
                "text": f"[TRENTINA] Refused ({NEEDS_AUTH_SECONDARY_REASON}). {detail} {fix}",
            }
        ],
        "isError": False,
        REFUSAL_KEY: {
            "reason": NEEDS_AUTH_SECONDARY_REASON,
            "detail": detail,
            "alternatives": [],
        },
    }
    return Assembled(result, Outcome.NEEDS_AUTH, stripped=stripped)


def _federated_hold_refusal(
    backend: Backend, call_result: BackendCall, *, stripped: int
) -> Assembled | None:
    """A federated peer refused the call with its pin CALL GATE (#592, E1c).

    The secondary's gate (#469) returns ``tool_held`` as a result-shaped refusal;
    its root ``_trentina_refusal`` does not survive the SDK, so the peer mirrors
    the closed reason into ``_meta`` (``_mirror_refusal_meta``). Read it BEFORE
    the transform — otherwise the peer's "[TRENTINA] Refused" text is judged as
    content and relayed. Match the reason by its exact closed code, never the
    ``detail``, and author our OWN refusal so the agent reads primary words.
    Only a federated backend; a non-federated one never sets ``backend.federated``.
    """
    refusal = _peer_refusal(backend, call_result)
    if refusal is None or refusal.get("reason") != tool_pins.TOOL_HELD_REASON:
        return None
    result = {
        "content": [
            {
                "type": "text",
                "text": (
                    "[TRENTINA] Refused (tool_held_secondary). The tool is held pending "
                    "operator approval on the secondary gateway."
                ),
            }
        ],
        "isError": False,
        REFUSAL_KEY: {
            "reason": tool_pins.TOOL_HELD_SECONDARY_REASON,
            "detail": "held on the secondary, awaiting approval",
            "alternatives": [],
        },
    }
    return Assembled(result, Outcome.DENIED_GUARD, stripped=stripped)


async def _first_part_or_refusal(
    profile: Profile,
    backend: Backend,
    backend_name: str,
    tool_name: str,
    paged: paging.Paged,
    arrived: Arrived,
    call_result: BackendCall,
    *,
    prompt: str | None,
    policy: ModePolicy | None,
    stripped: int,
) -> Assembled:
    """Part 1 of a response this gateway cut — unless the PEER cut it first.

    A response carrying a peer part marker must not be re-cut: what arrived is
    the peer's part 1, and the rest live on the peer behind a handle only
    `_federated_continuation` can proxy. Cutting again returns before that
    proxy is built, so the agent was handed "part 1 of 2" and told part 2 was
    the last while the peer's parts 2..n were orphaned — and, now that the
    peer's own reader is withheld, unreachable. Under block it was silent.

    It happens only when this gateway's whole-response budget is SMALLER than
    the peer's part size, which is a configuration to fix rather than a
    response to mangle. `_federated_recut_refusal` names the knob.
    """
    if paging.federated_secondary(backend_name, call_result.meta):
        return _federated_recut_refusal(
            profile, backend_name, tool_name, paged, arrived, call_result, stripped
        )
    first = await parts._deliver_part(
        profile,
        paged,
        1,
        mode=paged.mode,
        prompt=prompt,
        policy=policy or policy_for(profile, backend, tool_name),
    )
    first.stripped = stripped
    return first


def _federated_recut_refusal(
    profile: Profile,
    backend_name: str,
    tool_name: str,
    paged: paging.Paged,
    arrived: Arrived,
    call_result: BackendCall,
    stripped: int,
) -> Assembled:
    """Refuse a peer's part this gateway cannot judge whole (#592, B2).

    Why, and when it happens: `_first_part_or_refusal`.
    """
    paging.release(paged)
    message = "a federated part is larger than this gateway can judge in one call"
    audit._audit(profile.name, backend_name, tool_name, Outcome.DENIED_GUARD, 0, message)
    logger.warning(
        "gateway: profile=%s backend=%s a federated part exceeds this gateway's "
        "whole-response budget, so it cannot be judged whole and re-cutting it would "
        "orphan the peer's remaining parts. Raise TRENTINA_PART_TOKENS here to at "
        "least the peer's, or lower the peer's",
        profile.name,
        backend_name,
    )
    refused = {
        "content": [
            {
                "type": "text",
                "text": (
                    "[TRENTINA] Refused (federated_part_oversize). The secondary gateway "
                    "delivers this response in parts larger than this gateway can judge "
                    "in one call, so no part of it is delivered. An operator must align "
                    "the two gateways' part budgets."
                ),
            }
        ],
        "isError": False,
        REFUSAL_KEY: {
            "reason": "federated_part_oversize",
            "detail": message,
            "alternatives": [],
        },
    }
    return Assembled(
        results._executed(refused, call_result.is_error) if arrived.acted else refused,
        Outcome.DENIED_GUARD,
        message,
        stripped=stripped,
    )


def _selected(
    arrived: Arrived,
    paths: tuple[tuple[str, ...], ...] | None,
    call_result: BackendCall,
    ok: Outcome,
) -> Assembled | Arrived:
    """A ``trentina_select`` applied to an arrived result (#915).

    ``arrived`` unchanged without a select, and for a backend error, whose
    text is judged and delivered whole so the agent learns why the call
    failed.

    An ``Assembled`` when the call is answered here: the projection, every
    leaf a typed value, delivered without the layers; or a refusal when the
    result is not one JSON document. Otherwise the ``Arrived`` the rest of the
    response edge judges: the projection as one text block and nothing else,
    so what the layers read is exactly what is delivered and a flagged field
    nobody selected is in neither.
    """
    if paths is None or arrived.is_error:
        return arrived
    try:
        projection = field_select.project(
            field_select.document_of(arrived.content_blocks, arrived.structured), paths
        )
    except ValueError as exc:
        current_select.set(field_select.REFUSED)
        refused = results._select_refusal(str(exc))
        return Assembled(
            results._executed(refused, call_result.is_error) if arrived.acted else refused,
            Outcome.DENIED_RESPONSE_GUARD,
            f"trentina_select: {exc}",
            stripped=arrived.stripped,
        )
    block = {"type": "text", "text": projection.text}
    if projection.safe:
        # Returned before ``parts._hold_paged``: nothing here is paged, so only
        # the backend response cap bounds what an unjudged projection carries.
        current_select.set(field_select.UNJUDGED)
        return Assembled(
            {"content": [block], "isError": call_result.is_error}, ok, stripped=arrived.stripped
        )
    current_select.set(field_select.JUDGED)
    return replace(arrived, content_blocks=[block], structured=None)


def _federated_early(
    profile: Profile,
    backend: Backend,
    backend_name: str,
    arrived: Arrived,
    call_result: BackendCall,
    *,
    mode: Mode,
    policy: ModePolicy,
    stripped: int,
    ok: Outcome,
) -> Assembled | None:
    """The federated response-edge early exits, checked before the transform
    (#592): the peer's closed ``tool_held`` (E1c) and ``needs_auth`` refusals
    mapped to our own words, then the peer's trusted signed verdict (D2a). None
    when none applies and the local pipeline must run."""
    held = _federated_hold_refusal(backend, call_result, stripped=stripped)
    if held is not None:
        return held
    needs_auth = _federated_needs_auth_refusal(
        profile, backend, backend_name, call_result, stripped=stripped
    )
    if needs_auth is not None:
        return needs_auth
    return _federated_trust(
        profile,
        backend,
        backend_name,
        arrived,
        call_result,
        mode=mode,
        policy=policy,
        stripped=stripped,
        ok=ok,
    )


def _federated_trust(
    profile: Profile,
    backend: Backend,
    backend_name: str,
    arrived: Arrived,
    call_result: BackendCall,
    *,
    mode: Mode,
    policy: ModePolicy | None,
    stripped: int,
    ok: Outcome,
) -> Assembled | None:
    """Trust a federated peer's signed verdict and SKIP the primary's L1/L2/L3
    (#592, D2a), or None to re-judge locally (fail-closed).

    Only for a federated backend whose ``trust_verdict`` pins the secondary's key
    and perimeter stamp. The assertion (in ``call_result.meta`` — B2's channel)
    must verify against that key, bind to the delivered bytes and the pinned
    stamp, match the resolved mode and be fresh; any shortfall re-judges, with
    the reason logged by kind. A trusted response skips the transform too:
    transformed bytes nobody judged are what the layer contract forbids.
    """
    federated = backend.federated
    if federated is None or federated.trust_verdict is None:
        return None
    tv = federated.trust_verdict
    envelope = call_result.meta.get(vsa.VSA_KEY) if isinstance(call_result.meta, dict) else None
    resolved = effective_mode(profile, mode)
    assertion, reason = vsa.check_trust(
        envelope,
        public_key=tv.public_key,
        content_sha256=vsa.content_digest(
            arrived.content_blocks, arrived.structured, arrived.is_error
        ),
        perimeter_stamp=tv.perimeter_stamp,
        judge=tv.judge,
        mode=resolved.value,
        now=int(time.time()),
    )
    if assertion is None:
        current_federated_verdict.set(reason)
        _log_untrusted(profile, backend_name, reason, envelope, tv.public_key)
        return None
    verdict = assertion["verdict"]
    # A layer name this gateway does not know is a verdict it cannot read, and
    # the peer chose the string. Reading an unknown layer as "not flagged"
    # would deliver, under block, content whose own signed verdict says a layer
    # flagged it — a sanitization turned into a bypass. Read through
    # `verdict_summary`, which types the field: a signed `["L1"]` would
    # otherwise raise TypeError out of the membership test.
    flagged_by = vsa.verdict_summary(verdict, resolved.value)["flagged_by"]
    if verdict.get("flagged_by") is not None and flagged_by not in vsa.LAYER_NAMES:
        current_federated_verdict.set(vsa.UNINTERPRETABLE)
        _log_untrusted(profile, backend_name, vsa.UNINTERPRETABLE, envelope, tv.public_key)
        return None
    # An INCOMPLETE secondary judgment is never trust-delivered (#592): a gap, an
    # oversize refusal or unread binary means the secondary could not fully read
    # the content, and whether that is acceptable is THIS primary's policy
    # (TRENTINA_REQUIRE_L2/L3, the mode's handling of gaps) — which the trust
    # path does not consult. Re-judge locally so the primary's own policy
    # decides, instead of delivering clean on the peer's weaker gap handling.
    if verdict.get("gaps") or verdict.get("oversize") or verdict.get("unread_kinds"):
        current_federated_verdict.set(vsa.INCOMPLETE)
        return None
    current_federated_verdict.set(vsa.TRUSTED)
    return _deliver_trusted(
        arrived,
        call_result,
        verdict,
        mode=resolved,
        policy=policy,
        stripped=stripped,
        ok=ok,
    )


#: Profiles already told their responses cannot be canonicalized. A log-dedup,
#: nothing reads it; bounded by the number of profiles.
_UNDIGESTABLE_SEEN: set[str] = set()


def _federated_vsa(
    profile: Profile,
    result: dict[str, Any],
    *,
    blocks: list[Any] | None,
    structured: Any,
    is_error: bool,
    warning: dict[str, Any] | None,
    mode: Mode,
) -> dict[str, Any]:
    """Attach the ingress's signed verdict assertion to a delivered federated
    response (#592, D1), when this profile is a federation ingress with a
    signing key.

    The assertion binds the signature to the delivered bytes (``content_digest``
    over the blocks, structured content and ``isError``, never the warning key
    or ``_meta``) and to the perimeter stamp, so a primary that pins the public
    key and the stamp can trust the scan instead of re-judging (D2a). Emitted
    only here, on the clean-or-flagged DELIVERED path where the layers ran —
    never on a blocked or redacted response, which returned earlier, and never
    for an internal tool, which is judged at its own ingress. Returns ``result``
    unchanged for a profile that is not a signing federation ingress.

    ``blocks`` must be the DELIVERED content, which is why the call site passes
    ``result["content"]`` after ``_attach_warning`` rather than the transformed
    list it started from. ``_attach_warning`` rebinds ``result["content"]`` to a
    new list with the ``[TRENTINA WARNING]`` block appended: digesting the list
    before it signed N blocks while N+1 went on the wire, so every flagged
    response was ``hash_mismatch`` at the primary — silently re-judged, and
    audited as the one symptom docs/federation.md tells an operator means a pin
    has quietly stopped matching.
    """
    federation = profile.federation
    if federation is None or federation.secondary_key is None:
        return result
    digest = vsa.content_digest(blocks, structured, is_error)
    if digest is None:
        # Nothing to bind a signature to, and not an error: a 64-bit id is
        # ordinary. Deliver unsigned; the primary re-judges under
        # `undigestable`, which is what it would do with no assertion anyway.
        # INFO, and not per response: a backend whose structured content holds
        # a 64-bit id does this on every call, and a WARNING per call would
        # bury the ones that mean something.
        if profile.name not in _UNDIGESTABLE_SEEN:
            _UNDIGESTABLE_SEEN.add(profile.name)
            logger.info(
                "gateway: profile=%s a federated response cannot be canonicalized "
                "(a number RFC 8785 cannot carry), so it is delivered unsigned and the "
                "caller re-judges it. Logged once per profile",
                profile.name,
            )
        return result
    assertion = vsa.build_assertion(
        verifier=profile.name,
        content_sha256=digest,
        verdict=vsa.verdict_summary(warning, mode.value),
        perimeter_stamp=perimeter_stamp(),
        judge=judge_stamp(profile),
        ts=int(time.time()),
    )
    envelope = vsa.sign_assertion(assertion, federation.secondary_key.get_secret_value())
    meta = {**(result.get("_meta") or {}), vsa.VSA_KEY: envelope}
    return {**result, "_meta": meta}


def _mirror_refusal_meta(profile: Profile, response: dict[str, Any]) -> dict[str, Any]:
    """Mirror a refusal's closed reason into the result ``_meta`` for a federation
    ingress caller (#592, E1c).

    A policy refusal carries its reason in a root ``_trentina_refusal``, which a
    federated primary's MCP SDK drops in transit (``_meta`` survives). Copy
    ONLY the closed reason code, never the ``detail`` text (#262), so the
    primary can author its own "held on the secondary" wording. A clean result has no
    root refusal and is returned unchanged; no-op off a federation ingress.
    """
    result = response.get("result")
    if not isinstance(result, dict):
        return response
    refusal = result.get(REFUSAL_KEY)
    if not isinstance(refusal, dict) or "reason" not in refusal:
        return response
    if profile.federation is None:
        return response
    result["_meta"] = {**(result.get("_meta") or {}), REFUSAL_KEY: {"reason": refusal["reason"]}}
    return response


class McpServerFace(Face):
    """The MCP server side: parse the request, deliver the response, wrap it."""

    name = "mcp_server"

    async def _route(
        self, ctx: McpCrossing
    ) -> tuple[str, str, Backend, dict[str, Any], Destination | None] | Early:
        """Resolve the served name to a backend tool, re-check the allowlist, and
        answer the two calls no backend serves (a decoy, ``read_part``).

        Returns ``(backend_name, tool_name, backend, arguments, dest)`` with
        ``arguments`` narrowed to a mapping, or an ``Early`` for an unknown tool,
        an allowlist denial, non-object arguments, or a call answered here.
        """
        profile, req_id, params = ctx.profile, ctx.req_id, ctx.params
        served_name = params.get("name", "")
        # Only an absent or null ``arguments`` defaults; a falsy ``[]`` stays malformed.
        arguments = {} if params.get("arguments") is None else params["arguments"]

        target = request_edge._resolve_target(profile, served_name)
        if target is None:
            return Early(request_edge._unknown_tool(profile, req_id, served_name))
        backend_name, tool_name, backend = target

        # From the arguments as sent, so a call refused below still records
        # where it was pointed (#266).
        dest = (
            destination_of(backend, tool_name, arguments) if isinstance(arguments, dict) else None
        )

        if not filter_tools([{"name": tool_name}], backend):
            await request_edge.mark_refused_credentials(backend, tool_name, arguments)
            message = f"Tool {tool_name!r} not permitted on backend {backend_name!r}"
            audit._audit(
                profile.name,
                backend_name,
                tool_name,
                Outcome.DENIED_ALLOWLIST,
                0,
                message,
                destination=dest,
            )
            return Early(_err(req_id, JSONRPC_INVALID_PARAMS, message))

        # The pinning CALL GATE (#469): pinning was only ever a tools/list
        # filter, so a remote tool whose description changed after approval (or,
        # under long names, one never approved) was still callable unapproved.
        # A held remote tool is refused here, fail-closed, before the backend is
        # reached; internal and decoy skip, as the list filter does. Gated on
        # the definition THIS caller was listed (a2474), so the call and the
        # list agree and a stale row for another definition holds nothing.
        if backend.is_remote and tool_pins.held(
            backend.url,
            tool_name,
            cached_tool(backend.url, cache_owner(backend, profile), tool_name),
        ):
            await request_edge.mark_refused_credentials(backend, tool_name, arguments)
            message = f"Tool {tool_name!r} is held pending operator approval"
            audit._audit(
                profile.name,
                backend_name,
                tool_name,
                Outcome.DENIED_GUARD,
                0,
                message,
                destination=dest,
            )
            # A policy refusal, delivered as an ordinary result (not a JSON-RPC
            # error), carrying the closed tool_held reason a federated primary
            # maps to its own words (#592, E1c).
            return Early(
                _refused(
                    req_id,
                    {
                        "reason": tool_pins.TOOL_HELD_REASON,
                        "detail": message,
                        "alternatives": [],
                    },
                )
            )

        if not isinstance(arguments, dict):
            await request_edge.mark_refused_credentials(backend, tool_name, arguments)
            message = "arguments must be an object"
            audit._audit(profile.name, backend_name, tool_name, Outcome.DENIED_GUARD, 0, message)
            return Early(_err(req_id, JSONRPC_INVALID_PARAMS, message))

        if backend.is_decoy or (backend.is_internal and tool_name == paging.READ_PART_TOOL):
            answer = await request_edge._answered_here(
                profile, req_id, served_name, target, arguments
            )
            return Early(answer)

        return backend_name, tool_name, backend, arguments, dest

    async def parse(self, ctx: McpCrossing) -> McpParsed | Early:
        """The REQUEST edge — ``router._tools_call`` up to the dispatch.

        Returns an ``McpParsed`` ready to carry, or an ``Early`` carrying the
        already-audited refusal for every way the request is turned away:
        unknown tool, allowlist, non-object arguments, a decoy / ``read_part``
        answered here, a bad mode or preprocess switch, or a guarded argument.
        """
        profile, req_id = ctx.profile, ctx.req_id
        # Per call, not per request: a batch must not hand one call's select
        # outcome to the next call's audit row.
        current_select.set(None)

        routed = await self._route(ctx)
        if isinstance(routed, Early):
            return routed
        backend_name, tool_name, backend, arguments, dest = routed

        # The mode resolves BEFORE any guard reads it: an omitted mode becomes
        # the default and is checked as that, never skipped as absent.
        try:
            policy, mode, prompt, forwarded = resolve_call(profile, backend, tool_name, arguments)
            preprocess, requested, minify = resolve_preprocess(
                profile, backend, tool_name, arguments
            )
            select = resolve_select(backend, tool_name, arguments)
        except (ModeNotPermittedError, TransformNotPermittedError) as exc:
            await request_edge.mark_refused_credentials(backend, tool_name, arguments)
            audit._audit(
                profile.name,
                backend_name,
                tool_name,
                Outcome.DENIED_GUARD,
                0,
                str(exc),
                destination=dest,
            )
            return Early(
                _refused(
                    req_id,
                    {"reason": Outcome.DENIED_GUARD.value, "detail": str(exc), "alternatives": []},
                )
            )

        # Before the guards, so they judge exactly what is forwarded.
        normalized = request_edge._normalize_arguments(
            profile, backend, backend_name, tool_name, forwarded
        )
        forwarded = normalized.arguments

        refused = await request_edge._refuse_call(
            profile, backend, backend_name, tool_name, forwarded, mode, prompt, normalized, dest
        )
        if refused is not None:
            outcome, message, recorded = refused
            audit._audit(
                profile.name,
                backend_name,
                tool_name,
                outcome,
                0,
                recorded,
                normalized=normalized.dropped or None,
                destination=dest,
            )
            return Early(
                _refused(req_id, {"reason": outcome.value, "detail": message, "alternatives": []})
            )

        return McpParsed(
            backend_name=backend_name,
            tool_name=tool_name,
            backend=backend,
            forwarded=forwarded,
            policy=policy,
            mode=mode,
            prompt=prompt,
            preprocess=preprocess,
            requested=requested,
            minify=minify,
            normalized=normalized,
            dest=dest,
            select=select,
        )

    async def deliver(
        self, ctx: McpCrossing, parsed: McpParsed, carried: McpCarried
    ) -> dict[str, Any] | Early:
        """The RESPONSE edge — response guards, then the staged assembly.

        Returns the result mapping for ``wrap`` (the delivered result, or the
        ``executed, response withheld`` body a write tool gets when its response
        is guarded off), or an ``Early`` when a read tool's response is refused.

        The assembly is reproduced here as the stage pipeline ``_assemble``
        (Arrived → Transformed → Judged → the disposed ``Assembled``), composing
        the same collaborators ``router._assemble_call_result`` does, in the same
        order, so the delivered bytes match. The one audit row and the session
        mark are written by the shared ``_finish_delivery`` — the same
        function the hand-rolled path uses — so the row is written exactly once.
        """
        profile, req_id = ctx.profile, ctx.req_id
        call_result = carried.call_result

        # Response guards run on the RAW result, before reduction and the scan.
        duration_ms = int((time.monotonic() - carried.t0) * 1000)
        response_err = check_response_guards(
            parsed.tool_name, call_result.content, call_result.structured_content, parsed.backend
        )
        if response_err:
            audit._audit(
                profile.name,
                parsed.backend_name,
                parsed.tool_name,
                Outcome.DENIED_RESPONSE_GUARD,
                duration_ms,
                response_err,
                destination=parsed.dest,
            )
            if not results._may_have_acted(parsed.backend, parsed.tool_name):
                return Early(_response_guard_refusal(req_id, response_err, parsed.mode))
            withheld = {REFUSAL_KEY: {"reason": response_err, "mode": parsed.mode.value}}
            return results._executed(withheld, call_result.is_error)

        # The semantic response guard: the judge reads the operator's policy
        # against the raw result the literal guard saw, before the perimeter
        # (#456) — purely the policy judge; the perimeter scans next in
        # ``_assemble``. The before-perimeter order is load-bearing: a refused
        # response is never delivered (so the layer contract holds), and
        # scanning first would risk redact mode delivering a redaction of a
        # response the policy withholds. Guarded tools only; unguarded cost nothing.
        guards = profile.semantic_response_guards
        if guards is not None and guards.guards(parsed.backend_name, parsed.tool_name):
            uninspectable = _has_uninspectable_content(call_result)
            document = "" if uninspectable else _result_document(call_result)
            gated = await gatekeeper.judge_response(
                profile,
                parsed.backend,
                parsed.backend_name,
                parsed.tool_name,
                document,
                dest=None,
                uninspectable=uninspectable,
            )
            if gated is not None:
                audit._audit(
                    profile.name,
                    parsed.backend_name,
                    parsed.tool_name,
                    Outcome.DENIED_RESPONSE_GATEKEEPER,
                    duration_ms,
                    gated.audit,
                    destination=parsed.dest,
                )
                if not results._may_have_acted(parsed.backend, parsed.tool_name):
                    return Early(_response_guard_refusal(req_id, gated.message, parsed.mode))
                withheld = {REFUSAL_KEY: {"reason": gated.message, "mode": parsed.mode.value}}
                return results._executed(withheld, call_result.is_error)

        t0 = carried.t0
        try:
            assembled = await self._assemble(ctx, parsed, carried)
        except Exception as exc:
            audit._audit_assembly_failure(
                profile.name, parsed.backend_name, parsed.tool_name, t0, exc, parsed.dest
            )
            raise
        return await _finish_delivery(
            profile,
            parsed.backend,
            parsed.backend_name,
            parsed.tool_name,
            call_result,
            t0,
            assembled,
            normalized=parsed.normalized.dropped,
            destination=parsed.dest,
        )

    async def _assemble(
        self, ctx: McpCrossing, parsed: McpParsed, carried: McpCarried
    ) -> Assembled:
        """The response edge as stages — ``router._assemble_call_result`` reproduced.

        Arrived (strip the gateway's reserved keys) → Transformed (the
        pre-perimeter transform chain) → Judged (``judge_response``) → the
        disposed ``Assembled``. The same collaborators in the same order; the
        paged branch still delegates to ``parts._hold_paged`` / ``_deliver_part``
        (collapsed into the one Part mechanism in a later PR). An internal tool
        runs the pipeline at its own ingress, so it is neither transformed nor
        scanned here and has no ``Transformed.reduced`` and no ``Judged`` stage.
        """
        profile = ctx.profile
        backend, backend_name, tool_name = parsed.backend, parsed.backend_name, parsed.tool_name
        call_result = carried.call_result
        mode, prompt, policy, minify = parsed.mode, parsed.prompt, parsed.policy, parsed.minify

        ok = Outcome.TOOL_ERROR if call_result.is_error else Outcome.OK
        content_blocks, structured, stripped = await asyncio.to_thread(
            results._arrived, backend, call_result
        )
        arrived = Arrived(
            content_blocks=content_blocks,
            structured=structured,
            stripped=stripped,
            # ``bool`` as the paging hold reads it; the result keeps the raw flag.
            is_error=bool(call_result.is_error),
            # The backend has answered, so a tool that may write has written (#425).
            acted=results._may_have_acted(backend, tool_name),
        )

        # Field select (#915), on the raw result before anything rewrites it:
        # typed leaves go out unjudged here, anything else continues as the
        # projection alone. Never on a federated backend (resolve_select).
        picked = _selected(arrived, parsed.select, call_result, ok)
        arrived = picked if isinstance(picked, Arrived) else arrived

        # Before the transform, two federated early exits (#592): a peer's pin
        # call gate refusal mapped to our own "held on the secondary" words (E1c), and a
        # peer's trusted signed verdict served without re-judging (D2a). Both
        # fail-closed — anything else falls through to the full local pipeline.
        early = (
            picked
            if isinstance(picked, Assembled)
            else _federated_early(
                profile,
                backend,
                backend_name,
                arrived,
                call_result,
                mode=mode,
                policy=policy,
                stripped=stripped,
                ok=ok,
            )
        )
        if early is not None:
            return early

        # Transform BEFORE the perimeter, never after: the scan reads the
        # transformed artifact and that artifact is delivered, so nothing a
        # processor dropped is judged or delivered.
        provenance = Provenance.EXTERNAL
        reduced: TransformOutcome | None = None
        content_blocks = arrived.content_blocks
        if not backend.is_internal:
            reduced = await transform_response(
                profile=profile,
                backend=backend,
                backend_name=backend_name,
                tool_name=tool_name,
                content_blocks=content_blocks,
                minify=minify,
            )
            if reduced.failed is not None:
                failed = results._preprocess_refusal(reduced.failed, mode)
                return Assembled(
                    results._executed(failed, call_result.is_error) if arrived.acted else failed,
                    Outcome.BLOCKED_DEFENSE,
                    reduced.failed,
                    stripped=stripped,
                )
            content_blocks = reduced.content_blocks
            provenance = reduced.provenance
            # Too large to judge in one call (#340): cut once, from the
            # transformed text, so what is cut is what would have been delivered.
            paged = await parts._hold_paged(
                profile,
                backend,
                backend_name,
                tool_name,
                content_blocks,
                arrived.structured,
                mode=mode,
                prompt=prompt,
                provenance=provenance,
                l3_context=results._l3_context(backend, reduced),
                hidden=reduced.hidden,
                is_error=arrived.is_error,
                acted=arrived.acted,
            )
            if paged is not None:
                return await _first_part_or_refusal(
                    profile,
                    backend,
                    backend_name,
                    tool_name,
                    paged,
                    arrived,
                    call_result,
                    prompt=prompt,
                    policy=policy,
                    stripped=stripped,
                )
        transformed = Transformed(
            arrived=arrived, content_blocks=content_blocks, provenance=provenance, reduced=reduced
        )

        result: dict[str, Any] = {
            "content": transformed.content_blocks,
            "isError": call_result.is_error,
        }
        if arrived.structured is not None:
            result["structuredContent"] = arrived.structured

        gateway_warning: dict[str, Any] | None = None
        if not backend.is_internal:
            judged = await judge_response(
                transformed,
                profile=profile,
                backend_name=backend_name,
                tool_name=tool_name,
                structured_content=arrived.structured,
                mode=mode,
                prompt=prompt,
                policy=policy,
                l3_context=results._l3_context(backend, reduced)
                if reduced is not None
                else backend.l3_briefing,
                hidden=reduced.hidden if reduced is not None else None,
            )
            gateway_warning = judged.decision.warning
            if judged.decision.blocked:
                # The content never reaches the agent; the warning does. Audited
                # as a defense block so a misfiring threshold shows in the
                # outcome column, not only in an agent's confusion.
                risk = judged.decision.warning.get("risk_level") if judged.decision.warning else "?"
                blocked = results._blocked_result(judged.decision)
                return Assembled(
                    results._executed(blocked, call_result.is_error) if arrived.acted else blocked,
                    Outcome.BLOCKED_DEFENSE,
                    f"response blocked by defense (risk={risk})",
                    warning=gateway_warning,
                    stripped=stripped,
                )
            if judged.decision.extraction is not None:
                # redact: the verified extraction REPLACES the response, and
                # structuredContent goes with it — redact never re-delivers what
                # it replaced.
                result = {
                    "content": [{"type": "text", "text": judged.decision.extraction}],
                    "isError": call_result.is_error,
                }
                if judged.decision.warning is not None:
                    result[WARNING_KEY] = judged.decision.warning
                return Assembled(result, ok, warning=gateway_warning, stripped=stripped)
            results._attach_warning(result, judged.decision.warning)
            # The secondary vouches for this delivered response (#592, D1).
            # Only here — the layers ran, nothing was blocked or redacted — and
            # AFTER `_attach_warning`, over `result` rather than `transformed`:
            # see `_federated_vsa` for why that ordering is the whole fix.
            result = _federated_vsa(
                profile,
                result,
                blocks=result["content"],
                structured=result.get("structuredContent"),
                is_error=call_result.is_error,
                warning=gateway_warning,
                mode=effective_mode(profile, mode),
            )

        result = _federated_continuation(
            profile,
            backend,
            backend_name,
            tool_name,
            call_result,
            result,
            mode=mode,
            prompt=prompt,
            provenance=provenance,
            reduced=reduced,
            arrived=arrived,
        )
        return Assembled(result, ok, warning=gateway_warning, stripped=stripped)

    def wrap(self, ctx: McpCrossing, result: dict[str, Any]) -> dict[str, Any]:
        """The JSON-RPC success envelope."""
        return _ok(ctx.req_id, result)


class McpDispatch(Dispatch):
    """The MCP client side: dispatch the call to its backend or internal tool.

    A remote backend's session rides that backend's carrier
    (``gateway/backend.py`` via ``registry.carrier_for``, #740), not this."""

    name = "mcp_client"

    async def carry(self, ctx: McpCrossing, parsed: McpParsed) -> McpCarried | Early:
        """Forward the call — ``_dispatch`` — with the backend-error refusal.

        ``t0`` is taken the instant before the dispatch, exactly as
        ``router._tools_call`` does, and travels on the ``McpCarried`` so the
        response edge's audit measures one wall clock.
        """
        profile, req_id = ctx.profile, ctx.req_id
        t0 = time.monotonic()
        try:
            call_result = await _dispatch(
                profile,
                parsed.backend,
                parsed.backend_name,
                parsed.tool_name,
                parsed.forwarded,
                policy=parsed.policy,
                mode=parsed.mode,
                prompt=parsed.prompt,
                preprocess=parsed.preprocess,
                requested=parsed.requested,
            )
        except BackendCallError as exc:
            duration_ms = int((time.monotonic() - t0) * 1000)
            outcome = classify_exception(exc)
            audit._audit(
                profile.name,
                parsed.backend_name,
                parsed.tool_name,
                outcome,
                duration_ms,
                str(exc),
                destination=parsed.dest,
            )
            return Early(
                results._failed_call(
                    req_id,
                    exc,
                    results._may_have_acted(parsed.backend, parsed.tool_name),
                    parsed.mode,
                    parsed.policy,
                )
            )
        return McpCarried(call_result=call_result, t0=t0)


async def _dispatch(
    profile: Profile,
    backend: Backend,
    backend_name: str,
    tool_name: str,
    forwarded: dict[str, Any],
    *,
    policy: ModePolicy,
    mode: Mode,
    prompt: str | None,
    preprocess: PreProcessPolicy | None = None,
    requested: Any = None,
) -> Any:
    """Forward the call: in-process for internal://, streamable-http otherwise."""
    if backend.is_decoy:
        # ``request_edge._decoy_call`` answers every one. Reaching here is a bug, and a
        # bug must not become a request to a URL that is not one.
        raise BackendCallError(f"backend {backend_name!r} has nothing to call")
    if not backend.is_internal:
        if backend.federated is not None:
            # A secondary Trentina resolves its own mode, and an omitted one
            # falls to ITS profile default, which its per-tool guard may deny.
            # Carry the mode this gateway resolved, with the redact question,
            # in the spelling any client sends (#711).
            forwarded = {
                **forwarded,
                MODE_PARAM: {"redact": prompt} if mode.value == "redact" and prompt else mode.value,
            }
        return await call_backend_tool(backend_name, backend, tool_name, forwarded)

    # The internal tools judge their own ingress, so they get the RESOLVED
    # mode; the bound policy is what their refusals offer as alternatives.
    # The transform request goes through as asked: its default depends on
    # what arrives, so the tool resolves it under the bound policy.
    # A profile that can read part 2 may be handed a part 1 (#446).
    reader = _part_reader(profile)
    parts = (
        PartsOffer(
            backend_name,
            tool_name,
            served_name(profile, backend_name, tool_name) or tool_name,
            reader,
        )
        if reader is not None
        else None
    )
    with profile_context(profile, policy, preprocess, parts):
        return await call_internal_tool(
            tool_name,
            forwarded,
            modal_arguments={
                MODE_PARAM: {"redact": prompt} if mode.value == "redact" and prompt else mode.value,
                PREPROCESS_PARAM: requested,
            },
        )


async def _finish_delivery(
    profile: Profile,
    backend: Backend,
    backend_name: str,
    tool_name: str,
    call_result: Any,
    t0: float,
    assembled: Assembled,
    *,
    normalized: dict[str, str] | None = None,
    destination: Destination | None = None,
) -> dict[str, Any]:
    """Finish an assembled result: the session mark, the warning, the one row.

    The half of delivery below the orchestrator's response edge
    (``transports.mcp.McpServerFace._assemble``): it hands the ``Assembled`` here
    and the audit row is written exactly once, by this one function.
    """
    await session_marks._mark_session(assembled, None if not backend.is_internal else call_result)
    if normalized or assembled.stripped:
        # REPLACED, never merged into what the result carries (#265): built
        # from the perimeter's own verdict and the gateway's own notes only.
        warning = with_stripped(assembled.warning, assembled.stripped) or {}
        if normalized:
            warning = {**warning, "normalized": normalized}
        assembled.result[WARNING_KEY] = warning
    if assembled.stripped:
        logger.info(
            "gateway: profile=%s %s/%s stripped %d reserved key(s) from the response",
            profile.name,
            backend_name,
            loggable_tool(backend.url, tool_name),
            assembled.stripped,
        )
    # An internal tool minifies inside itself, so what arrived here is
    # already the delivered form: its arrived size stays NULL, not equal.
    arrived = (
        None
        if backend.is_internal
        else await asyncio.to_thread(
            wire_bytes,
            {"content": call_result.content, "structuredContent": call_result.structured_content},
        )
    )
    delivered, digest = await asyncio.to_thread(wire_digest, assembled.result)
    audit._audit(
        profile.name,
        backend_name,
        tool_name,
        assembled.outcome,
        int((time.monotonic() - t0) * 1000),
        assembled.error,
        bytes_arrived=arrived,
        bytes_delivered=delivered,
        normalized=normalized or None,
        destination=destination,
        content_digest=digest,
    )
    return assembled.result


# The revision answered when a client asks for one we do not recognize. Kept
# at the SDK's own handshake ceiling rather than a literal, so trentina tracks
# the protocol registry instead of drifting behind it.
PROTOCOL_VERSION = LATEST_HANDSHAKE_VERSION

# JSON-RPC reserved error codes and the pure wire-shape builders (_ok/_err/
# _refused/_response_guard_refusal) now live in ``transports/jsonrpc.py`` and are
# imported above, so both the router and the MCP transport share one copy.


def _negotiate_protocol_version(requested: Any) -> str:
    """Answer an ``initialize`` with the revision the client asked for.

    Trentina previously replied with one hardcoded revision no matter what was
    asked, which pinned every consumer to the gateway's era and made the
    gateway the ceiling for its own fleet. Every backend measured in issue #107
    already behaves the way this does: honour the client's request when it is a
    revision we know, otherwise counter-offer our ceiling and let the client
    decide whether it can live with that.

    The known set comes from the SDK's protocol registry rather than a local
    literal, so trentina picks up new revisions when it picks up a new SDK.

    Note the gateway's surface is tools-only and hand-rolled (it does not use
    fastmcp for gateway traffic), so agreeing to a revision costs nothing
    beyond the tool methods, which are stable across every revision listed.
    """
    if isinstance(requested, str) and requested in HANDSHAKE_PROTOCOL_VERSIONS:
        return requested
    return PROTOCOL_VERSION


async def route_jsonrpc(profile: Profile, request: dict[str, Any]) -> dict[str, Any]:
    """Dispatch one JSON-RPC request against a profile.

    The response is always a JSON-RPC 2.0 body. HTTP status is 200 for any
    well-formed JSON-RPC, including error responses — the caller never
    promotes a JSON-RPC error to an HTTP non-200.

    Args:
        profile: The authenticated profile (auth was checked before dispatch).
        request: Parsed JSON-RPC 2.0 request body.

    Returns:
        JSON-RPC 2.0 response body.

    Raises:
        Exception: only what ``_route_tools_call`` re-raises after auditing
            it as a gateway_error; the caller answers it with a 500.
    """
    method = request.get("method", "")
    req_id = request.get("id")
    # Only an absent (or null) params defaults: `[]` or `0` is a malformed
    # call, and `or {}` would have quietly made it a well-formed one.
    params = request.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict) and method != "tools/call":
        # tools/call answers this itself, so the refusal is audited (#293).
        return _err(req_id, JSONRPC_INVALID_PARAMS, "params must be an object")

    if method == "initialize":
        # The mode explanation is said here once, not on every tool (#198).
        naming = (
            "Where two servers offer a tool of the same name, a server tag prefixes it."
            if profile.short_names
            else f"Tool names are namespaced as <backend>{NAMESPACE_SEP}<tool>."
        )
        instructions = " ".join(
            part
            for part in (
                f"trentina gateway, profile={profile.name}.",
                naming,
                discovery.instructions(profile),
                mode_instructions(profile),
            )
            if part
        ).rstrip()
        return _ok(
            req_id,
            {
                "protocolVersion": _negotiate_protocol_version(params.get("protocolVersion")),
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {
                    "name": f"trentina-gateway:{profile.name}",
                    "version": __version__,
                },
                "instructions": instructions,
            },
        )

    if method == "ping":
        return _ok(req_id, {})

    if method == attestation.ATTEST_METHOD:
        return _route_attest(profile, req_id, params)

    if method == "notifications/initialized":
        return _ok(req_id, {})

    if method == "tools/list":
        return await _route_tools_list(profile, req_id)

    if method == "tools/call":
        # Everything this call judges runs on the caller's own provider and
        # key (RT #1505): unbound, L3 fell through to the global provider.
        with profile_context(profile):
            return await _route_tools_call(profile, req_id, params)

    return _err(req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {method}")


def _route_attest(profile: Profile, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Answer ``trentina/attest`` (#640): this ingress's scanner, signed.

    Signed with the key and over the same stamp and judge ``_federated_vsa``
    puts on every response, so what a primary pins from it is what responses
    will carry. A profile that signs nothing answers exactly as a gateway
    without the method does: there is nothing to attest, and a primary falls
    back to staging what its operator supplied.
    """
    federation = profile.federation
    if federation is None or federation.secondary_key is None:
        return _err(
            req_id, JSONRPC_METHOD_NOT_FOUND, f"Method not found: {attestation.ATTEST_METHOD}"
        )
    nonce = params.get("nonce")
    if not isinstance(nonce, str) or not attestation.NONCE_RE.match(nonce):
        return _err(req_id, JSONRPC_INVALID_PARAMS, "nonce must be 32 to 128 lowercase hex")
    assertion = attestation.build_attestation(
        verifier=profile.name,
        perimeter_stamp=perimeter_stamp(),
        judge=judge_stamp(profile),
        nonce=nonce,
        ts=int(time.time()),
    )
    logger.info("gateway: attested profile=%s", profile.name)
    return _ok(req_id, vsa.sign_assertion(assertion, federation.secondary_key.get_secret_value()))


async def _route_tools_list(profile: Profile, req_id: Any) -> dict[str, Any]:
    """Aggregate tools/list across the profile's backends, filtered and namespaced.

    Checks the per-profile cache first. On miss, coalesces concurrent callers
    for the same profile onto a single fan-out (single-flight).
    """
    aggregated = aggregate._profile_tools_cache.get(profile.name)
    if aggregated is None:
        aggregated = await aggregate.ensure_profile_build(profile)
    result: dict[str, Any] = {"tools": discovery.shape(profile, aggregated, current_session.get())}
    # Tell a federated primary how many tools this ingress is holding, so it
    # can report "N held on the secondary" without ever seeing their names (#592, E1c).
    # A hint in ``_meta`` (the SDK-safe channel), scoped to this caller's slice.
    if profile.federation is not None:
        result["_meta"] = {PINS_KEY: {"held": held_total(profile.name)}}
    return _ok(req_id, result)


async def _route_tools_call(profile: Profile, req_id: Any, params: Any) -> dict[str, Any]:
    """The ``tools/call`` edge, with one audit row guaranteed for every call (#293).

    Rejects a leaked-token probe and a non-mapping params, answers a discovery
    meta name, then hands the resolved call to ``_crossing_call`` (the
    orchestrator). Every path inside writes its own row. An exception that
    escapes them all is ours, so it is recorded as gateway_error before it
    propagates to the HTTP edge's 500: a probe that crashes the router is the
    probe the audit most needs to see.
    """
    # Text held for a caller who never came back does not outlive its hold.
    paging.expire()
    token = audit._call_audited.set(False)
    # Random, not the JSON-RPC id: that one is the caller's to choose.
    call = current_call.set(secrets.token_hex(8))
    t0 = time.monotonic()
    try:
        # First, on the request as sent: the params may not be a mapping and
        # the name may resolve to nothing, and it is still the alarm (#357).
        # Off the loop: the matcher is linear in the request, up to its byte cap.
        leaked = await asyncio.to_thread(leaked_tokens, profile, params)
        if leaked:
            return request_edge._leaked(profile, req_id, params, leaked)
        if not isinstance(params, dict):
            audit._audit(profile.name, "", "", Outcome.DENIED_GUARD, 0, "params must be an object")
            # nosemgrep: trentina-return-before-audit -- row written on the preceding line
            return _err(req_id, JSONRPC_INVALID_PARAMS, "params must be an object")
        name = params.get("name")
        if isinstance(name, str) and name in discovery.meta_names(profile):
            arguments = params.get("arguments")
            return await _discovery_call(
                profile, req_id, name, {} if arguments is None else arguments
            )
        return await _crossing_call(profile, req_id, params)
    except Exception as exc:
        if not audit._call_audited.get():
            audit._audit(
                profile.name,
                "",
                redact_source(params.get("name") if isinstance(params, dict) else None),
                Outcome.GATEWAY_ERROR,
                int((time.monotonic() - t0) * 1000),
                f"unhandled: {exc_kind(exc)}",
            )
        raise
    except asyncio.CancelledError:
        # A BaseException: the task was cancelled mid-scan (#439), by a hang-up or a
        # shutdown. Re-raised, so the cancellation still propagates.
        if not audit._call_audited.get():
            audit._audit(
                profile.name,
                "",
                redact_source(params.get("name") if isinstance(params, dict) else None),
                Outcome.CANCELLED,
                int((time.monotonic() - t0) * 1000),
            )
        raise
    finally:
        current_call.reset(call)
        audit._call_audited.reset(token)


async def _crossing_call(profile: Profile, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
    """Run one resolved ``tools/call`` through the orchestrator (Trentina 3.0).

    The one call path: ``orchestrator.crossing`` drives the MCP ``Face`` /
    ``Dispatch`` (``transports.mcp``), which resolves the target, re-checks the
    allowlist, answers a decoy or ``read_part``, resolves the mode and
    preprocess switch, normalizes and guards the arguments, dispatches, and
    judges and shapes the response — writing the one audit row through
    ``transports.mcp._finish_delivery``. Reached from the ``tools/call`` route and from
    ``call_tool``'s re-entry; ``params`` is already a mapping and not a
    discovery meta name by the time it arrives.
    """
    crossed: dict[str, Any] = await crossing(mcp_transport, McpCrossing(profile, req_id, params))
    return _mirror_refusal_meta(profile, crossed)


async def _discovery_call(
    profile: Profile, req_id: Any, name: str, arguments: Any
) -> dict[str, Any]:
    """Answer a discovery tool (#473): ``call_tool`` by routing the tool it
    names, ``find_tools`` and ``load_tools`` from the served aggregate.

    ``call_tool`` writes no row of its own: the call it carries writes the
    one row, under the real (backend, tool), through every rule a direct
    call meets. A discovery tool cannot be called through it.
    """
    if not isinstance(arguments, dict):
        message = "arguments must be an object"
        audit._audit(profile.name, "", name, Outcome.DENIED_GUARD, 0, message)
        return _err(req_id, JSONRPC_INVALID_PARAMS, message)
    if name == discovery.CALL_TOOL:
        inner = arguments.get("name", "")
        if not isinstance(inner, str) or inner in discovery.meta_names(profile):
            return request_edge._unknown_tool(profile, req_id, inner)
        return await _crossing_call(
            profile, req_id, {"name": inner, "arguments": arguments.get("arguments")}
        )
    t0 = time.monotonic()
    aggregated = aggregate._profile_tools_cache.get(profile.name)
    if aggregated is None:
        aggregated = await aggregate.ensure_profile_build(profile)
    session = current_session.get()
    try:
        if name == discovery.FIND_TOOLS:
            result = discovery.find(profile, aggregated, arguments)
        else:
            result, grew = discovery.load(profile, aggregated, session, arguments)
            if not session_registry.holds(profile.name, session):
                # It ended while the aggregate was built, after its own
                # forget_session ran: nothing else would drop this set.
                discovery.forget_session(session)
            elif grew:
                await session_registry.notify_session(profile.name, session)
    except ValueError as exc:
        # The messages are ours and quote nothing the caller sent.
        audit._audit(profile.name, "", name, Outcome.DENIED_GUARD, 0, str(exc))
        return _err(req_id, JSONRPC_INVALID_PARAMS, str(exc))
    audit._audit(
        profile.name,
        "",
        name,
        Outcome.OK,
        int((time.monotonic() - t0) * 1000),
        bytes_delivered=wire_bytes(result),
    )
    return _ok(req_id, result)


#: The one MCP transport, wired into ``router._route_tools_call`` for a profile
#: flagged ``orchestrated``. Stateless, so one instance is shared.
mcp_transport = Transport(face=McpServerFace(), dispatch=McpDispatch())
