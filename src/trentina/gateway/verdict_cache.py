"""The perimeter's verdict cache and its single-flight judging.

A content-hash verdict cache keeps the perimeter's cost sane: ~210 tool
descriptions are rebuilt on every circuit-breaker flap, and agents re-read the
same tickets all day. Verdicts are cached per (defence-config, content) pair; a
cache hit re-records nothing.

Tool-description verdicts also OUTLIVE the process, in ``perimeter_db`` — a
store of its own, not a table beside the blocklist. Judging them from cold took
over five minutes, which every MCP client reports as a timeout rather than as a
warm-up. Responses stay in memory: unbounded, mostly seen once, and not what a
restart pays for.

``_single_flight`` runs one judgement per key at a time, so two clients listing
tools at the same moment do not both run the whole pipeline on the same
description. The cache and the single-flight registry live here, apart from the
edges that read them (``tool_list_edge``, the proxied-response edge), so the one
place that decides staleness and persistence is one module.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import logging
import time
from collections import OrderedDict
from typing import TYPE_CHECKING, Any

from ..config import get_config
from ..logsafe import exc_kind, exc_where
from ..quarantine.packs import GENERIC_ID, pack_for

if TYPE_CHECKING:
    from collections.abc import Callable, Coroutine

    from .profile import Profile

logger = logging.getLogger(__name__)

_CACHE_MAX = 4096

# A COMPLETE verdict is a pure function of (detector set, defence config,
# content), all pinned by the row's stamp and the key. It still expires
# (#817, constitution 2.20.0 condition 3): a judge's answer can drift under
# a model name the key cannot see past. ``TRENTINA_VERDICT_TTL_HOURS``, a day
# by default, counts from the judgement, not the last hit, so a hot entry
# expires too. The old 900-second TTL re-armed a full rescan of every tool
# description after fifteen quiet minutes; a day re-judges nothing a restart
# judged today.

#: An entry: the epoch second its layers ran, and the verdict they reached.
_Entry = tuple[float, dict[str, Any] | None]

#: Tool-description verdicts. Its own LRU, generously bounded: the LIVE set is
#: every backend's tool list per owner, but the keys are content hashes, so a
#: backend whose descriptions churn mints a new one every time and the set of
#: descriptions ever SEEN is unbounded. "Bounded by the configuration" is true
#: of an instant and false of a process lifetime.
_DESCRIPTION_MAX = 16384
_descriptions: OrderedDict[str, _Entry] = OrderedDict()

#: Tool-response verdicts, on a tighter LRU: unbounded and mostly seen once.
#:
#: Two stores since 6.1.0, and the split is isolation, not tidiness. Sharing one
#: LRU let a profile reading enough responses evict every profile's
#: descriptions, which the next rebuild re-judged on the victim's key — and
#: keying per owner cannot help, because eviction pressure is shared however the
#: keys are spelled. Two bounded caches, neither able to evict the other.
_responses: OrderedDict[str, _Entry] = OrderedDict()

# Set when the store refuses a write. A read-only or full disk fails the
# same way for every subsequent verdict, and retrying 200 more times per
# boot turns one logged problem into a flood.
_persist_broken = False


def load_verdict_cache() -> int:
    """Populate the verdict cache from the perimeter store at startup.

    Without this, every restart re-judges ~210 tool descriptions through
    L1, L2 and L3 before the first ``tools/list`` can answer — measured at
    over five minutes, which every MCP client reports as a timeout rather
    than as a warm-up.

    On the trust question: the store is owned by this process's own uid, so
    an attacker able to write it can equally rewrite this dict in memory,
    the code, or the image. Re-deriving every verdict on each boot defends
    only against someone who has already won. The version stamp covers the
    case that actually happens — a row written by an older perimeter.
    """
    from ..perimeter_db import get_all_verdicts, perimeter_stamp

    global _persist_broken
    _persist_broken = False

    loaded = get_all_verdicts(perimeter_stamp(), _ttl_seconds())
    # Only descriptions are ever persisted, so this fills that store alone, and
    # it is trimmed to the same bound a running gateway holds: dropping the
    # oldest of a store larger than the cap costs a re-judge of what is dropped,
    # where not trimming costs memory that never comes back.
    _descriptions.update(loaded)
    while len(_descriptions) > _DESCRIPTION_MAX:
        _descriptions.popitem(last=False)
    logger.info("perimeter: loaded %d cached verdict(s)", len(_descriptions))
    return len(_descriptions)


def _ttl_seconds() -> float:
    """How long a verdict may be served, from ``TRENTINA_VERDICT_TTL_HOURS``."""
    return get_config().verdict_ttl_hours * 3600.0


def reset_verdict_cache() -> None:
    """Clear the in-memory caches without touching the store (for testing)."""
    global _persist_broken
    _descriptions.clear()
    _responses.clear()
    _inflight.clear()
    _stamp_for.cache_clear()
    _persist_broken = False


@functools.lru_cache(maxsize=8)
def _stamp_for(model_path: str, threshold: float | None) -> str:
    """``perimeter_stamp`` for one L2 setting, read once: it reads two files."""
    from ..perimeter_db import stamp_of

    return stamp_of(model_path, threshold)


def _cache_key(profile: Profile, kind: str, text: str, judge: tuple[str, str]) -> str:
    """The verdict key: what was judged, under which thresholds, by which model.

    Since a1061 the key carries ``perimeter_stamp`` (``PERIMETER_VERSION`` and
    the L2 model, revision and gates) as constitution 2.20.0 condition 1 asks.
    It used to stamp only the persisted row, which swept the store on load but
    let an in-memory verdict outlive a change of L2 until its TTL.

    ``profile`` supplies the thresholds — a profile's gate stays its own — and
    since 6.1.0 its GRANT OWNER, so no verdict is shared between tenants. The
    owner rather than the name, because a derived federation ingress spends its
    source's credential and key: they are one tenant reached two ways.
    ``judge`` is the (provider, model) L3 ran on (#137): without it, a verdict
    one model reached was served to a profile running another.

    The judge used to be written only when it differed from the env default, so
    that keys persisted before #137 stayed reachable. That is gone: the owner
    makes every key new anyway, and ``PERIMETER_VERSION`` sweeps the old rows
    on the first boot of 6.1.0, so a conditional spelling now only hides what
    the key contains.

    The provider fallback chain can let a different model answer one call;
    that verdict is still filed under the primary judge. The chain is
    gateway-wide config, so this cannot carry a verdict across profiles.
    """
    d, config = profile.defense, get_config()
    # Unset defers to the model's own threshold, which the store's stamp
    # carries (#350); an explicit one keeps its pre-0.55 spelling.
    pack = pack_for(judge, d.l3_prompt_pack)
    effort = config.reasoning_effort
    # The pack is named by id and text (#354): editing a prompt sweeps the
    # verdicts it reached. How long the judge thinks changes what it concludes,
    # so that is here too.
    parts = {
        f"stamp={_stamp_for(config.classifier_model_path, config.classifier_threshold)}": True,
        f"owner={profile.grant_owner}": True,
        "model" if d.l2_threshold is None else f"{d.l2_threshold}": True,
        f"{judge[0]}/{judge[1]}": True,
        f"pack={pack.stamp}": pack.id != GENERIC_ID,
        f"effort={effort}": effort is not None,
    }
    cfg = ":".join(part for part, written in parts.items() if written)
    return hashlib.sha256(f"{kind}:{cfg}:{text}".encode("utf-8", "surrogatepass")).hexdigest()


def _cache_get(key: str, *, description: bool = False) -> tuple[bool, dict[str, Any] | None]:
    """A cached verdict, from the store its KIND lives in.

    ``description`` says which: a tool description, held whole and written
    down, or a tool response, in the tighter LRU. It was spelled ``persist``,
    which described what happened to the value rather than what it was — and
    once the flag started choosing a store too, a reader had to know that
    "persist" meant "description" to route a call correctly.

    An entry past its TTL is dropped here and reported as a miss, so the caller
    judges it again (#817). Expiry is checked on the read rather than left to a
    sweep: nothing serves a verdict without passing through this line. An entry
    dated in the future — the clock went back — is dropped too, since its age
    cannot be told."""
    store = _descriptions if description else _responses
    entry = store.get(key)
    if entry is None:
        return False, None
    if not 0 <= time.time() - entry[0] < _ttl_seconds():
        del store[key]
        return False, None
    store.move_to_end(key)
    return True, entry[1]


def _cache_put(key: str, value: dict[str, Any] | None, *, description: bool = False) -> None:
    """Remember one verdict, and for tool descriptions write it down.

    ``description`` is set only by ``scan_tool_list``: it says the verdict is
    a tool description, which both picks the store and writes it down. Tool descriptions are
    what a restart pays for — a bounded set of a few hundred, judged again
    on every boot and every circuit-breaker flap — so they are kept whole and
    written down. Tool RESPONSES are unbounded and mostly seen once, so
    persisting them would put a disk write in the hot path of every proxied
    call to buy a hit rate near zero; they stay in the LRU, where one tenant's
    volume can no longer evict another tenant's descriptions.
    """
    global _persist_broken

    # A verdict reached while L3 was unavailable, or while L2 truncated its
    # input, is NOT the verdict the perimeter would reach today. Keeping it
    # would let an outage's "clean" outlive the outage. A spent L3 quota
    # (#891) is the same: after midnight or a raised cap, L3 must be asked. This is the one
    # thing the 900-second TTL was really buying, and refusing the verdict outright
    # buys it without the recurring rescan.
    if value is not None and (
        value.get("l3_unavailable")
        or value.get("l3_quota")
        or value.get("l3_truncated")
        or value.get("l2_truncated")
        or value.get("l2_unavailable")
        or value.get("oversize")
    ):
        return

    judged_at = time.time()
    if description:
        _descriptions[key] = (judged_at, value)
        _descriptions.move_to_end(key)
        while len(_descriptions) > _DESCRIPTION_MAX:
            _descriptions.popitem(last=False)
    else:
        _responses[key] = (judged_at, value)
        _responses.move_to_end(key)
        while len(_responses) > _CACHE_MAX:
            _responses.popitem(last=False)

    if not description or _persist_broken:
        return
    try:
        from ..perimeter_db import perimeter_stamp, save_verdict

        save_verdict(key, value, perimeter_stamp(), judged_at)
    except Exception:
        # A store that cannot be written is a slow next boot, not a wrong
        # answer, and must never cost the request in front of us. Stop
        # trying: whatever broke the write breaks the next two hundred.
        _persist_broken = True
        # nosemgrep: trentina-log-exception-text -- logsafe: ours
        logger.warning(  # logsafe: ours — a sqlite write of the gateway's own rows
            "perimeter: cannot write the verdict store; verdicts will not survive this restart",
            exc_info=True,
        )


# One judgement per key in flight (#120). Two clients listing tools at the
# same moment used to miss the cache together and both run the whole pipeline
# on the same description; a backend redeploy made every profile do it at once.
_inflight: dict[str, asyncio.Task[dict[str, Any] | None]] = {}

# Descriptions judged vs. served from the verdict cache since start — read
# as a difference by the boot warm-up's summary line.
perimeter_counts: dict[str, int] = {"judged": 0, "hits": 0}


async def _single_flight(
    key: str, work: Callable[[], Coroutine[Any, Any, dict[str, Any] | None]]
) -> dict[str, Any] | None:
    """Run ``work`` once per ``key``; every concurrent caller gets its result.

    Anything that should happen once per judgement — the cache write, the
    journal line — belongs inside ``work``, not in the callers: the caller
    that started it may be long gone by the time it finishes.

    The work is its own task and each caller awaits it through ``shield``: a
    caller that disconnects or times out leaves the judgement running and its
    verdict banked, rather than cancelling it for everyone and starting over on
    the next reconnect. A failure reaches every waiter and caches nothing —
    ``_cache_put`` already refuses degraded verdicts, and an exception never
    reaches it.
    """
    task = _inflight.get(key)
    if task is None:
        task = asyncio.ensure_future(work())
        _inflight[key] = task
        task.add_done_callback(functools.partial(_settle, key))
    return await asyncio.shield(task)


def _settle(key: str, task: asyncio.Task[dict[str, Any] | None]) -> None:
    """Free the key, and surface a failure no waiter stayed to see."""
    if _inflight.get(key) is task:
        del _inflight[key]
    if not task.cancelled() and (exc := task.exception()) is not None:
        # The kind only: an exception from a provider call can carry the
        # request, which carries a key and a backend's description (#262).
        logger.warning(
            "perimeter: judgement failed for key=%s: %s at %s",
            key[:12],
            exc_kind(exc),
            exc_where(exc),
        )
