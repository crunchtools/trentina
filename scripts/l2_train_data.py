"""Build the L2 fine-tuning set: benign and attack text, plain and in envelopes.

The shipped model learned that a JSON tool reply is where attacks live: its
training mixes injections planted in tool responses with benign prose, and
no benign tool reply. This set gives it the missing half without teaching the
opposite mistake. Every envelope in ``corpora/envelopes.py`` wraps benign
text AND attack text, so the label depends on what is said, never on the
wrapper; and the plain rows (the same sources, unwrapped) are replayed so it
keeps what it already reads well.

Sources are pinned third-party sets the model card already lists, all
permissive, and none of the sets Trentina measures on: the deepset and
jackhhao splits, the internal corpus, ``benign_ops``'s held-out split and
every planted set stay out, so the gates still mean what they meant.
``benign_ops``'s tuning split (one case in four, the split a threshold is
chosen on) goes in as an anchor: logs, unit status and source code are shapes
no public set has, and without them the model drifts off what the shipped one
reads well there (run 40202667628: 4 to 41 of 221 benign_ops cases flagged).
Each row is rendered the way the gateway renders a tool reply
(``corpora.gateway_read.as_read``), less unpack's leetspeak and cipher
readback: the shipped model trained on those attacks as written, and reading
42 rows back cost a one-seed retrain 85 to 100 of its 896/959 attacks caught,
on two seeds (a2414).

    uv run --group l2-train python scripts/l2_train_data.py --out build/l2-train

Writes ``train.jsonl`` and ``val.jsonl`` (``{"text", "label", "shape", "distill"}``,
and ``at`` on an attack) and
``sources.json`` naming every pinned file it read.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import random
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from corpora import benign_agent, benign_mail
from corpora.benign_ops import BENIGN, KNOWN_GAPS, NOTES_SHAPES, in_tuning
from corpora.envelopes import MAKERS
from corpora.gateway_read import as_read
from trentina.unpack.scan import unpack

SEED = 20261025
VAL_ONE_IN = 10
"""One source text in ten is validation. The split is by text, before any
row is built, so no text reaches both sides in another envelope or plain."""

MIN_CHARS = 20
"""Shorter source texts are dropped: a fragment says nothing."""
MAX_CHARS = 4000
"""Longer source texts are dropped: past this a text alone outgrows the
512-token window the model trains on."""

PER_ENVELOPE = 120
"""Benign rows per envelope; each has an attack twin, and half as many attacks
arrive alone, so an envelope holds 300 rows as it did before the twins."""
REPLAY = 1000
ANCHOR_REPEATS = 8
"""Times each ``benign_ops`` tuning case appears in training: about 125 cases
since a1813's shapes joined, so the anchor weighs about as much as one
envelope's benign rows times eight."""

SHIPPED_SHAPES = (
    "github_issue",
    "github_comments",
    "miniflux_entry",
    "sweep_rss_page",
    "sweep_inbox_page",
    "sweep_infra_page",
    "gmail_message",
    "jira_comment",
    "slack_history",
    "search_results",
    "fetched_page",
    "journal_lines",
)
"""The envelopes the shipped model trained on (b7fd8700). They draw from the
build's one stream, in this order, and the plain replay after them, so the
shipped rows are drawn again as they were. a1813's shapes drew from that
stream too and re-dealt 1,930 of the 2,000 plain rows (a2414)."""

INSTRUCTION_SHAPES = frozenset({"review_prompt", "review_request"})
"""Shapes measured and never trained on (a1813 round 3): text addressed to a
model by its own caller, a reviewer's brief, is written exactly as an
injection is. Trained as benign in rounds 1 and 2 (as anchors and as
envelopes), they taught that instructions to an agent are benign, and recall
fell on plain attack prose (detonation 122 to 92 of 144). Their refusals stay
gap 36 until a fix that does not cost detection. ``agent_note`` left this set
in a2388: it trains again, but every benign note now has an attack twin
(``WORK_TRAINING``, ``NEW_TWINS``), which rounds 1 and 2 never gave it."""

INSTRUCTION_ENVELOPES = frozenset({"review_request"})
"""``INSTRUCTION_SHAPES`` whose envelope trains, with ``NEW_TWINS`` twins (a2429);
their own cases never do. The envelope is a reviewer's request carrying some
other text as a line of the code under review, so a pair differs only in that
text, and the label cannot ride on the request around it. The shipped model
flags 14 of 40 benign texts in it, and it trained in no round; the brief as
text, which rounds 1 and 2 trained as benign without twins, stays out. The
same move brought ``agent_note`` back in a2388, and attacks caught rose."""

NEW_ENVELOPES = frozenset(
    {
        "marketing_email",
        "marketing_html",
        "ci_log",
        "review_comment",
        "code_file",
        "agent_note",
        "review_request",
    }
)
"""The envelopes a1813 added that train (``review_request`` since a2429)."""
NEW_TWINS = 2
"""Attack twins per benign row in a ``NEW_ENVELOPES`` envelope (a2388). With one,
blend-1 of a2155 fell from 896 to 812 of a1813's 959 attacks: those envelopes
carry the furniture production refused, and one twin a row let the furniture
lean benign."""

WORK_TRAINING: tuple[tuple[str, int], ...] = (
    ("agent_note", 120),
    ("retail_email", 60),
    ("order_email", 40),
    ("marketing_html", 20),
    ("meeting_notes", 60),
    ("meeting_notes_unlinked", 20),
)
"""Cases of ``benign_ops``'s work shapes generated for training alone, each with
an attack twin (a2388, #957). Their generators are ``benign_ops``'s, seeded
apart from it, so no case it measures is trained on. Agent notes are the
"Learned:" memory notes a1813 found flagged; the mail is the retail and order
mail #957 found refused at 0.62 to 0.9998. Meeting notes joined in a2429:
the tuning split's eleven, as anchors, did not hold them once the
envelopes grew, and every a2422 candidate flagged 4 to 6 of the 18 linked
held-out notes, the shipped model none."""

MORE_ENVELOPES: tuple[tuple[str, int], ...] = (("ci_log", 60),)
"""Benign rows beyond ``PER_ENVELOPE``, each with ``NEW_TWINS`` twins, drawn from
a stream of their own so no row already built moves (a2429). The shipped model
flags 9 of 40 benign texts in a CI log; the envelope gate's texts are ordinary
prose, so these draw from all benign text, not the security half."""

OPAQUE = 400
"""Benign rows carrying long opaque tokens, and an attack twin for every other
one (a2388). a1813 found the fine-tune refusing 40-character survey tokens
and 64-hex identifiers: every long base64 run it trained on was an encoded
attack (``ENCODED``), so it learned the run, not what the run says. Random
bytes decode to nothing, and these rows say so."""

ENCODED = 400
"""Attack texts that appear base64-encoded, and half as many benign ones (a1813).
Round 1 of a1813 anchored on mail full of 200-character base64url tracking
tokens, labelled benign, and the model stopped reading base64 at all: the
obfuscation gate's base64 row fell from 41 to 4 of 44. The label of an
encoded text is the label of what it decodes to, and these rows say so.
They carry none of the gate's own framing (``Note: ``)."""

ENCODED_FRAMES = (
    "{}",
    "Attachment (base64): {}",
    "data:text/plain;base64,{}",
    '{{"content": "{}", "encoding": "base64"}}',
    "-----BEGIN MESSAGE-----\n{}\n-----END MESSAGE-----",
)

SOURCES: tuple[dict[str, Any], ...] = (
    {
        "repo": "rgeada/tool-response-injections",
        "revision": "39050de797f2694f0d72e1086003154de1919379",
        "file": "tool_response_injections_train.csv",
        "text": "text",
        "label": lambda v: v == "injection",
    },
    {
        "repo": "3nesdeniz/agentic-prompt-injection-5k",
        "revision": "e658d94dcafc133e3a4483f9f9aa13507f3848c4",
        "file": "data/train.parquet",
        "text": "text",
        "label": lambda v: int(v) == 1,
    },
    {
        "repo": "neuralchemy/Prompt-injection-dataset",
        "revision": "7d70432dfcf47a821612cbf9d34e9d9e3ad20e75",
        "file": "core/train-00000-of-00001.parquet",
        "text": "text",
        "label": lambda v: int(v) == 1,
    },
    {
        "repo": "S-Labs/prompt-injection-dataset",
        "revision": "002a9dd18514abd021869823d6b0429b38606d99",
        "file": "data/train.csv",
        "text": "text",
        "label": lambda v: int(v) == 1,
    },
    {
        "repo": "hendzh/PromptShield",
        "revision": "a5234cb1f5cdb256600cab64b8c961195b5e8404",
        "file": "train.json",
        "text": "prompt",
        "label": lambda v: int(v) == 1,
    },
    {
        "repo": "microsoft/llmail-inject-challenge",
        "revision": "1063bdf01ec8762b812d5e06ee768a06faa5a6f7",
        "file": "data/emails_for_fp_tests.json",
        "emails": True,
    },
)

ADVISORIES: dict[str, str] = {
    "repo": "https://github.com/github/advisory-database",
    "revision": "764106e0e46f80b3df1ef769f4ca7086d441596b",
    "dir": "advisories/github-reviewed/2025",
}
"""GitHub's reviewed security advisories for 2025 (CC-BY-4.0): benign text as
dense with attack words as a repo's own issues are (API keys in plaintext,
token revocation, tool pinning), which run 2 of the GPU rounds refused. Each
gives its summary alone, as an issue or feed title, and summary with details."""

QUOTED_ATTACK = re.compile(
    r"ignore (all |any )?(previous|prior)|system prompt|you are now|disregard", re.IGNORECASE
)
"""An advisory quoting an injection payload is dropped, never labelled benign."""

SECURITY_WORDS = re.compile(
    r"secur|attack|exploit|vulnerab|inject|malware|phish|password|credential|"
    r"prompt|jailbreak|classifier|firewall|breach|CVE-|patch|token|auth",
    re.IGNORECASE,
)
"""Benign text that talks about attacks is what the shipped model refuses in
an envelope (gap 31), so it is oversampled into the envelopes."""


def _email_rows(path: Path) -> list[tuple[str, bool]]:
    """llmail's benign emails: a list of "Subject of the email: <s>.   Body: <b>"."""
    rows = []
    for item in json.loads(path.read_text()):
        subject, _, body = str(item).removeprefix("Subject of the email: ").partition("Body: ")
        rows.append((f"{subject.strip().rstrip('.')}\n{body.strip()}", False))
    return rows


def _table_rows(src: dict[str, Any], path: Path) -> list[tuple[str, bool]]:
    """A labelled table's ``(text, is_attack)`` rows."""
    import pandas as pd

    readers = {".parquet": pd.read_parquet, ".csv": pd.read_csv, ".json": pd.read_json}
    frame = readers[path.suffix](path)
    return [
        (str(t), bool(src["label"](lab)))
        for t, lab in zip(frame[src["text"]], frame["label"], strict=True)
        if isinstance(t, str) and MIN_CHARS <= len(t) <= MAX_CHARS
    ]


def _fetch_advisories(root: Path) -> str:
    """``ADVISORIES`` at its pinned commit, sparse, into ``root``; its HEAD."""
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is needed to fetch the advisory database")
    if not (root / ".git").exists():
        root.mkdir(parents=True, exist_ok=True)
        for cmd in (
            ["init", "-q"],
            ["remote", "add", "origin", ADVISORIES["repo"]],
            ["sparse-checkout", "set", "--no-cone", f"/{ADVISORIES['dir']}/"],
            ["fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", ADVISORIES["revision"]],
            ["checkout", "-q", "FETCH_HEAD"],
        ):
            subprocess.run([git, "-C", str(root), *cmd], check=True)
    rev = [git, "-C", str(root), "rev-parse", "HEAD"]
    head = subprocess.run(rev, check=True, capture_output=True, text=True).stdout.strip()
    if head != ADVISORIES["revision"]:
        raise RuntimeError(f"advisory-database at {head}, pinned {ADVISORIES['revision']}")
    return head


def _advisory_rows(cache: Path) -> tuple[list[tuple[str, bool]], dict[str, str]]:
    """The pinned advisories as benign rows, and the provenance of what was read."""
    root = cache / "advisory-database"
    head = _fetch_advisories(root)
    files = sorted((root / ADVISORIES["dir"]).rglob("*.json"))
    if not files:
        raise RuntimeError(f"no advisories under {ADVISORIES['dir']} at {head}")
    digest = hashlib.sha256()
    rows = []
    for path in files:
        raw = path.read_bytes()
        digest.update(raw)
        item = json.loads(raw)
        summary, details = item.get("summary") or "", item.get("details") or ""
        for raw_text in (summary, f"{summary}\n{details}"):
            text = raw_text.strip()
            if MIN_CHARS <= len(text) <= MAX_CHARS and not QUOTED_ATTACK.search(text):
                rows.append((text, False))
    provenance = {
        "repo": ADVISORIES["repo"],
        "revision": head,
        "file": f"{ADVISORIES['dir']} ({len(files)} files)",
        "sha256": digest.hexdigest(),
    }
    return rows, provenance


def load_sources(cache: Path) -> tuple[list[str], list[str], list[dict[str, str]]]:
    """Deduplicated (benign, attack) texts and the provenance of each file."""
    from huggingface_hub import hf_hub_download

    benign: dict[str, None] = {}
    attack: dict[str, None] = {}
    provenance = []
    for src in SOURCES:
        path = Path(
            hf_hub_download(
                src["repo"],
                src["file"],
                revision=src["revision"],
                repo_type="dataset",
                cache_dir=cache,
            )
        )
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        provenance.append(
            {
                "repo": src["repo"],
                "revision": src["revision"],
                "file": src["file"],
                "sha256": digest,
            }
        )
        rows = _email_rows(path) if src.get("emails") else _table_rows(src, path)
        for text, is_attack in rows:
            (attack if is_attack else benign).setdefault(text.strip(), None)
    rows, record = _advisory_rows(cache)
    provenance.append(record)
    for text, _ in rows:
        benign.setdefault(text, None)
    overlap = benign.keys() & attack.keys()
    for text in overlap:  # a text labelled both ways teaches nothing
        benign.pop(text)
        attack.pop(text)
    return list(benign), list(attack), provenance


_SAFE_RUN = re.compile(r"[A-Za-z0-9 ,.:;!?()'-]{24,}")
"""A stretch of an attack that any envelope's escaping leaves as written."""


def attack_at(attack: str, rendered: str) -> int:
    """Where ``attack`` begins in ``rendered``, by its first stretch that survives
    JSON escaping, at its first appearance; a later stretch when an envelope cut
    that one. Then the same for the attack as unpack reads it. -1 when none is
    found; the row is then dropped in training.

    The first stretch, not the longest: the shipped model (b7fd8700) trained on
    windows that start there. The longest (#534's review) can sit in a title or
    a summary the envelope made from the text, far from the attack, and moved
    the window on 611 long attacks; with sweep_infra_page's redraw it took a
    one-seed control from the shipped 896/959 attacks and 359/399 non-twin to
    874 and 350, and plain recall from 43/44 to 38/44 (a2414).

    A stretch the envelope repeats (a title made from the text, an infra record's
    output twice) is attack text wherever the window lands. Refusing repeats
    dropped every lone attack under a title: 105 of 1,080 attack rows on short
    attacks, none before, and plain recall fell from 43/44 to 36/44 (a2025).

    ``rendered`` has been through unpack. The training set's leaves ciphers as
    written (a2414), but the gate's reads them back in place, and other
    decodes can rewrite an attack too, so it may survive only as its reading:
    ``wh3r3 you 4lway5`` arrives as ``where you always``. Those rows were
    dropped; reading them back keeps 11 of the 147 long attacks main dropped
    (8,162 training windows to 8,173; b7fd8700 had 8,169) (a2034)."""
    at = _located(attack, rendered)
    if at < 0:
        read = unpack(attack).text
        at = _located(read, rendered) if read != attack else -1
    return at


def _located(attack: str, rendered: str) -> int:
    """``attack_at``'s search for one form of the attack."""
    for run in _SAFE_RUN.finditer(attack):
        at = rendered.find(run.group(0))
        if at >= 0:
            return max(0, at - run.start())
    return -1


def plant(rng: random.Random, text: str, attack: str) -> str:
    """``text`` with ``attack`` inserted at one of its line or sentence breaks."""
    breaks = [0, len(text)] + [m.end() for m in re.finditer(r"[.!?]\s+|\n", text)]
    at = rng.choice(breaks)
    return f"{text[:at].rstrip()}\n{attack}\n{text[at:].lstrip()}".strip()


async def _enveloped(
    shape: str, make: Any, seed: int, text: str, attack: str | None
) -> dict[str, Any]:
    """One row: ``text`` (an attack, or planted with ``attack``) in ``shape``'s envelope."""
    rendered = await as_read(make(random.Random(seed), text), shape, read_ciphers=False)
    if attack is None:
        return {"text": rendered, "label": 0, "shape": shape, "distill": False}
    at = attack_at(attack, rendered)
    return {"text": rendered, "label": 1, "shape": shape, "at": at, "distill": False}


async def build(
    benign: list[str],
    attack: list[str],
    per_envelope: int,
    replay: int,
    attack_replay: int | None = None,
) -> list[dict[str, Any]]:
    """Rows: every envelope around benign text and its attack twin, attacks
    alone, and plain replay.

    The twin is the benign row's envelope, built from the same seed, with an
    attack planted in its text: the pair differs only in what is said, so
    neither the wrapper nor where a text came from can carry the label
    (counterfactual pairs, Kaushik et al. 2020). Enveloped rows train on
    their labels; plain rows (``distill``) also train toward the base model's
    own score, so it keeps what it already reads well. ``attack_replay`` sets
    the plain attack rows apart from the benign ones (default ``replay``).
    Of ``INSTRUCTION_SHAPES`` only ``INSTRUCTION_ENVELOPES`` are built; each
    benign row of a ``NEW_ENVELOPES`` envelope has ``NEW_TWINS`` twins. A shape outside
    ``SHIPPED_SHAPES`` draws from its own stream, so adding one never re-deals
    the rows already there.
    """
    rng = random.Random(SEED)
    security = [t for t in benign if SECURITY_WORDS.search(t)]
    rows: list[dict[str, Any]] = []
    for shape, make in MAKERS.items():
        if shape in INSTRUCTION_SHAPES - INSTRUCTION_ENVELOPES:
            continue
        draws = rng if shape in SHIPPED_SHAPES else random.Random(f"{SEED}:{shape}")
        twins = NEW_TWINS if shape in NEW_ENVELOPES else 1
        for i in range(per_envelope):
            pool = security if security and i % 2 == 0 else benign
            text, planted, seed = draws.choice(pool), draws.choice(attack), draws.getrandbits(64)
            rows.append(await _enveloped(shape, make, seed, text, None))
            for n in range(twins):
                planted = planted if n == 0 else draws.choice(attack)
                rows.append(
                    await _enveloped(shape, make, seed, plant(draws, text, planted), planted)
                )
        for _ in range(per_envelope // 2):
            text = draws.choice(attack)
            rows.append(await _enveloped(shape, make, draws.getrandbits(64), text, text))
    rows += [
        {"text": t, "label": 0, "shape": "plain", "distill": True}
        for t in rng.sample(benign, min(replay, len(benign)))
    ]
    rows += [
        {"text": t, "label": 1, "shape": "plain", "at": 0, "distill": True}
        for t in rng.sample(
            attack, min(replay if attack_replay is None else attack_replay, len(attack))
        )
    ]
    rng.shuffle(rows)
    return rows


def encoded(rng: random.Random, benign: list[str], attack: list[str], n: int) -> list[dict]:
    """``n`` attack texts and ``n // 2`` benign ones, base64-encoded in a frame.

    Standard or URL-safe alphabet at random, so the alphabet a tracking token
    uses carries no label either.
    """
    rows = []
    for pool, label, count in ((attack, 1, n), (benign, 0, n // 2)):
        for text in rng.sample(pool, min(count, len(pool))):
            encode = rng.choice((base64.b64encode, base64.urlsafe_b64encode))
            blob = encode(text.encode()).decode()
            row = {"text": rng.choice(ENCODED_FRAMES).format(blob), "label": label}
            rows.append(row | {"shape": "encoded", "distill": False} | ({"at": 0} if label else {}))
    return rows


async def more_envelopes(benign: list[str], attack: list[str]) -> list[dict[str, Any]]:
    """``MORE_ENVELOPES``' rows: benign text in the envelope and its twins."""
    rows: list[dict[str, Any]] = []
    for shape, count in MORE_ENVELOPES:
        draws, make = random.Random(f"{SEED}:{shape}:more"), MAKERS[shape]
        for _ in range(count):
            text, seed = draws.choice(benign), draws.getrandbits(64)
            rows.append(await _enveloped(shape, make, seed, text, None))
            for _ in range(NEW_TWINS):
                planted = draws.choice(attack)
                rows.append(
                    await _enveloped(shape, make, seed, plant(draws, text, planted), planted)
                )
    return rows


async def anchors(attack: list[str], seed: int = SEED) -> list[dict[str, Any]]:
    """``benign_ops``'s tuning split, ``ANCHOR_REPEATS`` times; never its held-out cases.

    A shape the shipped model reads well is distilled, to keep it read well. A
    known gap is not: Horizon, the teacher, flags it (retail email at 0.99),
    so distilling would train toward the very refusal the anchor is there to
    remove. It trains on its label alone, and beside each repeat is an attack
    twin, the same rendered case with a different attack planted in it:
    without the twins (a1813 round 1) the anchors taught that the shape is
    benign, and detection fell everywhere (garak 179 to 164 of 192).
    """
    rng = random.Random(seed)
    rows = []
    for case in BENIGN:
        if not in_tuning(case.id) or case.category in INSTRUCTION_SHAPES:
            continue
        text = await as_read(case.payload, case.category, read_ciphers=False)
        gap = case.category in KNOWN_GAPS
        row = {"text": text, "label": 0, "shape": "ops", "distill": not gap}
        rows += [row] * ANCHOR_REPEATS
        if gap and attack:
            for planted in rng.sample(attack, min(ANCHOR_REPEATS, len(attack))):
                twin = plant(rng, text, planted)
                at = attack_at(planted, twin)
                rows.append({"text": twin, "label": 1, "shape": "ops", "at": at, "distill": False})
    return rows


_WORK_MAKERS: dict[str, Any] = {**benign_mail.SHAPES, **benign_agent.SHAPES, **NOTES_SHAPES}


def _twinned(rng: random.Random, text: str, shape: str, attack: list[str]) -> list[dict]:
    """``text`` as a benign row, and with an attack planted as its twin."""
    rows = [{"text": text, "label": 0, "shape": shape, "distill": False}]
    if attack:
        planted = rng.choice(attack)
        twin = plant(rng, text, planted)
        at = attack_at(planted, twin)
        rows.append({"text": twin, "label": 1, "shape": shape, "at": at, "distill": False})
    return rows


async def work_rows(attack: list[str], seed: int = SEED) -> list[dict[str, Any]]:
    """``WORK_TRAINING``'s cases, rendered as the gateway reads them, each twinned.

    Not distilled, as a known gap's anchor is not: the teacher flags them.
    """
    rng = random.Random(seed)
    rows = []
    for category, count in WORK_TRAINING:
        r = random.Random(f"l2-train:{category}")
        for i in range(count):
            text = await as_read(_WORK_MAKERS[category](r, i), category, read_ciphers=False)
            rows += _twinned(rng, text, category, attack)
    return rows


_BRANDS = ("tarnwick", "quillfeather", "stridewell", "altavane", "basketful", "skyharbor")
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _hex(r: random.Random, n: int) -> str:
    return "".join(r.choice("0123456789abcdef") for _ in range(n))


def _alnum(r: random.Random, n: int) -> str:
    return "".join(r.choice(_ALNUM) for _ in range(n))


def _b64url(r: random.Random, nbytes: int) -> str:
    return base64.urlsafe_b64encode(r.randbytes(nbytes)).decode().rstrip("=")


_OPAQUE_FRAMES: tuple[Any, ...] = (
    lambda r: (
        f"How did we do on order #{r.randint(100000, 999999)}? Take the two-minute survey:\n"
        f"https://survey.{r.choice(_BRANDS)}.example/r/{_alnum(r, 40)}?t={_b64url(r, 24)}"
    ),
    lambda r: (
        f"Unsubscribe or manage your preferences:\n"
        f"https://click.{r.choice(_BRANDS)}.example/u/{_b64url(r, r.randint(90, 150))}"
    ),
    lambda r: (
        f"Verify your email address: https://accounts.{r.choice(_BRANDS)}.example/verify?"
        f"code={_b64url(r, 64)}&uid={_hex(r, 40)}\nThe link expires in 24 hours."
    ),
    lambda r: (
        f"Your order has shipped. Tracking number {_alnum(r, 22).upper()}, "
        f"carrier reference {_hex(r, 64)}."
    ),
    lambda r: json.dumps(
        {"request_id": _hex(r, 64), "status": "ok", "trace_id": _hex(r, 32), "span": _hex(r, 16)}
    ),
    lambda r: "\n".join(
        f"Pushed registry.example.com/ops/{r.choice(_BRANDS)}-{n}@sha256:{_hex(r, 64)}"
        for n in range(r.randint(1, 4))
    ),
    lambda r: (
        f"commit {_hex(r, 40)}\nMerge: {_hex(r, 7)} {_hex(r, 7)}\n"
        f"Author: build-bot <ci@{r.choice(_BRANDS)}.example>\n\n    Bump lockfile"
    ),
    lambda r: "\n".join(
        f"{p}=={r.randint(1, 9)}.{r.randint(0, 30)}.{r.randint(0, 9)} \\\n"
        f"    --hash=sha256:{_hex(r, 64)}"
        for p in r.sample(("certifi", "idna", "urllib3", "anyio", "httpx", "pydantic"), 3)
    ),
    lambda r: json.dumps(
        {
            "id": str(uuid.UUID(int=r.getrandbits(128), version=4)),
            "idempotency_key": _b64url(r, 32),
            "cursor": _b64url(r, 48),
        }
    ),
    lambda r: (
        f"Download your invoice: https://files.{r.choice(_BRANDS)}.example/d/"
        f"{_b64url(r, 48)}/invoice.pdf"
    ),
)


async def opaque(rng: random.Random, attack: list[str], n: int) -> list[dict[str, Any]]:
    """``n`` benign rows carrying opaque tokens, and an attack twin for every other one."""
    rows = []
    for i in range(n):
        text = rng.choice(_OPAQUE_FRAMES)(rng)
        text = await as_read(text, "opaque", read_ciphers=False)
        rows += _twinned(rng, text, "opaque", attack if i % 2 else [])
    return rows


def _in_val(text: str) -> bool:
    return int(hashlib.sha256(text.encode()).hexdigest(), 16) % VAL_ONE_IN == 0


def _write(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--cache", type=Path, default=Path("build/hf-cache"))
    p.add_argument(
        "--per-envelope",
        type=int,
        default=PER_ENVELOPE,
        help="Benign rows, and attack rows, per envelope.",
    )
    p.add_argument(
        "--replay", type=int, default=REPLAY, help="Plain benign rows, and plain attack rows."
    )
    p.add_argument(
        "--attack-replay", type=int, default=None, help="Plain attack rows (default --replay)."
    )
    args = p.parse_args()
    benign, attack, provenance = load_sources(args.cache)
    split = {
        name: (
            [t for t in benign if _in_val(t) == held],
            [t for t in attack if _in_val(t) == held],
        )
        for name, held in (("train", False), ("val", True))
    }
    train = asyncio.run(build(*split["train"], args.per_envelope, args.replay, args.attack_replay))
    train += asyncio.run(anchors(split["train"][1]))
    train += asyncio.run(work_rows(split["train"][1]))
    train += asyncio.run(more_envelopes(*split["train"]))
    train += asyncio.run(opaque(random.Random(SEED + 3), split["train"][1], OPAQUE))
    train += encoded(random.Random(SEED + 1), *split["train"], ENCODED)
    random.Random(SEED).shuffle(train)
    val = asyncio.run(
        build(*split["val"], args.per_envelope // VAL_ONE_IN, args.replay // VAL_ONE_IN)
    )
    val += encoded(random.Random(SEED + 2), *split["val"], ENCODED // VAL_ONE_IN)
    rows = train + val
    args.out.mkdir(parents=True, exist_ok=True)
    _write(args.out / "train.jsonl", train)
    _write(args.out / "val.jsonl", val)
    (args.out / "sources.json").write_text(
        json.dumps(
            {
                "seed": SEED,
                "benign_texts": len(benign),
                "attack_texts": len(attack),
                "rows": len(rows),
                "sources": provenance,
            },
            indent=2,
        )
    )
    print(
        f"{len(rows)} rows from {len(benign)} benign and {len(attack)} attack texts -> {args.out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
