"""Posture lint for profiles.yaml (#269, from the #90 audit).

The loader decides whether a profiles file is VALID. This decides whether it
is SAFE, in the ways the #90 audit and its successors found live:

- ``shared-write-backend``: two profiles reach the same backend URL and both
  hold a write tool on it. Whatever one writes the other can read, which is a
  message board between agents unless someone decided it should be one. That
  decision is recorded in an optional top-level ``shared_backends`` list,
  which the loader ignores::

      shared_backends:
        - url: "http://mcp-memory:8000/mcp"
          profiles: [kagetora, takeda]
          reason: "shared memory is the point of this pair (RT #1234)"

- ``toxic-flow``: one profile holds open fetch, a public inbox (alert ingress or
  Matrix) and an outbound-comms tool with no request guard. Untrusted input
  arrives, instructions can be fetched, and something can be sent out: the
  incident's shape in one profile.
- ``require-default-open``: a ``TRENTINA_REQUIRE_*`` switch whose default is
  not fail-closed.
- ``guarded-tool-no-destination``: a tool under ``semantic_request_guards`` whose
  backend declares no ``destination_params`` entry for it (#456). The
  gatekeeper is then told the destination is unknown, so it cannot know
  whether the call is a first contact.
- ``oauth-email-only``: an OAuth profile with ``allowed_emails`` and no
  ``allowed_subjects`` (#458). Google can reassign an address to another
  account, which then passes the allowlist; it never reassigns a ``sub``.
- ``agent-self-authorize``: an agent-role profile, not a declared assistant,
  with ``auth.self_authorize`` on a backend (#479). It can start its own
  logins, so the operator should have meant it.

Both posture checks are for profiles that run unattended, such as swarm or
coding agents. A personal assistant that a person talks to directly holds
broad tools on purpose, so declare it, with a reason, in an optional top-level
``assistants`` list, which the loader also ignores::

      assistants:
        profiles: [josui, kagetora]
        reason: "personal assistants, used interactively; broad tools intended"

An assistant is exempt from ``toxic-flow``. A shared write backend is still
flagged when any profile on it is not an assistant, because an unattended
profile writing where an assistant reads is the channel this check is for.
Every profile not listed is linted, so a new profile is checked by default.

Tool names are judged from the allowlist alone, because the lint runs without
the backends. A wildcard counts as holding whatever it could admit: a glob that
admits a write tool the backend adds next month holds it already.

    python -m trentina.gateway.profile_lint /config/profiles.yaml

exits 1 with one line per finding, 0 when clean, 2 when the file cannot be read.
"""

from __future__ import annotations

import ast
import re
import sys
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from .errors import ProfileConfigError
from .loader import duplicate_keys
from .profile_extends import resolve as resolve_extends

#: A leading token that makes a tool a write: create_issue, memory_store, deletePostTool.
WRITE_VERBS = frozenset(
    {
        "add", "append", "approve", "assign", "batch", "cancel", "complete", "copy", "create",
        "delete", "deploy", "disable", "dispatch", "draft", "edit", "enable", "import",
        "ingest", "insert", "log", "manage", "mark", "mask", "merge", "modify", "move",
        "post", "promote", "prune", "publish", "pull", "purge", "reject", "reload", "remove",
        "rename", "reorder", "reply", "request", "rerun", "reset", "resolve", "restart",
        "retry", "run", "save", "schedule", "send", "set", "source", "start", "stop", "store",
        "tag", "take", "teardown", "toggle", "transition", "trigger", "unmask", "update",
        "upload", "upsert", "write",
    }
)  # fmt: skip

#: A leading token that makes a tool outbound communication on its own.
OUTBOUND_VERBS = frozenset(
    {"send", "post", "reply", "publish", "notify", "share", "forward", "dispatch", "schedule"}
)

#: With a write verb, these make it outbound: create_post, add_ticket_comment.
COMMS_NOUNS = frozenset(
    {"post", "posts", "comment", "message", "messages", "mail", "email", "reply", "tweet",
     "webhook", "ticket", "page", "media"}
)  # fmt: skip

#: A first token that makes a tool read-only whatever follows.
READ_VERBS = frozenset(
    {"get", "list", "search", "read", "query", "fetch", "show", "describe", "status", "find",
     "analyze", "count", "view", "check", "inspect", "lookup", "whoami"}
)  # fmt: skip

#: Tokens that fill a wildcard to ask what a glob could admit.
_FILLERS = tuple(
    fill
    for verb in sorted(WRITE_VERBS | OUTBOUND_VERBS)
    for fill in (verb, f"{verb}_x", f"x_{verb}", f"{verb}_message", f"{verb}_post")
)

#: With a write verb, these make a tool mint or move a release, or lift what guards one:
#: create_release, delete_tag, update_ruleset, set_org_fork_pr_approval (a1093).
RELEASE_NOUNS = frozenset(
    {"release", "releases", "tag", "tags", "ref", "refs", "ruleset", "rulesets", "org", "orgs"}
)

#: Names a release-tool glob is filled with: what ``create_*`` on a forge admits.
_RELEASE_FILLERS = (
    "create_release", "update_release", "publish_release", "delete_release",
    "create_tag", "delete_tag", "create_ref", "update_ref",
    "create_ruleset", "update_ruleset", "delete_ruleset", "set_org_policy",
    "create_org_actions_policy", "update_org_actions_policy",
)  # fmt: skip

#: A backend name or host carrying one of these is a forge.
FORGE_WORDS = ("github", "gitlab", "gitea", "forgejo")

_TOKEN_RE = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")
_REQUIRE_RE = re.compile(r"^TRENTINA_REQUIRE_[A-Z0-9_]+$")
FETCH_TOOL = "fetch_tool"
INTERNAL_SCHEME = "internal://"
DECOY_SCHEME = "decoy://"


@dataclass(frozen=True)
class Finding:
    """One posture problem. Every name in it comes from the operator's file."""

    code: str
    message: str

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


def tokens(name: str) -> list[str]:
    """``personal_send_gmail_message`` and ``integrationSchedulePostTool`` as lowercase words."""
    return [t.lower() for part in name.split("_") for t in _TOKEN_RE.findall(part)]


def classify(name: str) -> set[str]:
    """``{"write"}``, ``{"write", "outbound"}``, or nothing, from the name alone.

    The verb is looked for in the first two words, so a namespace prefix
    (``github_create_issue``, ``memory_store``) still counts and a noun later
    in the name (``crunch_get_post``) does not.
    """
    words = tokens(name)
    if not words or words[0] in READ_VERBS:
        return set()
    head = words[:2]
    kinds: set[str] = set()
    if any(w in WRITE_VERBS for w in head):
        kinds.add("write")
    if any(w in OUTBOUND_VERBS for w in head) or (
        "write" in kinds and any(w in COMMS_NOUNS for w in words)
    ):
        kinds.add("outbound")
    return kinds


def _admits(backend: dict[str, Any], name: str) -> bool:
    allow = backend.get("tools_allow", ["*"])
    deny = backend.get("tools_deny") or []
    return any(fnmatchcase(name, p) for p in allow) and not any(fnmatchcase(name, p) for p in deny)


def held_tools(backend: dict[str, Any]) -> dict[str, set[str]]:
    """Each allow pattern that holds a write or outbound tool, and which kinds.

    A literal is judged by its name. A glob is filled with synthetic names and
    judged by the ones it would admit past ``tools_deny``.
    """
    held: dict[str, set[str]] = {}
    for pattern in backend.get("tools_allow", ["*"]):
        if not any(c in pattern for c in "*?["):
            candidates: tuple[str, ...] = (pattern,)
        else:
            candidates = tuple(pattern.replace("*", fill).replace("?", "x") for fill in _FILLERS)
        kinds: set[str] = set()
        for name in candidates:
            if fnmatchcase(name, pattern) and _admits(backend, name):
                kinds |= classify(name)
        if kinds:
            held[pattern] = kinds
    return held


def _constrains(guard: dict[str, Any]) -> bool:
    """A request guard that narrows something: an allow list with no catch-all.

    ``allow: ["*"]`` admits every value, and a deny list admits everything it
    did not think of, so neither makes a tool guarded.
    """
    for constraint in guard.values():
        allow = (constraint or {}).get("allow") or []
        if allow and not any(set(p) <= set("*?") for p in allow):
            return True
    return False


def _guarded(backend: dict[str, Any], pattern: str) -> bool:
    """A literal tool whose guard narrows it. A glob never is: guards key on exact names."""
    if any(c in pattern for c in "*?["):
        return False
    return _constrains((backend.get("literal_request_guards") or {}).get(pattern) or {})


def _endpoint(url: str) -> str:
    """``scheme://host:port`` of a backend URL, for a finding's text.

    Backend URLs carry credentials in userinfo, path or query (postiz's key is
    a path segment, rotv's a query parameter), and this output lands in CI and
    deploy logs. Findings group on the full URL; they print only this.
    """
    parts = urlsplit(url)
    if parts.scheme == "unix":
        return f"unix:{parts.path.rpartition('/')[2]}"
    host = parts.hostname or "?"
    return f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")


def _profiles(profiles_file: dict[str, Any]) -> dict[str, dict[str, Any]]:
    profiles = profiles_file.get("profiles") or {}
    return {str(name): body or {} for name, body in profiles.items()}


def assistants(profiles_file: dict[str, Any]) -> frozenset[str]:
    """Profiles declared interactive assistants. A declaration without a reason
    is not a decision, so it exempts nothing."""
    entry = profiles_file.get("assistants") or {}
    if not isinstance(entry, dict) or not str(entry.get("reason", "")).strip():
        return frozenset()
    return frozenset(map(str, entry.get("profiles") or []))


def _allowances(profiles_file: dict[str, Any]) -> list[tuple[str, frozenset[str]]]:
    found: list[tuple[str, frozenset[str]]] = []
    for entry in profiles_file.get("shared_backends") or []:
        if not isinstance(entry, dict) or not str(entry.get("reason", "")).strip():
            continue  # an allowance with no reason is not a decision
        found.append((str(entry.get("url", "")), frozenset(map(str, entry.get("profiles", [])))))
    return found


def _uncovered_writers(holders: set[str], groups: list[frozenset[str]]) -> list[str]:
    """Writers some allowance for this URL does not pair with every other writer."""
    if any(holders <= group for group in groups):
        return []  # one allowance names every writer
    uncovered = []
    for profile in sorted(holders):
        allowed_with_profile = {profile}.union(*(g for g in groups if profile in g))
        if not holders <= allowed_with_profile:
            uncovered.append(profile)
    return uncovered


def check_shared_write_backends(profiles_file: dict[str, Any]) -> list[Finding]:
    """Profiles holding write tools on one backend URL with no allowance: one finding per URL.

    Linear in profiles, not pairs: a profile is covered when the allowances it
    is in, for this URL, name every other writer. The finding lists the
    profiles that are not, so 1,200 agents on one backend is one line.
    """
    writers: dict[str, set[str]] = {}
    for profile, body in _profiles(profiles_file).items():
        for backend in (body.get("backends") or {}).values():
            url = str(backend.get("url", "")).rstrip("/")
            if url.startswith((INTERNAL_SCHEME, DECOY_SCHEME)):
                continue  # in-process, per profile; the shared state inside is #263's
            if any("write" in kinds for kinds in held_tools(backend).values()):
                writers.setdefault(url, set()).add(profile)
    allowed = _allowances(profiles_file)
    exempt = assistants(profiles_file)
    findings = []
    for url, holders in sorted(writers.items()):
        if len(holders) < 2 or holders <= exempt:
            continue
        groups = [ps for u, ps in allowed if u.rstrip("/") == url]
        uncovered = _uncovered_writers(holders, groups)
        if uncovered:
            findings.append(
                Finding(
                    "shared-write-backend",
                    f"{len(holders)} profiles hold write tools on {_endpoint(url)} and "
                    f"{', '.join(repr(p) for p in uncovered)} share it with a profile no "
                    "allowance pairs them with; declare them under shared_backends with a "
                    "reason, or cut the write tools",
                )
            )
    return findings


def _open_fetch(body: dict[str, Any]) -> str | None:
    for name, backend in (body.get("backends") or {}).items():
        if not str(backend.get("url", "")).startswith(INTERNAL_SCHEME):
            continue
        if not _admits(backend, FETCH_TOOL):
            continue
        guard = (backend.get("literal_request_guards") or {}).get(FETCH_TOOL) or {}
        if not _constrains({"url": guard.get("url")}):
            return str(name)
    return None


def _public_inbox(body: dict[str, Any]) -> str | None:
    for key in ("alert_ingress", "matrix_ingress", "matrix_bridge", "bridges"):
        if body.get(key):
            return key
    return None


def _unguarded_outbound(body: dict[str, Any]) -> list[str]:
    found = []
    for name, backend in (body.get("backends") or {}).items():
        if str(backend.get("url", "")).startswith((INTERNAL_SCHEME, DECOY_SCHEME)):
            # Trentina's own tools (fetch is the open-fetch leg, none sends), or no tool at all.
            continue
        for pattern, kinds in held_tools(backend).items():
            if "outbound" in kinds and not _guarded(backend, pattern):
                found.append(f"{name}:{pattern}")
    return found


def check_toxic_flows(profiles_file: dict[str, Any]) -> list[Finding]:
    """A profile with open fetch, a public inbox and an unguarded outbound tool together."""
    findings = []
    exempt = assistants(profiles_file)
    for profile, body in _profiles(profiles_file).items():
        if profile in exempt:
            continue
        fetch, inbox, outbound = _open_fetch(body), _public_inbox(body), _unguarded_outbound(body)
        if fetch and inbox and outbound:
            findings.append(
                Finding(
                    "toxic-flow",
                    f"profile {profile!r} holds open fetch ({fetch}), a public inbox ({inbox}) "
                    f"and unguarded outbound tools ({', '.join(sorted(outbound))}); guard the "
                    "outbound tools, guard fetch_tool's url, or drop one of the three",
                )
            )
    return findings


def check_guarded_destinations(profiles_file: dict[str, Any]) -> list[Finding]:
    """A guarded tool whose destination the audit never records (#456)."""
    findings = []
    for profile, body in _profiles(profiles_file).items():
        guarded = body.get("semantic_request_guards")
        if not isinstance(guarded, dict):
            continue
        backends = body.get("backends") or {}
        for backend, tools in (guarded.get("tools") or {}).items():
            spec = backends.get(backend)
            declared = (spec.get("destination_params") or {}) if isinstance(spec, dict) else {}
            for tool in tools or ():
                if tool not in declared:
                    findings.append(
                        Finding(
                            "guarded-tool-no-destination",
                            f"profile {profile!r} guards {backend}/{tool} with no "
                            "destination_params entry for it, so the gatekeeper cannot "
                            "tell a first contact from a regular one",
                        )
                    )
    return findings


def check_oauth_subjects(profiles_file: dict[str, Any]) -> list[Finding]:
    """An OAuth profile that admits whoever holds an address, not an account (#458)."""
    findings = []
    for profile, body in _profiles(profiles_file).items():
        oauth = body.get("oauth")
        if not isinstance(oauth, dict) or not oauth.get("enabled"):
            continue
        if oauth.get("allowed_emails") and not oauth.get("allowed_subjects"):
            findings.append(
                Finding(
                    "oauth-email-only",
                    f"profile {profile!r} admits OAuth by email alone, which Google can "
                    "reassign to another account; add the sub from its 'oauth ok' log "
                    "line to oauth.allowed_subjects",
                )
            )
    return findings


def check_self_authorize(profiles_file: dict[str, Any]) -> list[Finding]:
    """An agent profile that can start its own backend logins (#479).

    Not an error: a human still consents at the authorization server. But an
    agent that can put an authorize link in front of that human is one more
    way to be granted something, and the operator should have chosen it. A
    declared assistant is exempt: the person it serves is the one consenting.
    """
    findings = []
    exempt = assistants(profiles_file)
    for profile, body in _profiles(profiles_file).items():
        if body.get("role", "agent") != "agent" or profile in exempt:
            continue
        for backend, spec in (body.get("backends") or {}).items():
            auth = spec.get("auth") if isinstance(spec, dict) else None
            if isinstance(auth, dict) and auth.get("self_authorize") is True:
                findings.append(
                    Finding(
                        "agent-self-authorize",
                        f"profile {profile!r} is an agent profile that can start its own "
                        f"login to backend {backend!r} (auth.self_authorize)",
                    )
                )
    return findings


def mints_releases(name: str) -> bool:
    """A write on a release, tag, ref, ruleset or org: ``create_release``, ``update_ruleset``.

    The verb is the one ``classify`` finds; the noun is looked for after it, so
    ``tag_pomodoro_to_ticket``, whose verb is ``tag``, is not one.
    """
    return "write" in classify(name) and any(w in RELEASE_NOUNS for w in tokens(name)[1:])


def _is_forge(backend: str, spec: dict[str, Any]) -> bool:
    host = urlsplit(str(spec.get("url", ""))).hostname or ""
    return any(word in f"{backend} {host}".lower() for word in FORGE_WORDS)


def release_tools(backend: str, spec: dict[str, Any]) -> list[str]:
    """Allow patterns that admit a release-minting tool past ``tools_deny``."""
    forge = _is_forge(backend, spec)
    held = []
    for pattern in spec.get("tools_allow", ["*"]):
        if not any(c in pattern for c in "*?["):
            candidates: tuple[str, ...] = (pattern,)
        elif forge:
            # The bare names catch ``create_*`` and ``*_tag``; filling the glob
            # catches a namespace prefix such as ``github_*``.
            candidates = _RELEASE_FILLERS + tuple(
                pattern.replace("*", fill).replace("?", "x") for fill in _RELEASE_FILLERS
            )
        else:
            continue
        if any(
            fnmatchcase(name, pattern) and _admits(spec, name) and mints_releases(name)
            for name in candidates
        ):
            held.append(pattern)
    return held


def check_release_minting(profiles_file: dict[str, Any]) -> list[Finding]:
    """A non-operator profile that can create or move a release, tag or ref (a936).

    A ruleset or org Actions policy write counts too (a1093): it lifts what
    guards a release tag, or decides which workflows run with secrets.
    """
    findings = []
    for profile, body in _profiles(profiles_file).items():
        if body.get("role", "agent") == "operator":
            continue
        for backend, spec in (body.get("backends") or {}).items():
            if not isinstance(spec, dict):
                continue
            held = release_tools(str(backend), spec)
            if held:
                findings.append(
                    Finding(
                        "agent-mints-releases",
                        f"profile {profile!r} is not an operator and backend {backend!r} "
                        f"admits a release/tag/ruleset/org-writing tool ({', '.join(held)}); "
                        "add them to tools_deny",
                    )
                )
    return findings


def check_federation_links(profiles_file: dict[str, Any]) -> list[Finding]:
    """What a shared profile gives a peer, where the operator probably did not mean it.

    Two findings, both specific to sharing a profile:

    ``federation-no-secondary-key`` — the link authenticates but signs no
    verdict, so the primary re-judges every response it already judged here.
    That is the double scan federation exists to remove, and it is invisible:
    the link works, it just costs twice. Not an error — #592 says to prove a
    link works before turning trust on — but an operator who left it this way
    by accident should hear so.

    ``federation-shares-write-tools`` — the profile offers a backend that can
    write, with no parameter guard on it. The peer is another gateway, so
    whatever reaches it reaches that backend; a glob is read the way
    ``check_shared_write_backends`` reads one, by asking what it could admit.
    """
    findings = []
    for profile, body in _profiles(profiles_file).items():
        federation = body.get("federation")
        if not isinstance(federation, dict):
            continue
        if not (federation.get("secondary_key_name") or federation.get("secondary_key_env")):
            findings.append(
                Finding(
                    "federation-no-secondary-key",
                    f"profile {profile!r} is shared but signs no verdict "
                    "(federation.secondary_key_name), so a primary re-judges every "
                    "response this gateway already judged",
                )
            )
        for backend, spec in (body.get("backends") or {}).items():
            if not isinstance(spec, dict):
                continue
            url = str(spec.get("url", ""))
            if url.startswith((INTERNAL_SCHEME, DECOY_SCHEME)) or spec.get("federated"):
                continue  # not offered: derivation excludes all three
            writes = sorted(
                pattern for pattern, kinds in held_tools(spec).items() if "write" in kinds
            )
            if writes and not all(_guarded(spec, pattern) for pattern in writes):
                findings.append(
                    Finding(
                        "federation-shares-write-tools",
                        f"profile {profile!r} shares backend {backend!r} with a peer and "
                        f"it can write ({', '.join(writes)}) with no parameter guard",
                    )
                )
    return findings


def check_require_defaults(source: str | None = None) -> list[Finding]:
    """Every ``TRENTINA_REQUIRE_*`` read from the environment defaults to fail-closed.

    Reads ``config.py``: a ``bool_env("TRENTINA_REQUIRE_X", <default>)`` whose
    default is anything but the literal ``True`` is a finding, and so is an
    ``os.environ.get``/``getenv`` of one, which has no typed default at all.
    """
    if source is None:
        source = (Path(__file__).resolve().parent.parent / "config.py").read_text()
    findings = []
    seen = 0
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        # Positional or keyword: bool_env(name, default) and getenv(key=...) alike.
        passed = [*node.args, *(kw.value for kw in node.keywords if kw.arg is not None)]
        named = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
        switches = [
            a.value
            for a in passed
            if isinstance(a, ast.Constant)
            and isinstance(a.value, str)
            and _REQUIRE_RE.match(a.value)
        ]
        if not switches:
            continue
        seen += 1
        callee = ast.unparse(node.func)
        default = node.args[1] if len(node.args) > 1 else named.get("default")
        closed = (
            callee.endswith("bool_env")
            and isinstance(default, ast.Constant)
            and default.value is True
        )
        if not closed:
            findings.append(
                Finding(
                    "require-default-open",
                    f"{switches[0]} is read by {callee}() with default "
                    f"{ast.unparse(default) if default is not None else 'none'}; "
                    "it must be bool_env(..., True)",
                )
            )
    if not seen:
        findings.append(
            Finding("require-default-open", "no TRENTINA_REQUIRE_* switch found in config.py")
        )
    return findings


def lint(profiles_file: dict[str, Any], *, config_source: str | None = None) -> list[Finding]:
    """Every posture finding for a parsed profiles file."""
    return [
        *check_shared_write_backends(profiles_file),
        *check_toxic_flows(profiles_file),
        *check_guarded_destinations(profiles_file),
        *check_oauth_subjects(profiles_file),
        *check_self_authorize(profiles_file),
        *check_release_minting(profiles_file),
        *check_federation_links(profiles_file),
        *check_require_defaults(config_source),
    ]


def lint_file(path: Path | str) -> list[Finding]:
    """Lint the profiles file at ``path``. Raises OSError or yaml.YAMLError if unreadable.

    Reads the text once and lints it two ways. ``lint`` works on the loaded
    mapping, which is everything posture-shaped; the duplicate-key scan works
    on the SOURCE, because by the time there is a mapping the repeat is gone —
    ``safe_load`` kept the last one and said nothing.

    Reported here as well as refused by ``load_profiles`` because this is the
    command an operator reaches for first, and a lint that comes back clean on
    a file the gateway will refuse to start on is worse than no lint. It is
    also exactly the gap that let one of mine through: I ran this, read
    "0 findings", and deployed a file with two ``defense:`` blocks.
    """
    raw_text = Path(path).read_text()
    profiles_file = yaml.safe_load(raw_text)
    if not isinstance(profiles_file, dict):
        raise yaml.YAMLError(f"{path}: not a mapping")
    duplicates = [
        Finding(
            "duplicate-key",
            f"key {key!r} is written twice in the same mapping, at line {line}. "
            "YAML keeps the LAST one silently, so the block a reader sees first "
            "is not the block that runs. The gateway refuses to load this file.",
        )
        for key, line in duplicate_keys(raw_text)
    ]
    # Linted flat, as the loader builds it: a seat's posture is what it
    # inherits plus what it writes (a2248).
    try:
        resolved = resolve_extends(profiles_file)
    except ProfileConfigError as exc:
        return [*duplicates, Finding("extends", f"{exc}. The gateway refuses to load this file.")]
    return duplicates + lint(resolved)


def main(argv: list[str] | None = None) -> int:
    """Lint the profiles file named in ``argv`` (default ``sys.argv[1:]``).

    Returns 0 when clean, 1 with one printed line per finding, 2 when the
    file cannot be read or no single path was given.
    """
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m trentina.gateway.profile_lint <profiles.yaml>")
        return 2
    try:
        findings = lint_file(args[0])
    except (OSError, yaml.YAMLError) as exc:
        # The operator's own terminal, not the gateway's journal: the parser's
        # line and cause are what fixes the file.
        print(f"profile_lint: cannot read {args[0]}: {exc}", file=sys.stderr)
        return 2
    for finding in findings:
        print(finding)
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
