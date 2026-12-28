"""The bearer tokens the gateway minted for its own profiles, by name (#635).

A profile authenticates its agent with a bearer token, and until now the only
way to name one was an environment variable. That means a new profile needs a
new variable in the container's environment, which means a restart — and it is
worse than a restart, because the candidate config fails validation before it
is ever written: ``loader._require_env`` refuses a profile whose token variable
is not set, so ``config_tool`` restores the file and the write is refused
outright. There was no way to add an agent profile to a running gateway at all.

Naming a token instead removes that, exactly as ``key_store`` did for
federation keys: ``reload_profiles`` re-runs ``load_profiles``, which re-reads
the store, so a token minted after startup is live on the next reload.

A name, not a path, for the same reason as a key: the operator passes back the
name ``profile_token`` returned, the store joins it to its own directory, and
there is no path to validate and no traversal to defend. The name's shape is
what makes the join safe, so this reuses ``key_store``'s shape rather than
inventing a second one.

A token is stored as its SHA-256 digest, ``sha256:<64 hex>``, never as the
token: the plaintext exists only in the one ``mint`` return, which the operator
hands to the agent. A token is 256 bits of randomness, so an unsalted digest
cannot be searched, and the gateway only ever needs to compare, not recall. A
file left in the old plaintext form is migrated to a digest on first load
(``read_digest``), and every file in the store is loaded once at startup
(``digest_all``), so a token no profile names is not left in plaintext either.

The store lives beside the key store and the audit database — ``/data`` in the
container — which ``tools/confine.py`` refuses to every file tool.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
from pathlib import Path

from ..config import bool_env, get_config
from ..errors import ConfigError
from ..logsafe import exc_kind
from . import key_store, secret_file

logger = logging.getLogger(__name__)

#: The lead-in every minted token carries. An opaque random string has no shape
#: a scrubber could recognise, unlike a PEM; this is what gives it one, so
#: ``credential_shapes`` can hold it out of a log record even somewhere nobody
#: thought to hold it by hand.
MINTED_PREFIX = "trt_"

#: 32 bytes, url-safe. The token is the whole credential for a profile.
_TOKEN_BYTES = 32

_DIGEST_PREFIX = b"sha256:"
_DIGEST_RE = re.compile(r"^sha256:([0-9a-f]{64})$")


def tokens_dir() -> Path:
    """The token directory, beside the key store."""
    return Path(get_config().db_path).parent / "tokens"


def token_path(name: str) -> Path:
    """The file a token name resolves to.

    Call only with a name that matched ``key_store.KEY_NAME_RE``; that shape is
    what makes this join safe, and every caller checks it first.
    """
    return tokens_dir() / name


def ensure_tokens_dir() -> Path:
    """Create the token directory 0700, and hold it there."""
    return secret_file.private_dir("tokens")


def _encode(digest: bytes) -> bytes:
    return _DIGEST_PREFIX + digest.hex().encode("ascii") + b"\n"


def mint(name: str) -> str:
    """Write the digest of a new bearer token under ``name``; return the token.

    ``secret_file.write_once`` is what refuses an existing name, so a token in
    use is never replaced underneath a live profile; rotation is a new name.

    Only the digest reaches disk. The value is NOT passed to ``logsafe.hold``:
    nothing retains it after this return, and ``credential_shapes`` recognises
    the ``trt_`` lead-in in any log record, so there is nothing to hold.
    """
    ensure_tokens_dir()
    path = token_path(name)
    token = MINTED_PREFIX + secrets.token_urlsafe(_TOKEN_BYTES)
    digest = hashlib.sha256(token.encode("utf-8")).digest()
    secret_file.write_once(path, _encode(digest))
    return token


def _read_bytes(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def parse_digest(raw: bytes) -> bytes | None:
    """The 32 raw bytes of a ``sha256:<64 hex>`` value, or None for anything else."""
    match = _DIGEST_RE.match(raw.decode("utf-8", errors="replace").strip())
    return bytes.fromhex(match.group(1)) if match else None


def _migrate(path: Path, legacy: bytes) -> bytes:
    """Replace a plaintext token file with its digest, crash-safely.

    The backup goes first so the plaintext is never the only copy at the moment
    of the rename. A crash before the rename leaves the original intact and the
    rerun redoes this; a crash after it leaves a ``.bak`` the next successful
    read removes.
    """
    digest = hashlib.sha256(legacy.decode("utf-8").strip().encode("utf-8")).digest()
    bak = path.with_name(path.name + ".bak")
    secret_file.replace_atomically(bak, legacy)
    secret_file.replace_atomically(path, _encode(digest))
    _confirm_digest(path, digest)
    bak.unlink(missing_ok=True)
    return digest


def _confirm_digest(path: Path, digest: bytes) -> None:
    """Refuse to drop the backup unless ``path`` now reads back as ``digest``."""
    if parse_digest(_read_bytes(path)) != digest:
        raise OSError(f"token {path.name!r}: migration did not read back as a digest")


def read_digest(name: str) -> bytes:
    """The stored SHA-256 of the token ``name`` (32 raw bytes), or raise.

    Read on every load and every reload, which is what makes a token minted
    after startup take effect without one. A legacy plaintext file is migrated
    here, on first load. A successful read of a digest file also removes a
    leftover ``.bak`` or ``.staged``: that is the crash recovery.

    Raises:
        OSError: the file is missing or unreadable.
        ValueError: the file is empty, or starts like a digest and is not one.
    """
    path = token_path(name)
    raw = _read_bytes(path)
    digest = parse_digest(raw)
    if digest is None:
        if not raw.strip():
            raise ValueError("is empty")
        # A damaged digest is not a plaintext token: migrating it would make
        # the digest's own text a bearer that authenticates.
        if raw.strip().startswith(_DIGEST_PREFIX):
            raise ValueError("holds a malformed digest")
        digest = _migrate(path, raw)
        logger.warning("token_store: migrated token %r from plaintext to a digest", name)
        return digest
    for suffix in (".bak", ".staged", ".bak.staged"):
        path.with_name(path.name + suffix).unlink(missing_ok=True)
    return digest


def digest_all() -> int:
    """Load every token in the store once, so none is left in plaintext; return how many.

    ``read_digest`` migrates a plaintext file only when a profile names it, so
    a token minted for a profile since removed, or placed by hand, stayed
    plaintext on the volume for as long as nobody named it. Called at startup,
    before the first profile load. A file that will not load may still be a
    plaintext bearer, so ``TRENTINA_REQUIRE_HARDENED`` refuses to start over
    one, as ``at_rest`` does over a file it cannot seal. Otherwise it is said
    by name and left as it is: one a profile uses fails that profile's load
    anyway.

    Raises:
        ConfigError: hardened, and a file did not load.
    """
    directory = tokens_dir()
    if not directory.is_dir():
        return 0
    loaded = 0
    failed: list[str] = []
    for path in sorted(directory.iterdir()):
        # The name shape refuses a dot, so a .bak or .staged is never loaded.
        if not key_store.KEY_NAME_RE.fullmatch(path.name) or path.is_symlink():
            continue
        try:
            read_digest(path.name)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            logger.warning(
                "token_store: token %r could not be loaded: %s", path.name, exc_kind(exc)
            )
            failed.append(path.name)
            continue
        loaded += 1
    if failed and bool_env("TRENTINA_REQUIRE_HARDENED", False):
        raise ConfigError(
            f"TRENTINA_REQUIRE_HARDENED is set and {len(failed)} stored token(s) could not "
            f"be loaded, so may still be plaintext: {', '.join(failed)}"
        )
    return loaded
