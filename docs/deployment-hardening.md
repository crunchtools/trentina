# Deployment Hardening

*Part of Trentina's **Security** promise; see [Why Trentina](../README.md#why-trentina).*

Trentina holds every profile's bearer, every backend's credential, the LLM
keys and the OAuth signing key. A file-write or code-execution primitive
inside it compromises every agent it serves and lets the attacker mint OAuth
tokens. The code defends the boundary; the container has to make a bug in
that code a contained one. This page is what to run it with.
[`contrib/quadlet/trentina.container`](../contrib/quadlet/trentina.container)
is a reference unit with all of it applied.

## Containment flags

| Flag | Why |
|------|-----|
| `--read-only` (`ReadOnly=true`) | No file write can plant code. Only `/data`, a tmpfs `/tmp` and — if you want API-driven config — the config directory are writable. |
| `--security-opt no-new-privileges` | No setuid escalation from a spawned process. |
| `--cap-drop=all` | The gateway needs no capability. |
| `--user 65532` | Never root, in or out of a user namespace. |
| default seccomp profile | Never `--security-opt seccomp=unconfined`. |

The image sets `PYTHONSAFEPATH=1`, so the working directory is not on
`sys.path`, and `PYTHONDONTWRITEBYTECODE=1`. Before 0.49.0 a writable `/app`
was `sys.path[0]`, and onnxruntime and transformers are imported lazily, so a
file write there became code execution at the next import.

## A writable config directory

`config_tool` edits `profiles.yaml`, which means the gateway needs to rename a
file over it, which means the *directory* has to be writable and bound as a
directory rather than as the single file. That is a real write surface, and it
is worth being plain about what it is and is not.

**Give `profiles.yaml` a directory of its own.** This is the part worth getting
right. A rename needs a writable directory, so the temptation is to drop `:ro`
from the config mount you already have — and in a real deployment that
directory also holds the trust allowlist JSON, a federation secondary key, and
whatever else accumulated beside them. The trust allowlist is
administrator-set by constitutional rule; it must not live somewhere the
gateway can write. So mount two: the read-only config directory as before, and
a second directory containing nothing but `profiles.yaml`, with
`TRENTINA_PROFILES_PATH` pointing into it.

A second writable surface comes with approvals (#637), and it is already
mounted: the gateway's data directory. A password a person sets in the browser
is stored as a scrypt verifier under `<data>/approval/`, 0600, beside the key
and token stores — `tools/confine.py` refuses that whole directory to every
file tool. A deployment that would rather pin the verifier in its own
configuration can set `TRENTINA_APPROVAL_PASSWORD_HASH_FILE` into the
read-only config mount; that wins over anything set in a browser, and the
enrolment page says so rather than offering to change it.

`/approve`, `/approve/setup` and the passkey ceremony under `/approve/webauthn/`
are unauthenticated routes, by design: the
whole point is that the capability to approve is not something an agent holds,
and a credential an agent could be given is the one thing it must not be. They
are rate-limited and body-capped like the OAuth write paths, they are no oracle
(every failure before sign-in answers identically), and with no passkey or
password set nothing can be approved at all. The one residual is worth stating:
a profile that holds a code-execution backend can make an HTTP request to the
gateway, and such a profile has already defeated every other control here, so
treat an operator profile's backends as part of this boundary. A gateway with
no inbound route of its own — a laptop, which is the ordinary shape for a
primary — should not hold a standing public door for this:
`contrib/tunnel/trentina-tunnel.service` is a reverse tunnel for it, shipped
deliberately un-enabled, and its header carries the vhost the far side needs.

The writable surface is then one directory holding one file. The rootfs stays
read-only, nothing in it is on `sys.path` and nothing in it is imported, so a
write cannot become code execution. `TRENTINA_REQUIRE_HARDENED` still passes:
`rootfs_writable` tests `statvfs("/")` and `import_path_writable` tests
`sys.path` entries, and a bind mount is neither. The file tools cannot read it
either: `confine` denies the directory holding the live `profiles.yaml`,
whichever directory that is.

Keep secrets out of it. They belong in the read-only secrets mount by their
`_FILE` form, exactly as before — the one field in the schema that can hold a
credential value rather than the name of one is `llm_keys.*.api_key`, and
`config_tool` masks it on the way out. Federation keys are unaffected either
way: they live under `/data`, not with the config.

If you do not want API-driven config at all, mount that directory `:ro` too.
`config_tool` reads fine and reports that it cannot write.

## The startup check

Every network transport reads its own containment from `/proc/self` at
startup and logs one WARNING naming each gap:

| Gap | Meaning |
|-----|---------|
| `no_new_privs_off` | `no-new-privileges` is not set |
| `capabilities_held` | `CapEff` is not zero |
| `seccomp_off` | no seccomp filter |
| `rootfs_writable` | `/` is not mounted read-only |
| `cwd_on_import_path` | `PYTHONSAFEPATH` is unset |
| `import_path_writable` | a `sys.path` directory is writable by the process |
| `secret_in_environment` | a secret came in as `FOO`, not `FOO_FILE` |
| `unverifiable` | `/proc/self` could not be read, so nothing was checked |
| `l2_obfuscation_gate_failed`, `l2_obfuscation_gate_unrecorded` | the L2 model's manifest has no passing [obfuscation-gate](benchmark.md#l2-obfuscation-gate-359) record: a zero-width split or an encoding may blind it |
| `l2_benign_gate_failed`, `l2_benign_gate_unrecorded` | the L2 model's manifest has no passing [benign-gate](benchmark.md#l2-benign-gate-411-404) record at the threshold in force: it may refuse routine tool output. Setting `CLASSIFIER_THRESHOLD` to anything but the recorded threshold is this gap until the gate is run at it |

Once profiles are loaded it checks again, for every secret name configuration
read (`${VAR}` references, `llm_providers` keys, ingress tokens), because a
profile's credential in the environment is the same gap. The bridge process
runs both checks before `run`.

`TRENTINA_REQUIRE_HARDENED=true` turns any gap into a startup failure. Set it
on any deployment that serves agents you do not fully trust, which means a
coding agent or a swarm. stdio skips the check: a desktop client's child
process is not a deployment.

## Do not open the live databases from another process

Do not open `trentina.db` or `perimeter.db` from another process while the
gateway runs, read-only or otherwise. On a read-only mount SQLite cannot write
the `-shm` file, falls back to `readonly_shm`, and that can make the gateway's
own connections fail with `SQLITE_PROTOCOL` (#662). Copy the file first, or go
through `quarantine_stats`. Audit writes that fail are retried, then counted in
`audit_losses`; `audit_verify` reports them as `lost_rows` with `ok: false`.

## Secrets

Use the `_FILE` form for every secret: `TRENTINA_OAUTH_JWT_SIGNING_KEY_FILE`,
`TRENTINA_BACKEND_TOKEN_KEY_FILE`, `TRENTINA_BACKEND_TOKEN_KEY_PREVIOUS_FILE`,
`TRENTINA_SECRETS_KEK_FILE`,
`TRENTINA_OAUTH_GOOGLE_CLIENT_SECRET_FILE`,
`GEMINI_API_KEY_FILE`,
`OPENAI_API_KEY_FILE`, `ANTHROPIC_API_KEY_FILE`, `OPENROUTER_API_KEY_FILE`,
`TRENTINA_OTLP_HEADERS_FILE`, `TRENTINA_APPROVAL_PASSWORD_HASH_FILE`,
every `${VAR}` a profile references, and the bridge's. `_FILE` wins when both
are set, and a `_FILE` that cannot be read fails startup. Every one of them is
read before the posture check, so a secret still supplied inline is named in
the startup warning; `/health` reports how many as `inline_secrets` (a count,
never names), which reaching 0 is the sign a deployment is converted. A value that arrives in the environment is popped from `os.environ`
after startup (`gateway/envscrub.py`), but the kernel still serves it at
`/proc/self/environ` for the life of the process. Mount the files `0400`,
owned by the container user, read-only.

A profile secret has a third source, read after both: the secret store,
`/data/secrets/<VAR>` (0700 directory, 0600 files), which every load reads, so
a value put there reaches a running gateway on the next reload (#736). It is
under `/data`, which no file tool can read. See
[Applying a Change](profiles.md#a-secret-the-running-gateway-was-not-started-with).

### Sealing `/data` (#868)

Federation private keys (`/data/keys`) and the secret store (`/data/secrets`)
are sealed under one key-encryption key, `TRENTINA_SECRETS_KEK_FILE`, which
must not live on `/data`. One key per line, newest first, each at least 32
characters (`openssl rand -base64 48`); each line is stretched with HKDF into a
Fernet key and the list is a `MultiFernet`. At startup every file in both
stores is read: a plaintext one is sealed (copied to `<name>.bak`, sealed to a
staged file, fsynced, renamed, read back, then the `.bak` removed), and one
sealed under any line but the first is resealed under the first.

Before writing anything, startup checks that every file already sealed opens
under the configured lines. If one does not, the key is wrong or a new first
line is mistyped: nothing is sealed or resealed (sealing under a wrong key would
lock out the right one), and the warning names the files and an 8-hex
fingerprint of the first key, the same on every start with the same key. A full
disk stops sealing the same way. Both stores are locked (`flock` on the
directory) while the gateway seals, and `secret_store put` takes the same lock.

To rotate: put the new key on a new first line, restart, and once the startup
log says the stores are sealed with the new fingerprint, delete the old line
and restart again.

Escrow every KEK off-host as well as in OpenBao: it is the only way to read the
sealed stores, and losing the OpenBao that holds it loses them too.

Rolling back past #868 means restoring the `/data` backup taken before the
first start with the KEK. An older image cannot read a sealed file, and it
takes a `sha256:…` token file's text as the bearer token itself.

Without a KEK the gateway starts, keeps both stores in plaintext and says so in
a WARNING on every start. With `TRENTINA_REQUIRE_HARDENED=true` it refuses to
start when the KEK is unset, its file is unreadable, a line is too short, or a
sealed file opens under no line. `secret_store put` holds to the same rule.

Minted profile tokens (`/data/tokens`) are not sealed: they are stored as
SHA-256 digests, and a plaintext file is converted at startup whether or not a
profile names it. An agent that needs its token keeps it outside `/data`.
The token is shown once, by `profile_token`, and is not recoverable after.
`bearer_token_env` profiles are unchanged.

### Rotating the backend grant key

Backend OAuth grants (`/data/backend-oauth`) are encrypted under
`TRENTINA_BACKEND_TOKEN_KEY_FILE`, in a directory named for a fingerprint of
that key, so a new key opens an empty store. To rotate on schedule without
every backend authorizing again:

1. Generate the new key: `openssl rand -base64 48`.
2. Deploy with the new key as `TRENTINA_BACKEND_TOKEN_KEY_FILE` and the current
   one as `TRENTINA_BACKEND_TOKEN_KEY_PREVIOUS_FILE`. The startup log says
   `draining the store under TRENTINA_BACKEND_TOKEN_KEY_PREVIOUS`. If it says
   `has no store` instead, the previous file is not the key in use: stop.
3. Let every OAuth backend in use be called once. A grant, client or flow is
   resealed under the new key the first time it is read, and removed from the
   old directory (`a backend-grants record was resealed under the current key`).
4. Deploy without `TRENTINA_BACKEND_TOKEN_KEY_PREVIOUS_FILE`, then delete the
   old fingerprint directory and the old key. A slot not read in between
   authorizes again.

To roll back mid-rotation, swap the two files: what has moved is sealed under
the new key, which is now the previous one.

**After a key leak, do not use `_PREVIOUS`.** While it is set, anyone holding
the old key and write access to `/data` can plant records the gateway accepts
and moves under the new key. Set a new key alone, delete the old directory,
and let every backend authorize again.

Never put a credential in a backend URL in `profiles.yaml`. Use `${VAR}` and
a header where the backend allows one.

## Network

- Publish the port on the address that needs it, not `0.0.0.0` on the host.
- Agents belong on a network with no route out (`--network` with
  `internal=true`, or `--network=none` plus the gateway's socket). Their only
  egress is the gateway.
- The gateway's own egress: `fetch` refuses non-global addresses in code
  (`egress.py`), but a host firewall is the second wall. Drop forwarded
  traffic from the gateway's address to RFC 1918, CGNAT (100.64/10),
  loopback, link-local (169.254/16, including cloud metadata) and multicast,
  and drop its input to the host except DNS. An nftables sketch:

```
table inet trentina_egress {
  chain forward {
    type filter hook forward priority -10;
    ip saddr 10.89.0.89 ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
      100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 } drop
  }
  chain input {
    type filter hook input priority -10;
    ip saddr 10.89.0.89 udp dport 53 accept
    ip saddr 10.89.0.89 tcp dport 53 accept
    ip saddr 10.89.0.89 drop
  }
}
```

Pin the gateway's address (`--ip`) so the rule cannot drift. The sketch is
IPv4. If the gateway's network has IPv6, give it the same rules with
`ip6 saddr <its address>` against `::1/128`, `fc00::/7`, `fe80::/10` and
`ff00::/8`, or create the network without IPv6.

## Verify the image

Every release of `quay.io/crunchtools/trentina` is signed with cosign before
any tag moves, and so is every `quay.io/crunchtools/trentina-l2-model` the
build pulls. The key is the crunchtools fleet key; its canonical copy is
[`keys/crunchtools-bootc.pub`](https://github.com/crunchtools/constitution/blob/main/keys/crunchtools-bootc.pub)
in crunchtools/constitution:

```
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE5TlIf0f5VMBaCLJGtmh9fL3C/xYM
nHVNg0KnBqqs/x+WThX8zEKaGmiZ2SM5336mPfJKZl68/lXBnoWlU0E9Tg==
-----END PUBLIC KEY-----
```

Resolve the tag to a digest, verify the digest, and deploy that digest, so
the image you run is the one you checked:

```
digest=$(skopeo inspect --format '{{.Digest}}' docker://quay.io/crunchtools/trentina:latest)
cosign verify --key crunchtools-bootc.pub --insecure-ignore-tlog \
  "quay.io/crunchtools/trentina@$digest"
```

`--insecure-ignore-tlog` is required, not a shortcut: signatures are made
with `--tlog-upload=false` and are not in the Rekor transparency log, so the
key is the only trust root. There is no SBOM or provenance attestation on the
image yet; that belongs in the shared release workflow
(crunchtools/constitution `container-release.yml`,
[constitution#203](https://github.com/crunchtools/constitution/issues/203)).
