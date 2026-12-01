# Client Egress

A tunnel for the HTTPS and SSH an agent's own client opens, to the hosts you
name and to nothing else.

## Why it matters

An agent on an internal network reaches its tools through the gateway. Some
agents also run a client that opens connections itself: a coding agent calls
its model API and its session service, and `git` calls a forge. Without this
you either give the agent a route out, or run a second proxy beside the
gateway that the gateway knows nothing about.

With it, the agent's network needs one peer. The gateway resolves the names,
decides which ones the agent may reach, and records every connection.

**What this is not:** a path the defense pipeline reads. The bytes in a tunnel
are TLS or SSH between the agent's client and the destination, and the gateway
holds no key. No layer judges them, and no model tokens are spent on them. This is
[known gap 26](defense-pipeline.md#known-gaps). Client egress bounds *where* an
agent's client can talk and records *how much*; it does not decide *what*. Since
#511 the tunnel is the **fallback** for a client that cannot be re-pointed: a
client that can speak to a base URL should use the [egress route](egress-http.md)
or [`/proxy/llm`](llm-proxying.md), which read the request and the response.

For `git`, prefer the [git transport](git-transport.md), and for HTTP a
re-pointable client, the [egress route](egress-http.md). A tunnel to a
forge's host reaches every repository on it with a credential the agent
holds; the git route decides the repository and the branch and keeps the
token in the gateway. An [SSH tunnel](#ssh) is for a forge reachable only over
SSH.

## Configuration

```yaml
profiles:
  agent1:
    auth:
      bearer_token_env: TRENTINA_PROFILE_AGENT1_TOKEN
    client_egress:
      source_networks: [192.0.2.0/29]
      hosts:
        - api.example.com
        - git.example.net
      ssh:
        - host: gitlab.example.com
          port: 22
          host_keys:
            - "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"
```

| Field | Description |
|-------|-------------|
| `source_networks` | CIDRs the agent's connections come from. The peer address picks the profile, so no two profiles may overlap, and a profile's egress network may not be another profile's Matrix network. |
| `hosts` | Exact lower-case DNS names for the TLS tunnel, at most 64. No wildcards, no addresses, no ports: each name is one decision. Optional if `ssh` names something. |
| `ssh` | SSH services, at most 64: `host` (an exact lower-case name), `port` (default 22; 443 is refused, it is `hosts`'), and optional `host_keys`. One of `hosts` and `ssh` must name something. |
| `ssh[].host_keys` | At most 8 pins, each `SHA256:<43 base64 characters>` as `ssh-keygen -lf` prints it. Get them with `ssh-keyscan -p 22 host \| ssh-keygen -lf -`. Empty accepts any host key. |

The listener is a second port, `--egress-port` (default 8021). It is bound
only when some profile has a `client_egress` block, on the same address as
`--host`. Publish it on the agents' internal networks, never on the host.

Point the client at it with the usual variable, by address if the agent's
network has no DNS:

```bash
HTTPS_PROXY=http://192.0.2.2:8021
NO_PROXY=192.0.2.2          # MCP calls to the gateway itself are not proxied
```

There is no credential in that URL, and no field to configure one. Clients
print their proxy URL in errors and status output, which is how a token in a
URL reaches an agent's context. The agent's network is its credential, as it
is for the [Matrix reverse proxy](network-isolation.md).

## SSH

SSH uses the same listener: `CONNECT name:port`. `HTTPS_PROXY` and `NO_PROXY`
do not affect `ssh`, so give it a `ProxyCommand`. From a seat with no DNS the
gateway resolves the name:

```
Host gitlab.example.com
    ProxyCommand ncat --proxy 192.0.2.2:8021 --proxy-type http --proxy-dns remote %h %p
```

or `ProxyCommand socat - PROXY:192.0.2.2:%h:%p,proxyport=8021`. `git` then uses
it for `git@gitlab.example.com:group/repo.git`.

With `host_keys`, the gateway reads the unencrypted key exchange: both
identifications and both KEXINITs, from which it negotiates the algorithm as
RFC 4253 section 7.1 does. It holds the server's key-exchange reply (message
31, or 33 for `diffie-hellman-group-exchange`) until the SHA-256 fingerprint of
the host key in it matches a pin. A mismatch closes the tunnel before the reply
reaches the client, so the client never authenticates to that server. Without
pins, the client's own `known_hosts` is the only check. Pinning checks that the
server is the one named. It does not read the session.

The resolved address must pass the egress guard like any other, on the port
the grant names: the grant lifts the 80/443 port rule for a global address
only. An internal forge that resolves to a private address needs its name in
`TRENTINA_FETCH_PRIVATE_NAMES` with that port (`gitlab.example.com:22` or
`:*`); a bare name lifts the address rule on 80 and 443 only, so an SSH grant
is never a licence for a private host's other services. See
[Configuration](configuration.md).

## What a tunnel must pass

In order, each one deterministic:

1. **The caller is known.** Its address is in exactly one profile's
   `source_networks`. Otherwise `403`, and nothing is recorded against any
   profile.
2. **The request is `CONNECT name:port`.** Any other method is `405`: there is
   no plain-HTTP proxying, because a request the gateway could read is one it
   would owe a verdict on, and that path is the `fetch` tool. The port must be
   443 or the port of an SSH grant for that name. Any other port is `403`.
3. **The name is listed** in that profile's `hosts` for 443, or in its `ssh`
   with that port, compared exactly after lower-casing.
4. **The name resolves outward.** It goes through the same
   [egress guard](deployment-hardening.md) as every gateway-side fetch: every
   address it resolves to must be global, and the tunnel connects to an
   address that was checked, not to a second lookup. A client opens its
   connections in a burst, so tunnels to one name that start together share
   one check, and its answer serves that profile's tunnels to that name for
   five seconds more (#449). A refusal is never kept.
5. **The client opens TLS naming the host it asked for**, on 443. The gateway answers
   `200`, then reads the client's first TLS record before forwarding a byte.
   It must be a ClientHello whose server name (SNI) is the CONNECT host. A
   different name, no name, an encrypted ClientHello or anything that is not
   TLS closes the tunnel.

   On an SSH port the client's first line must instead be an `SSH-2.0-`
   identification, at most 255 bytes, within 10 seconds. A pinned destination
   must also show a matching host key ([SSH](#ssh)).

The TLS check is on the handshake, not on what follows it. Once TLS is up
the gateway sees nothing, and a client can ask the server for a different
virtual host than the one it named (a `Host` header or HTTP/2 `:authority`
that differs from the SNI, known as domain fronting). Whether that reaches
another site is the server's decision: a dedicated service ignores it, and a
shared CDN may or may not refuse it. So a listed name on a shared front end
is, at worst, a path to whatever else that front end will serve under that
handshake. Prefer names whose servers answer only for themselves, and read
"listed hosts" as "listed TLS endpoints".

A profile holds at most 64 tunnels at once, and a tunnel with no byte in
either direction for 15 minutes is closed.

## Refusals

A refusal before the tunnel opens carries its reason in an
`X-Trentina-Reason` header. The reasons are a closed set:

| Status | Reason | Meaning |
|--------|--------|---------|
| 400 | `malformed` | Not a request the listener understands, or a target that is not `name:port`. |
| 403 | `unknown_caller` | The address is in no profile's `source_networks`. |
| 403 | `port` | A port that is neither 443 nor an SSH grant's port. |
| 403 | `host_not_listed` | The name is not in this profile's `hosts`, or is not granted on that SSH port. |
| 403 | `non_global_address`, `unresolvable` | The egress guard refused the name. |
| 405 | `method` | Not `CONNECT`. |
| 502 | `connect_failed` | No checked address accepted the connection. |
| 503 | `busy` | The profile already holds its 64 tunnels. |
| 503 | `resolver_busy` | No DNS lookup slot was free (a profile has 4, and they do not queue). The name was not checked; try again. |

After `200` the client is speaking TLS or SSH, so the tunnel is simply closed
and the reason is in the audit row. For TLS: `no_hello`, `not_tls` or
`sni_mismatch`. For SSH:

| Reason | Meaning |
|--------|---------|
| `no_ident` | No identification line within 10 seconds. |
| `not_ssh` | The first line is not `SSH-2.0-`, or the key exchange is malformed. |
| `no_host_key` | A pinned server's host key did not arrive within 30 seconds or 8 packets, no kex algorithm is common, or the server closed first. |
| `host_key_mismatch` | The host key matches none of the pins. The reply never reached the client. The row's reason is followed by the fingerprint the server presented, so a rotation reads apart from an impostor. |

## Audit

One `gateway_calls` row per tunnel, written when it closes or is refused:
`backend` is `egress`, `tool` is `connect`, `destination` is `name:port` (`gitlab.example.com:22` for SSH) with
`destination_kind = tunnel`. For a tunnel `bytes_arrived` is what came back
from the destination and `bytes_delivered` is what the agent sent to it.

| Outcome | When |
|---------|------|
| `ok` | The tunnel opened and later closed, by either end or by the idle timeout. |
| `denied_allowlist` | `host_not_listed`. |
| `denied_guard` | `port`, `method`, `malformed`, `busy`, `resolver_busy`, `no_hello`, `not_tls`, `sni_mismatch`, `no_ident`, `not_ssh`, `no_host_key`, `host_key_mismatch`. |
| `blocked_defense` | The egress guard refused the name: `non_global_address`, `unresolvable`. |
| `backend_error` | `connect_failed`. |

A burst of `denied_allowlist` rows names the hosts a client wanted and did not
get, which is how a missing entry shows up.

## Who may change it

`client_egress` is perimeter. An operator reload applies an edit to `hosts`,
`ssh` or `source_networks` at once. An agent's own `reload_profiles` never moves its
block: an agent able to reload its own host list could add the one host it was
talked into wanting. The held block is reported under `operator_only`.

Adding the first `client_egress` block to a running gateway needs a restart,
because the listener is a socket bound at startup. The reload says so. A
[honeypot profile](profiles.md#honeypot-profiles) cannot have one.

Each `ssh` destination is an egress grant,
`client_egress:<profile>.ssh.<host>:<port>`, and each pin is a grant of its
own. Adding a pin, or removing the last one, is staged for a person; removing
one of several applies at once.

## Related

- [Matrix Reverse Proxy](network-isolation.md): the full isolation pattern
- [LLM Key Proxying](llm-proxying.md): model calls the gateway can read and admit
- [Git Transport](git-transport.md): git the gateway can read and admit
- [Deployment Hardening](deployment-hardening.md): the egress guard and container flags
- [Audit Log](audit-log.md): the row a tunnel writes
