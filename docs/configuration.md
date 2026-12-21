# Configuration

One file, `/etc/routevpn-agent/agent.conf` (written by the installer), with
`KEY=value` lines. `#` starts a comment. Unknown or repeated keys are errors,
so a typo cannot be silently ignored. Every command takes
`--config FILE` to use another file.

| Key | Default | Meaning |
|---|---|---|
| `CORE_ADDR` | required | The Core's node gateway, `host[:port]` (port 9443 by default; IPv6 as `[addr]:port`). |
| `CORE_SERVER_NAME` | host of `CORE_ADDR` | The name the gateway's certificate must carry. |
| `CORE_CA_FILE` | `/etc/routevpn-agent/core-ca.pem` | The Core's root CA. Only it is trusted for the gateway. |
| `XUI_URL` | required | The 3x-ui panel with its base path, e.g. `http://127.0.0.1:2053/abcd`. Must be a loopback address. |
| `XUI_SERVER_NAME` | (empty) | The panel's domain, for a panel with HTTPS or a domain set in 3x-ui: sent as the Host header and checked against its certificate. The connection still goes to `XUI_URL`'s loopback address. |
| `XUI_CA_FILE` | system roots | The CA of an HTTPS panel's certificate, if it is not from a public CA. |
| `XUI_TOKEN_FILE` | `/etc/routevpn-agent/xui-token` | The 3x-ui API token (admin scope). Refused if group- or world-readable. |
| `ENGINES` | (empty) | `id=port,...`: which AmneziaWG inbounds are engines. Empty: the only AmneziaWG inbound is engine `default`. IDs: `^[a-z0-9][a-z0-9_-]{0,31}$`. `install.sh --inbound PORT:CIDR` writes `default=PORT`. |
| `STATE_DIR` | `/var/lib/routevpn-agent` | The node identity (`identity.pem`, `node.json`), the sealing key (`sealing.key`) and the local state (`agent.db`). Absolute path. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `HANDSHAKE_INTERVAL` | `15s` | How often handshakes are reported and 3x-ui's AmneziaWG device failures are read (5s–10m). |
| `USAGE_INTERVAL` | `60s` | How often traffic counters are reported (10s–1h). |
| `DRIFT_INTERVAL` | `5m` (`60s` with `ENGINE_BACKEND=awg`) | How often the engine is compared with the applied state (30s–24h). On 3x-ui each check reads every client over the panel API; on the direct engine it is a local read, and on a revision sync node a drift (also a key no peer names) starts the local reconcile at once, so this bounds how long such a key stays. |
| `BATCH_WINDOW` | `1s` | How long peer commands are gathered and then applied to 3x-ui in one change (0–5s; `0` applies each at once). Every client change on a 3x-ui inbound resets the sessions of all its clients for about 15 s, once per change ([3x-ui.md](3x-ui.md)). |
| `XUI_TIMEOUT` | `10s` | Timeout of one panel API call (1s–2m). |
| `ENGINE_BACKEND` | `xui` | `xui` (3x-ui, everything above) or `awg` (the direct AmneziaWG engine, [below](#direct-amneziawg-engine-engine_backendawg)). |

## Direct AmneziaWG engine (`ENGINE_BACKEND=awg`)

Phase 1 of Instant Connect: the Agent drives `amneziawg-go` processes
(`routevpn-awg@rvawgN.service`) over their UAPI sockets instead of 3x-ui.
With `ENGINE_BACKEND=awg` every `XUI_*` key and `ENGINES` is refused (a
mixed file is a mistake), and `XUI_URL` is not required; with the default
`xui`, every `AWG_*` key is refused, so nothing changes on a 3x-ui node.
`secure-panel` and `create-inbound` refuse to run on an awg node.

| Key | Default | Meaning |
|---|---|---|
| `AWG_ENGINES` | required | `id=rvawgN,...`: the engines and their interfaces, at most 16. IDs as for `ENGINES`; interfaces `rvawg0` to `rvawg15` (no leading zero), each once. The position is the engine's stable synthetic inbound number (1..16). |
| `AWG_CONF_DIR` | `/etc/routevpn-agent/awg` | Where the per-engine files are (below). Clean absolute path. |
| `AWG_SOCKET_DIR` | `/run/amneziawg` | The engines' UAPI sockets (`<interface>.sock`). Clean absolute path. |
| `AWG_ENGINE_USER` | `routevpn-awg` | The user the engines run as; resolved to its uid at start (never root). The socket's peer credentials must match it. |
| `AWG_UAPI_GROUP` | `routevpn-uapi` | The group that may use the sockets (the Agent's user is its only member); resolved to its gid at start. |
| `AWG_BATCH_SIZE` | `256` | Most peers in one UAPI `set` (1–1000). |
| `AWG_UAPI_TIMEOUT` | `30s` | Timeout of one UAPI operation (1s–2m). |
| `AWG_VERSION_FILE` | `/usr/local/libexec/routevpn/amneziawg-go.version` | The version file `install.sh` writes beside the engine binary (`<tag> <commit>`). Every heartbeat reports the tag without its `v` (`host_info.awg_version`, e.g. `3.1.20261116`), never the commit; the file is read again when its size or modification time changes. Missing, unreadable, malformed or above 512 bytes: the version is reported empty, logged once, and the heartbeat is sent as usual. Clean absolute path. |
| `BATCH_WINDOW` | `0` on awg | Unset on awg it is `0`: a peer change costs no session reset, so commands are applied at once; commands already queued are still applied together. An explicit value (0–5s) is honoured. |

Per engine, `AWG_CONF_DIR/<interface>.conf` (root:root 0644, written by
`install.sh --engine awg`; refused if group- or world-writable or not a
regular file). Same syntax; unknown or repeated keys fail; never sourced
by a shell:

| Key | Default | Meaning |
|---|---|---|
| `LISTEN_PORT` | required | UDP port, 1–65535, different for every engine. |
| `IPV4_SUBNET` | required | The engine's IPv4 pool: a network address, /16 to /29, inside the phase 1 fleet range `10.200.0.0/16`. Engines' subnets must not overlap. Exactly `10.200.0.0/16` on the only engine of `AWG_ENGINES`, listed as `default=rvawgN` and without `IPV6_SUBNET`, makes the node a fleet node: the Agent then advertises `fleet_address.v1` (read at start; a change needs a restart). See [architecture.md](architecture.md#fleet-nodes-fleet_addressv1). |
| `IPV6_SUBNET` | (none) | Optional unique local (`fc00::/7`) network, /64 to /120. Phase 1 is IPv4 only. |
| `MTU` | `1420` | Interface MTU, 1280–1420 (used by the helper; the Agent only validates it). |

`routevpn-agent check` on an awg node validates both files, resolves the
user and group and looks for each engine's socket; it does not speak to
the engines (the running Agent holds `agent.db`). `status` lists the
configured engines.

`routevpn-agent check` validates the file, the panel and the connection to
the Core without changing anything.

## Files

| Path | Mode | Holds |
|---|---|---|
| `/etc/routevpn-agent/agent.conf` | 0640 root:routevpn-agent | this configuration |
| `/etc/routevpn-agent/xui-token` | 0600 routevpn-agent | the 3x-ui API token |
| `/etc/routevpn-agent/core-ca.pem` | 0644 | the Core's root CA (public) |
| `/var/lib/routevpn-agent/identity.pem` | 0600 | the node's private key and certificate |
| `/var/lib/routevpn-agent/node.json` | 0600 | node ID, Core address, enrolment time |
| `/var/lib/routevpn-agent/sealing.key` | 0600 | the sealing key (X25519): the Core seals engine server keys to it ([architecture.md](architecture.md#engine-settings)) |
| `/var/lib/routevpn-agent/agent.db` | 0600 | applied peers, tombstones, usage epochs, the engine settings last applied (server key still sealed); on awg also the desired peers, the refusal mark and the Core time floor ([architecture.md](architecture.md#direct-amneziawg-engine)) |
| `/etc/routevpn-agent/awg/<interface>.conf` | 0644 root | one awg engine's port, subnets and MTU |
| `/root/routevpn-xui-credentials` | 0600 root | the 3x-ui admin login, when `install.sh --install-xui` set it |

Back up `identity.pem` and `node.json` if you want to restore a node without
re-enrolling; `agent.db` is rebuilt by the next reconciliation. On an awg
node a lost `agent.db` empties the engines at the next start (they never
keep peers the store does not name) until the Core reconciles, which it
does whenever the Agent connects. A lost
`sealing.key` is replaced at the next start: the Core then seals to the new
key (the engine settings kept in `agent.db` can no longer be opened, which
only matters while the Core is unreachable). Never copy `sealing.key` to
another node.
