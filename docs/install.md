# Installing the Agent on a node

A node is a Linux server (amd64 or arm64, systemd) that runs **3x-ui v3.12.0**
with an AmneziaWG inbound, standalone: not a node of another 3x-ui and not
managing other 3x-ui nodes. The Agent connects it to the RouteVPN Core: the
Core decides which customer devices may connect, and the Agent creates and
removes their clients in 3x-ui, reports handshakes, traffic and health, and
repairs anything that drifts.

The Agent never upgrades 3x-ui. It installs it only when asked
(`install.sh --install-xui`, which the Core's one-command setup uses): the
pinned official v3.12.0 release, checked against its sha256. It refuses to
manage a panel that is not safe (see [3x-ui.md](3x-ui.md)) and changes
nothing until it is.

## One-command setup from the Core

The usual way to add a node. The Core's administrator creates the node in
the admin panel and gets one command to paste, as root, on a fresh Linux
server (Ubuntu or Debian; RHEL-like distributions should work too; amd64 or
arm64; systemd):

```sh
curl -fsSL https://core.example.com/api/v1/node-setup/script | sudo sh -s -- rvn_enrol_...
```

The Core's script (see the Core's `docs/modules/nodes.md`) downloads this
repository's release files from the Core (`routevpn-agent-linux-amd64` or
`-arm64`, `routevpn-agent.service`, `SHA256SUMS`, `install.sh`) into a
temporary directory, checks `install.sh` against `SHA256SUMS`, writes the
Core's root CA and the token into files there (0600), and runs:

```sh
sh ./install.sh --core GATEWAY_HOST:PORT [--server-name NAME] --ca-file ./core-ca.pem --token-file ./token \
   --install-xui --secure-panel --inbound PORT:CIDR --open-firewall
```

`PORT` and `CIDR` are the node's VPN port and IPv4 pool, chosen by the Core.
Nothing is asked; the token is never on a command line. On the node,
`install.sh` then:

1. checks the Agent binary and unit against `SHA256SUMS`, and creates the
   `routevpn-agent` user and its directories;
2. installs **3x-ui v3.12.0** unless it is there: downloads the official
   release (`x-ui-linux-amd64.tar.gz` or `-arm64`) from GitHub, checks it
   against the sha256 pinned in `install.sh`, unpacks it to
   `/usr/local/x-ui` (owned by root), installs `x-ui.sh` as `/usr/bin/x-ui`
   and the release's systemd unit as `/etc/systemd/system/x-ui.service`
   (with the sandbox drop-in 3x-ui's own installer writes), and, before the
   first start, sets a random admin user name and password, a random panel
   port (20000–60000) and base path, and the listen address 127.0.0.1. The
   login is stored in **`/root/routevpn-xui-credentials`** (0600, root only;
   only the path is printed). It then enables and starts `x-ui`.
   A 3x-ui v3.12.0 that is already installed is kept; if it still has the
   default `admin/admin` login, that is replaced by a random one (stored in
   the same file). Another 3x-ui version is refused: nothing is changed;
3. creates the Agent's 3x-ui API token and writes `agent.conf`, with
   `ENGINES=default=PORT`;
4. turns 3x-ui's public subscription server off (`--secure-panel`) and
   restarts 3x-ui;
5. creates the AmneziaWG inbound (`routevpn-agent create-inbound`): UDP
   `PORT`, subnet `CIDR`, IPv4 only, kernel mode off, fresh random
   obfuscation parameters. If that inbound exists, nothing is changed; if
   the port or the subnet is taken, it stops;
6. runs `routevpn-agent check`;
7. opens UDP `PORT` in the host firewall if ufw or firewalld is active
   (`--open-firewall`). Otherwise it says that no host firewall was found.
   **A cloud firewall or security group in front of the server is not
   touched: it must allow UDP `PORT` too** (the most common reason the
   Core's connection test fails);
8. enrols the node and starts the Agent.

The Core then tests a VPN connection through the node and enables it. If
any step fails, the script stops with the reason, having replaced nothing of
the Agent; fix the cause and paste the same command again while the token is
still valid (it is consumed by the enrolment). Every step is idempotent.

To reach the 3x-ui panel later (it listens on 127.0.0.1 only), read the
credentials file and use an SSH tunnel: `ssh -L PORT:127.0.0.1:PORT
root@node`, then `http://127.0.0.1:PORT/BASE_PATH/`.

## 1. On the Core (the operator)

Create the node and get an enrolment token (admin API with a superadmin's
2FA session; see the Core's `docs/grpc/node-registration.md`):

1. `POST /api/v1/admin/nodes` with the node's name, country, city, region,
   public host and VPN port (the AmneziaWG inbound's port).
2. `PUT /api/v1/admin/nodes/{id}/engines/default/ip-pools/ipv4` with the
   inbound's IPv4 subnet (and `.../ipv6` for a dual-stack inbound). The
   pools must be the inbound's subnets exactly. A 3x-ui node's subnets must
   not overlap the Core's fleet ranges: `10.200.0.0/16`, and its IPv6
   fleet range when `VPN_FLEET_IPV6_CIDR` is set (the Core refuses it with
   `422`).
3. `POST /api/v1/admin/nodes/{id}/enrolment-token`. The token is shown once
   and works once, for a limited time.
4. After the Agent is running and the node is healthy:
   `POST /api/v1/admin/nodes/{id}/enable`.

**AmneziaWG nodes without 3x-ui** ([below](#amneziawg-nodes-without-3x-ui-phase-1))
use another order, because their subnets lie inside the fleet range
`10.200.0.0/16`. The Core accepts a pool there only for a node whose
heartbeat has reported the `awg` engine backend; until the node's first
heartbeat, step 2 is `422 validation_failed` on `cidr`. So:

1. create the node (step 1 above);
2. get the enrolment token (step 3) and install the node with
   `install.sh --engine awg`, which enrols it and starts the Agent;
3. wait until `GET /api/v1/admin/nodes/{id}` shows
   `system.engine_backend: "awg"` (the first heartbeat, seconds after the
   Agent starts);
4. set the pool (step 2) to the engine's `IPV4_SUBNET` exactly;
5. once the node is healthy (and its engine `in_sync` in the Core's engine
   settings), enable it (step 4).

The Agent needs no pool to report, to become healthy or to take the Core's
engine settings; the Core places no peer on the node until its pool equals
the engine's subnet. A fleet node (below) gets no pool at all.

You also need the Core's root CA certificate (`secrets/pki/root/root.crt` on
the Core host). It is public; it is how the Agent knows it talks to *your*
Core.

## 2. On the node

Prepare 3x-ui once (in the panel or with `x-ui`), or let the installer do
it with the options below:

- install 3x-ui v3.12.0 (`--install-xui` installs the pinned release);
- change the default admin credentials (the installer refuses `admin/admin`,
  or replaces it with a random login with `--install-xui`);
- create the AmneziaWG inbound (one subnet per inbound; IPv6 optional;
  kernel mode off), or let `--inbound PORT:CIDR` create it;
- bind the panel to loopback and turn the public subscription server off,
  or let the installer do it with `--secure-panel` (below).

Then download a release (all files of one version into one directory),
check that it was built by this repository's release workflow, and run the
installer as root:

```sh
gh release download vX.Y.Z --repo rtlbd/routevpn-agent
gh attestation verify SHA256SUMS --repo rtlbd/routevpn-agent
gh attestation verify install.sh --repo rtlbd/routevpn-agent
```

(`install.sh` checks the binary and the unit against `SHA256SUMS` itself;
these two checks make `SHA256SUMS` and the installer trustworthy.)

The attestations exist only for releases built with the repository variable
`ATTESTATIONS=true`; the release notes say which. GitHub offers them for
private repositories only on some plans. Without them, `gh release download`
(authenticated HTTPS from this repository's releases) is the only check, and
`sha256sum -c SHA256SUMS` only confirms that the files match each other.

```sh
sudo ./install.sh --core core.example.com:9443 --ca-file root.crt --secure-panel
```

It asks for the enrolment token (hidden input). For automation pass
`--token-file FILE` instead; the token is never accepted on the command line.

What it does, in order (it stops at the first problem; the binary and the
service are replaced only at the end, after everything else succeeded):

1. copies the binary and the unit into a directory only root can write and
   checks the copies against `SHA256SUMS`;
2. creates the `routevpn-agent` system user, `/etc/routevpn-agent` (0750)
   and `/var/lib/routevpn-agent` (0700);
3. with `--install-xui` only: installs 3x-ui v3.12.0 if it is absent, or
   replaces a default `admin/admin` login, as described in
   [One-command setup](#one-command-setup-from-the-core);
4. finds 3x-ui, checks it is v3.12.0, detects the panel port and base path,
   and creates a 3x-ui API token named `routevpn-agent` straight into
   `/etc/routevpn-agent/xui-token` (0600, owned by the Agent; never printed);
5. writes `/etc/routevpn-agent/agent.conf` ([configuration.md](configuration.md));
6. with `--secure-panel` only: binds the panel to 127.0.0.1, turns the
   subscription server off and restarts 3x-ui; with `--inbound PORT:CIDR`
   only: creates the AmneziaWG inbound (`routevpn-agent create-inbound`,
   below);
7. runs `routevpn-agent check` — every `FAIL` line says what to fix; with
   `--open-firewall` it then opens UDP `PORT` in ufw or firewalld;
8. enrols the node (a new key is generated on the node; only a certificate
   request leaves it);
9. installs `/usr/local/bin/routevpn-agent` and `routevpn-agent.service`
   and starts it.

The options for a server without a prepared 3x-ui:

| Option | What it does |
|---|---|
| `--install-xui` | Installs 3x-ui v3.12.0 if it is absent (pinned release and sha256; random login, port and base path; listens on 127.0.0.1; login in `/root/routevpn-xui-credentials`, 0600). Keeps an installed v3.12.0, replacing a default `admin/admin` login with a random one; refuses another version. Needs `curl` or `wget`, `tar`, `gzip` and `sha256sum`. |
| `--inbound PORT:CIDR` | Creates the AmneziaWG inbound on UDP `PORT` with the IPv4 subnet `CIDR` (from the Core's IP pool for the node), unless exactly that inbound exists. A new `agent.conf` gets `ENGINES=default=PORT`, so the inbound is engine `default` even beside other AmneziaWG inbounds. |
| `--open-firewall` | With `--inbound`: `ufw allow PORT/udp` if ufw is active, or `firewall-cmd --permanent --add-port=PORT/udp` and a reload if firewalld runs. Cloud firewalls and security groups are not touched. |

Running the installer again with the same options changes nothing; an
existing `agent.conf` is kept unless the options would change it, which
needs `--reconfigure`.

### Creating the AmneziaWG inbound

`routevpn-agent create-inbound --config /etc/routevpn-agent/agent.conf
--port PORT --subnet CIDR` (run as the Agent's user, like `check`) creates
the inbound the Core expects:

- `CIDR` must follow the Core's pool rules: an IPv4 network address, /16 to
  /29, inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10,
  and not overlapping the Core's fleet range 10.200.0.0/16 (the Core
  refuses such a pool for a 3x-ui node); `PORT` is 1–65535. Create the
  Core's pool for the engine with exactly this subnet.
- If this panel already has an AmneziaWG inbound on `PORT` with exactly
  `CIDR`, it says so and changes nothing. If another inbound uses `PORT`,
  an AmneziaWG inbound's subnet overlaps `CIDR`, or another program holds
  UDP `PORT` on the host, it stops and changes nothing.
- Otherwise it creates an enabled inbound named `routevpn`, IPv4 only,
  kernel mode off, no AmneziaWG 3.1 options, with random obfuscation
  parameters within the Core's rules (once the Core has settings of its
  own, it replaces them and the key with its own,
  [architecture.md](architecture.md#engine-settings)) (Jc 3–10, Jmin 40–80, Jmax Jmin+10 to
  Jmin+500, S1 and S2 15–150 with S1+56 ≠ S2, S3 = S4 = 0, H1–H4 four
  different random values from 5 to 2^31−1, no I1–I5). 3x-ui generates the
  server's keys. The inbound is read back and must be a usable engine.

### A panel with HTTPS or a domain

If the 3x-ui panel has a certificate (or a domain set in its settings), pass
the domain: `--panel-server-name panel.example.com`. The Agent still connects
to 127.0.0.1, but sends that name and checks the certificate against it
(public CAs; `--panel-ca-file FILE` for a private one).

Check it:

```sh
systemctl status routevpn-agent
journalctl -u routevpn-agent -f
sudo -u routevpn-agent routevpn-agent status
sudo -u routevpn-agent routevpn-agent check
```

On the Core the node shows `health: healthy` and its engine (subnets, port,
public key, obfuscation parameters) within a few seconds.

### Several AmneziaWG inbounds

With more than one AmneziaWG inbound, name the ones RouteVPN manages:
`--engines default=51820,alt=51821` (engine ID = inbound port). Create the
Core's IP pools for each engine ID. Inbounds that are not listed are left
alone. `--inbound PORT:CIDR` sets `ENGINES=default=PORT` itself when
`--engines` is not given.

## AmneziaWG nodes without 3x-ui (Phase 1)

`install.sh --engine awg` sets up a node whose engines are the pinned
userspace **amneziawg-go**, one hardened systemd unit per interface, with
no 3x-ui. This is the Phase 1 engine of Instant Connect (the Core's
ADR-0048); it is a gate under test, not a production claim.

- **Debian 13 only** (systemd 257, nftables 1.1, kernel 6.12); the
  installer refuses anything else.
- **From the Core or by hand.** The Core's one-command setup can now set
  up a fleet node (the Core's ADR-0048 decision 55; needs Core v0.4.0 or
  later). Installing by hand from a GitHub release, as below, still works.
- The default is unchanged: without `--engine awg` the installer sets up a
  3x-ui node exactly as described above, and a 3x-ui node never gets any of
  the files below.

### Before you start

- The node needs `nftables`, `iproute2` and `kmod` (`apt-get install
  nftables iproute2 kmod`; `perl-base` is always there). Enabling
  `nftables.service` is your choice; it is never disabled, and
  `/etc/nftables.conf` is never read or written.
- Choose for every engine an interface name `rvawg0` to `rvawg15`, a UDP
  port and an IPv4 subnet inside the fleet range `10.200.0.0/16` (/16 to
  /29, network address). The port may not be 51820 (WireGuard's and
  3x-ui's) and must be free. Ports below 1024, such as UDP 443, are
  allowed: the engine binds its port itself and its unit grants
  `CAP_NET_BIND_SERVICE` for that. The subnet may not overlap another
  engine or any address or route of the host (a `wg0`, Docker networks).
- The installer **refuses** to run while Docker, ufw or firewalld is
  active, or while any forward chain has a policy of drop (nftables,
  iptables-nft, loaded legacy iptables), because their verdicts apply to
  the engines' traffic as well and it never edits them. Make those
  firewalls accept UDP to the engines' ports and forwarding from and to
  `rvawg*`, then pass `--allow-host-firewall` (owner decision 6). A cloud
  firewall or security group must allow the UDP ports too.

### Install

From the release directory (all files of one version; verify
`SHA256SUMS` and `install.sh` as above):

```sh
sudo ./install.sh --engine awg --core core.example.com:9443 --ca-file root.crt \
   --awg rvawg0:51821:10.200.0.0/24 [--uplink eth0] [--token-file FILE]
```

Several engines: repeat `--awg` and name them for the Core with
`--engines default=rvawg0,alt=rvawg1`. With one engine its ID is
`default`. `--uplink` defaults to the interface of the IPv4 default route.

On the Core, set each engine's pool only after the node's first heartbeat
([section 1](#1-on-the-core-the-operator)).

**A fleet node** (the Core's ADR-0048 Phase 3) has exactly one engine,
named `default`, whose subnet is the whole fleet range and which has no
IPv6: `--awg rvawg0:PORT:10.200.0.0/16`. Its Agent then advertises
`fleet_address.v1` ([architecture.md](architecture.md#fleet-nodes-fleet_addressv1)).
Give it no IP pool: the Core refuses one once the node reports that
capability, and the node's probe peer takes the fleet probe address
`10.200.255.254`. Enable the node, then opt it in with
`PUT /api/v1/admin/nodes/{id}/fleet` and `{"enabled": true}` (the Agent
cannot do that itself); `fleet.reason` in the admin node view says why a
node is not eligible. The Core installs nothing on it until it has been in
revision sync for 10 minutes without a break, and only while its
`VPN_FLEET_MODE` is not `off`.
The 3x-ui options (`--install-xui`, `--secure-panel`, `--inbound`,
`--open-firewall`, `--panel-*`) are refused with `--engine awg`.

It checks everything first and changes nothing if a check fails:
Debian 13, the tools, every file against `SHA256SUMS` and the engine also
against the sha256 pinned in `install.sh` (from `deploy/engine.lock`),
ports, subnets, the uplink, other firewalls, and that `/run/amneziawg`
holds no other AmneziaWG interface's socket. Then:

1. creates the groups `routevpn-uapi` and `routevpn-awg`, the system user
   `routevpn-awg` (no home, no login, not in `routevpn-uapi`), and adds the
   Agent's user `routevpn-agent` to `routevpn-uapi`;
2. installs, each through a temporary file and a rename and only when it
   differs: `/usr/local/libexec/routevpn/amneziawg-go` (root, 0755) and
   `amneziawg-go.version` (tag and commit; the Agent reports the tag in
   its heartbeats), the helper
   `/usr/local/libexec/routevpn/routevpn-awg-helper`, the units
   `/etc/systemd/system/routevpn-awg@.service` and
   `routevpn-netbase.service`, `/usr/lib/tmpfiles.d/routevpn-awg.conf`
   (`/run/amneziawg`, `routevpn-awg:routevpn-uapi` 2750) and
   `/etc/modules-load.d/routevpn-awg.conf` (`tun`);
3. writes `/etc/routevpn-agent/awg/netbase.conf` and one
   `/etc/routevpn-agent/awg/<iface>.conf` per engine (below);
4. loads the network baseline (`routevpn-netbase.service`: the nftables
   table `inet routevpn_awg`), then enables and starts
   `routevpn-awg@<iface>.service` for every engine;
5. writes `agent.conf` with `ENGINE_BACKEND=awg` and
   `AWG_ENGINES=<id>=<iface>,...` (no `XUI_*` key and no `ENGINES`; the
   `AWG_*` paths and users are the Agent's defaults and are not written),
   runs `routevpn-agent check`, enrols the node, installs the Agent and
   starts it.

Running the same command again changes nothing: no file is rewritten,
nothing is reloaded or restarted. Run without options (as an upgrade) it
keeps the configuration. An engine is restarted only when the engine
binary, its unit or its own configuration changed; the baseline is
reloaded (one nftables transaction, no restart) when the configuration or
the helper changed; the Agent is restarted when its binary, unit,
`agent.conf`, an engine configuration or its groups changed. A different
port, subnet or uplink for an existing engine needs `--reconfigure` (it
restarts that engine, which drops its peers until the Agent restores
them).

Adding an engine later: run again with the new `--awg` and
`--reconfigure --engines ...` for all engines. Removing one by hand:
`systemctl disable --now routevpn-awg@rvawgN`, delete its `.conf`, then
`systemctl reload routevpn-netbase` and correct `AWG_ENGINES`.

### Configuration files

Both are `KEY=value` lines (comments with `#`), root-owned, 0644, not
writable by group or others, at most 4 KiB. They are parsed strictly and
never sourced: an unknown or repeated key, a malformed value or a wrong
owner or mode stops the baseline and the engines.

| File | Keys |
|---|---|
| `/etc/routevpn-agent/awg/netbase.conf` | `UPLINK4` (required), `UPLINK6` (optional; required by an engine with `IPV6_SUBNET`), `ICMP_ECHO=off\|on` (default off: echo requests to the node through the tunnel are dropped) |
| `/etc/routevpn-agent/awg/<iface>.conf` | `LISTEN_PORT` (1-65535, unique), `IPV4_SUBNET` (inside 10.200.0.0/16, /16 to /29, network address), `IPV6_SUBNET` (optional, inside fd00::/8, /64 to /120; Phase 1 is IPv4 only), `MTU` (1280-1420, default 1420) |

The engine's own address is the first host of each subnet (`.1`, `::1`).
The Agent reads the same files (`AWG_CONF_DIR`), and sets the listen port
over UAPI. After editing a file by hand: `systemctl reload
routevpn-netbase`, then `systemctl restart routevpn-awg@<iface>`.

### How it runs

- `routevpn-netbase.service` (oneshot, early in boot, after
  `nftables.service`, before `network-pre.target`) renders
  `/etc/routevpn-agent/awg/netbase.nft`, checks it with `nft -c -f`, and
  loads it with `nft -f`: a file that replaces the table
  `inet routevpn_awg` and nothing else ([security.md](security.md#amneziawg-nodes)).
  It is `PartOf` and `ReloadPropagatedFrom` `nftables.service`, so
  `systemctl reload nftables` reloads the table too (Debian's
  `/etc/nftables.conf` begins with `flush ruleset`).
- `routevpn-awg@<iface>.service` requires the baseline. Before the engine
  starts, `routevpn-awg-helper check` (root) refuses a bad name or
  configuration, an existing non-TUN interface of that name, or a table
  that is missing, stale or changed since it was loaded; then it enables
  forwarding. The engine runs as `routevpn-awg` with `CAP_NET_ADMIN` and
  `CAP_NET_BIND_SERVICE` only; its UAPI socket is
  `/run/amneziawg/<iface>.sock`, `routevpn-awg:routevpn-uapi` 0660.
  `routevpn-awg-helper ifup` then sets the address, the MTU and the link
  up.
- Forwarding is switched on at run time only (no `/etc/sysctl.d` file):
  `net.ipv4.ip_forward=1`, and with an IPv6 subnet first `accept_ra=2` on
  `UPLINK6` (an `accept_ra` of 0 is left alone), then
  `net.ipv6.conf.all.forwarding=1`. The values before the first change are
  kept in `/var/lib/routevpn-agent/awg-sysctl.prev` for `--uninstall`.

Check it:

```sh
systemctl status routevpn-netbase 'routevpn-awg@*'
sudo /usr/local/libexec/routevpn/routevpn-awg-helper netbase check
sudo nft list table inet routevpn_awg
ls -l /run/amneziawg          # srw-rw---- routevpn-awg routevpn-uapi <iface>.sock
journalctl -u 'routevpn-awg@*' -u routevpn-netbase
```

`systemctl restart nftables` restarts the baseline and, through
`Requires=`, every engine: their customers reconnect once the Agent has
restored the peers. Prefer `systemctl reload nftables`.

## Upgrading

Run the new release's `install.sh` from its directory (no options and no
token needed). It keeps the configuration, the panel token and the node's
identity, and restarts the service. To change the configuration, pass the
options with `--reconfigure` (without it, options that would change
`agent.conf` are refused; the same options as before are accepted).

### From an Agent that managed 3x-ui v3.10.0

This release manages 3x-ui v3.12.0 only. Upgrade 3x-ui to exactly that
version first: `x-ui legacy` asks for a version and installs it (enter
`3.12.0`), while `x-ui update` installs the latest release, which the Agent
refuses unless it is v3.12.0. Then run this release's `install.sh`: it
refuses a 3x-ui of another version. Between the
two steps the running Agent refuses the new panel and reports the node
down; nothing is changed in 3x-ui, and connected devices keep working.
After the upgrade, `routevpn-agent check` must pass.

## Uninstalling

`sudo ./install.sh --uninstall` stops and removes the service and the binary.
`/etc/routevpn-agent` and `/var/lib/routevpn-agent` stay; delete them to
forget the node, and delete the node (or revoke its certificate) on the
Core. The clients the Agent created in 3x-ui stay until the Core revokes
them or you delete them. 3x-ui stays too, also when `--install-xui`
installed it (`x-ui uninstall` removes it), and so does
`/root/routevpn-xui-credentials`.

On an AmneziaWG node it also, in this order: stops and disables every
`routevpn-awg@<iface>` and `routevpn-netbase`; deletes the table
`inet routevpn_awg` (only once no `rvawg*` interface is left; otherwise it
stops and keeps the table); restores the forwarding settings recorded in
`/var/lib/routevpn-agent/awg-sysctl.prev`, except a setting a sysctl
configuration file sets or that another interface may need (a `wg0`,
Docker, a bridge: then it says so and leaves it on); and removes the
engine binary, the helper, both units, the tmpfiles and modules-load
entries, `/etc/routevpn-agent/awg` and `/run/routevpn-awg`. The users
`routevpn-awg`, the groups and `/var/lib/routevpn-agent` stay. Running it
again changes nothing. It never touches another nftables table, `wg*`
interfaces, `/etc/wireguard`, `/etc/amnezia`, `/etc/nftables.conf` or
`/etc/sysctl.conf`.

## Re-enrolling

If the node's identity is lost or its certificate expired (it renews itself
well before expiry while it can reach the Core), issue a new enrolment token
and run `sudo -u routevpn-agent routevpn-agent enroll --force`.

## Docker

Every release also publishes the Agent as a container image,
`ghcr.io/rtlbd/routevpn-agent:vX.Y.Z` (linux/amd64 and linux/arm64): the
release binary on distroless/static, running as `nonroot` (uid 65532). The
end-to-end test runs the Agent from this image. The supported install is
`install.sh` with systemd (above); in Docker you do the installer's steps
yourself, and systemd's sandbox is replaced by the container's.

Pull it by the digest in the release notes. Logging in needs a token with
`read:packages` while the package is private.

Every release also publishes its files as a second image,
`ghcr.io/rtlbd/routevpn-agent-release:vX.Y.Z`. It holds `SHA256SUMS`, `install.sh`,
`routevpn-agent.service`, both binaries and `VERSION` in `/agent-release`, and
nothing to run. It is for a Core: its `make up` pulls it with the same
registry login as its own images and serves the files to new nodes (one-command
node setup; `AGENT_RELEASE_IMAGE` in routevpn-core). The release workflow
checks the files in the image against `SHA256SUMS` before it pushes it.

```sh
IMAGE=ghcr.io/rtlbd/routevpn-agent@sha256:...   # from the release notes
sudo install -d -m 0750 -o root -g 65532 /etc/routevpn-agent
sudo install -d -m 0700 -o 65532 -g 65532 /var/lib/routevpn-agent
sudo install -m 0644 root.crt /etc/routevpn-agent/core-ca.pem
# The 3x-ui API token, readable by the Agent only:
sudo sh -c 'x-ui setting -getApiToken -tokenName routevpn-agent -tokenScope admin |
  sed -n "s/^apiToken: *//p" > /etc/routevpn-agent/xui-token'
sudo chown 65532:65532 /etc/routevpn-agent/xui-token && sudo chmod 0600 /etc/routevpn-agent/xui-token
```

Write `/etc/routevpn-agent/agent.conf` (mode 0640, `root:65532`) with at
least `CORE_ADDR` and `XUI_URL` ([configuration.md](configuration.md)); the
file paths default to the ones above. Bind the panel to loopback and turn
the public subscription server off first: there is no `--secure-panel` here,
and the Agent refuses an unsafe panel. Then check, enrol (the token is read
from the terminal, hidden) and start it, in the host's network namespace so
that it reaches the panel on 127.0.0.1:

```sh
run="docker run --rm --network host --cap-drop ALL -v /etc/routevpn-agent:/etc/routevpn-agent:ro -v /var/lib/routevpn-agent:/var/lib/routevpn-agent"
$run "$IMAGE" check
$run -it "$IMAGE" enroll
docker run -d --name routevpn-agent --restart unless-stopped --network host --cap-drop ALL \
  -v /etc/routevpn-agent:/etc/routevpn-agent:ro -v /var/lib/routevpn-agent:/var/lib/routevpn-agent "$IMAGE"
```

The container's default command is `run`. Its health and traffic figures are
the host's (`/proc` and the host's network interfaces). To upgrade, start a
new container from the new release's digest with the same volumes.
