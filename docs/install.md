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
   pools must be the inbound's subnets exactly.
3. `POST /api/v1/admin/nodes/{id}/enrolment-token`. The token is shown once
   and works once, for a limited time.
4. After the Agent is running and the node is healthy:
   `POST /api/v1/admin/nodes/{id}/enable`.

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
  /29, inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10;
  `PORT` is 1–65535. Create the Core's pool for the engine with exactly
  this subnet.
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
