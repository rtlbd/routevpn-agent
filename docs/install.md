# Installing the Agent on a node

A node is a Linux server (amd64 or arm64, systemd) that runs **3x-ui v3.12.0**
with an AmneziaWG inbound, standalone: not a node of another 3x-ui and not
managing other 3x-ui nodes. The Agent connects it to the RouteVPN Core: the
Core decides which customer devices may connect, and the Agent creates and
removes their clients in 3x-ui, reports handshakes, traffic and health, and
repairs anything that drifts.

The Agent does not install or upgrade 3x-ui. It refuses to manage a panel
that is not safe (see [3x-ui.md](3x-ui.md)) and changes nothing until it is.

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

Prepare 3x-ui once (in the panel or with `x-ui`):

- change the default admin credentials (the installer refuses `admin/admin`);
- create the AmneziaWG inbound (one subnet per inbound; IPv6 optional;
  kernel mode off);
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
3. finds 3x-ui, checks it is v3.12.0, detects the panel port and base path,
   and creates a 3x-ui API token named `routevpn-agent` straight into
   `/etc/routevpn-agent/xui-token` (0600, owned by the Agent; never printed);
4. with `--secure-panel` only: binds the panel to 127.0.0.1, turns the
   subscription server off and restarts 3x-ui;
5. writes `/etc/routevpn-agent/agent.conf` ([configuration.md](configuration.md));
6. runs `routevpn-agent check` — every `FAIL` line says what to fix;
7. enrols the node (a new key is generated on the node; only a certificate
   request leaves it);
8. installs `/usr/local/bin/routevpn-agent` and `routevpn-agent.service`
   and starts it.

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
alone.

## Upgrading

Run the new release's `install.sh` from its directory (no options and no
token needed). It keeps the configuration, the panel token and the node's
identity, and restarts the service. To change the configuration, pass the
options with `--reconfigure` (options that would otherwise be ignored are
refused).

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
them or you delete them.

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
