# Installing the Agent on a node

A node is a Linux server (amd64 or arm64, systemd) that runs **3x-ui v3.10.0**
with an AmneziaWG inbound. The Agent connects it to the RouteVPN Core: the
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

- change the default admin credentials;
- create the AmneziaWG inbound (one subnet per inbound; IPv6 optional);
- bind the panel to loopback and turn the public subscription server off,
  or let the installer do it with `--secure-panel` (below).

Then download a release (all files of one version into one directory) and run
the installer as root:

```sh
sudo ./install.sh --core core.example.com:9443 --ca-file root.crt --secure-panel
```

It asks for the enrolment token (hidden input). For automation pass
`--token-file FILE` instead; the token is never accepted on the command line.

What it does, in order (it stops at the first problem and changes nothing
after it):

1. checks the binary and the unit against `SHA256SUMS` and installs
   `/usr/local/bin/routevpn-agent`;
2. creates the `routevpn-agent` system user, `/etc/routevpn-agent` (0750)
   and `/var/lib/routevpn-agent` (0700);
3. finds 3x-ui, checks it is v3.10.0, detects the panel port and base path,
   and creates a 3x-ui API token named `routevpn-agent` straight into
   `/etc/routevpn-agent/xui-token` (0600, owned by the Agent; never printed);
4. with `--secure-panel` only: binds the panel to 127.0.0.1, turns the
   subscription server off and restarts 3x-ui;
5. writes `/etc/routevpn-agent/agent.conf` ([configuration.md](configuration.md));
6. runs `routevpn-agent check` — every `FAIL` line says what to fix;
7. enrols the node (a new key is generated on the node; only a certificate
   request leaves it);
8. installs `routevpn-agent.service` and starts it.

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

Run the new release's `install.sh` the same way (no token needed). It keeps
the configuration, the panel token and the node's identity, and restarts the
service. `--reconfigure` rewrites `agent.conf` from the options given.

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
