# Security

## Trust

- The Agent trusts only the Core's root CA (`CORE_CA_FILE`) and checks the
  gateway's name; TLS 1.3 only. After enrolment every call uses the node's
  client certificate.
- The node's private key is generated on the node and never leaves it; the
  Core sees a certificate request. Renewal generates a new key.
- The enrolment token is read from a file or a hidden prompt, never from the
  command line (where `ps` would show it), used once, and not stored.
- The 3x-ui API token is created by the installer straight into a 0600 file
  owned by the Agent's user and is never printed or logged. It must be
  admin scope: 3x-ui's narrower scopes (`monitor`, `node-sync`,
  `node-admin`) do not allow the calls the Agent needs (settings, client
  list and read-back, bulk calls, AmneziaWG logs). The panel must be on
  loopback only, which the Agent enforces.
- The Agent is the panel's only manager. It refuses a panel that manages
  other 3x-ui nodes or holds an enabled `node-sync` or `node-admin` token,
  which would let another 3x-ui manage it (3x-ui's multi-node mode). It
  leaves out an inbound in kernel mode, whose traffic bypasses Xray's
  routing rules ([3x-ui.md](3x-ui.md)).
- The token goes only to 3x-ui itself: before anything is written to a new
  connection, the Agent finds the server side of that connection in
  `/proc/net/tcp{,6}` and requires it to belong to root (3x-ui's user). A
  program that grabs the panel's port while 3x-ui restarts gets nothing.
- VPN clients cannot reach the node's loopback (the panel, Xray's API): the
  Agent reads the Xray template and refuses a panel whose routing could
  deliver tunnel traffic to 127.0.0.1 or ::1 ([3x-ui.md](3x-ui.md)).

## What never happens

- No customer private key reaches the node or the panel: the Core sends
  public keys only, and the panel's private-key field stays empty.
- No secret is logged: not the panel token, the enrolment token or a key.
  `make test-e2e` checks the Agent's whole log for them.
- The Agent never touches a 3x-ui client it did not create (`rv-` prefix).
- Text from the panel or the Core is printed without control characters
  (no terminal escape sequences); a node ID from the Core must be a UUID.
- It never accepts a panel API redirect, a proxy or an unbounded response.

## The service

`routevpn-agent.service` runs as the unprivileged `routevpn-agent` user with
no capabilities, `ProtectSystem=strict` (only `/var/lib/routevpn-agent`
writable), a system-call filter, and IPv4/IPv6/Unix sockets only.
`systemd-analyze security routevpn-agent` rates it 1.4 ("OK") on Ubuntu
24.04.

## Installing

`install.sh` runs as root. Verify `SHA256SUMS` and `install.sh` with
`gh attestation verify` first when the release has attestations (they need
the repository variable `ATTESTATIONS=true` and a GitHub plan that offers
them for private repositories; [install.md](install.md)); the installer then
copies the binary and the unit into a root-only directory, checks the copies
against exactly one `SHA256SUMS` line each, and installs from there. It
refuses a panel with the default `admin/admin` login (unless `--install-xui`
replaces it) and never takes the enrolment token from the command line.

With `--install-xui` (the Core's one-command setup) there are two more
trust points:

- **The 3x-ui release.** It is downloaded from GitHub over HTTPS and
  installed only if its sha256 equals the value pinned in `install.sh`
  (which `SHA256SUMS`, and the Core's setup script, cover). A different
  file, a newer release or a replaced tag is refused. The files are made
  root's before they are put in place. 3x-ui itself runs as root, as its
  own installer sets it up.
- **The panel login.** A random user name, password (128 bits), base path
  and port are generated from `/dev/urandom`; the panel listens on
  127.0.0.1 only. The login is written to `/root/routevpn-xui-credentials`
  (0600, root) before it is set, and only the path is printed. It is
  passed to `x-ui setting` on its command line, the only way the 3x-ui CLI
  takes it, so other local users could see it in `ps` for that moment (on
  a fresh server there are none). Between 3x-ui's first start and
  `--secure-panel` (seconds) its subscription server listens on all
  interfaces, with nothing to publish (no clients yet).

`--open-firewall` only adds an allow rule for the inbound's UDP port to an
active ufw or firewalld; it never enables a firewall or touches other rules.

## Residual risks

- The 3x-ui API token is admin-equivalent. Anyone who can read it, or run
  code as the `routevpn-agent` user or root, controls the panel.
- 3x-ui itself runs as root and is outside RouteVPN's control. Keep it at a
  verified version and its admin login strong; the Agent installs it only
  with `--install-xui` and never upgrades it. Whoever can read
  `/root/routevpn-xui-credentials` (root) has the panel's admin login.
- A failed AmneziaWG interface (for example a port taken by another
  program) is not detected as unhealthy: 3x-ui reports no per-inbound state.
  The Core still sees the missing handshakes.
