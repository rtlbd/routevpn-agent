package engine

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/rtlbd/routevpn-agent/internal/xui"
)

// XUI manages AmneziaWG through a local 3x-ui v3.12.0 panel.
type XUI struct {
	c *xui.Client
	// engines maps engine IDs to inbound ports; nil means "the only
	// AmneziaWG inbound is the default engine".
	engines map[string]int
	// procNet is the kernel's socket tables (/proc/net; tests change it).
	procNet string
}

// NewXUI returns the adapter.
func NewXUI(c *xui.Client, engines map[string]int) *XUI {
	return &XUI{c: c, engines: engines, procNet: "/proc/net"}
}

// View is what the panel looks like now.
type View struct {
	// Fatal is set when the panel must not be managed at all (wrong
	// version, reachable from the network, ...). Nothing is applied then.
	Fatal string
	// Problems are other findings: engines that are left out, settings to
	// fix. Each is one line for the operator.
	Problems []string
	// Engines are the usable engines, by ID.
	Engines map[string]*Info
	// XrayUptime is the Xray process's uptime in seconds. Xray restarts
	// with the panel service and when 3x-ui applies a client or inbound
	// change, so a later start time means one of those.
	XrayUptime  uint64
	XrayRunning bool
	// PanelVersion and XrayVersion are what the panel reports, for the
	// Core's node page.
	PanelVersion string
	XrayVersion  string
}

// EngineList returns the engines in ID order.
func (v *View) EngineList() []*Info {
	out := make([]*Info, 0, len(v.Engines))
	for _, e := range v.Engines {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// classify turns panel errors into engine errors.
func classify(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, xui.ErrUnavailable), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	case errors.Is(err, xui.ErrUnauthorized), errors.Is(err, xui.ErrUntrustedPanel):
		return fmt.Errorf("%w: %w", ErrPrecondition, err)
	}
	return err
}

func isLoopback(host string) bool { return xui.IsLoopbackHost(host) }

// Inspect reads the panel's status, settings and inbounds. An error means
// the panel could not be read at all.
func (x *XUI) Inspect(ctx context.Context) (*View, error) {
	st, err := x.c.Status(ctx)
	if err != nil {
		return nil, classify(err)
	}
	v := &View{Engines: map[string]*Info{}, XrayUptime: st.AppStats.Uptime, XrayRunning: st.Xray.State == "running",
		PanelVersion: st.PanelVersion, XrayVersion: st.Xray.Version}
	if st.PanelVersion != xui.SupportedVersion {
		v.Fatal = fmt.Sprintf("3x-ui %s is not supported: the Agent manages 3x-ui v%s only (its behaviour was verified for that version)",
			st.PanelVersion, xui.SupportedVersion)
		return v, nil
	}
	set, err := x.c.Settings(ctx)
	if err != nil {
		return nil, classify(err)
	}
	switch {
	case !isLoopback(set.WebListen):
		where := fmt.Sprintf("%q", set.WebListen)
		if set.WebListen == "" {
			where = "all interfaces"
		}
		v.Fatal = "the 3x-ui panel listens on " + where + "; bind it to loopback: x-ui setting -listenIP 127.0.0.1"
	case set.SubEnable && !isLoopback(set.SubListen):
		v.Fatal = "the 3x-ui subscription server is enabled on all interfaces; disable it (Panel Settings → Subscription) or set its listen IP to 127.0.0.1"
	case set.LDAPEnable && set.LDAPAutoDelete:
		v.Fatal = "3x-ui LDAP sync with auto-delete is enabled; it could delete RouteVPN's clients. Turn auto-delete off"
	}
	if v.Fatal != "" {
		return v, nil
	}
	// 3x-ui's multi-node mode: a panel that manages other panels, or that
	// another panel can manage, has a second manager besides the Agent. A
	// managing panel pushes its own clients to its nodes and would undo or
	// delete RouteVPN's (docs/3x-ui.md).
	nodes, err := x.c.Nodes(ctx)
	if err != nil {
		return nil, classify(err)
	}
	if len(nodes) > 0 {
		v.Fatal = fmt.Sprintf("this 3x-ui manages %d other 3x-ui node(s) (Nodes page); RouteVPN needs a 3x-ui of its own on every node: remove them", len(nodes))
		return v, nil
	}
	tokens, err := x.c.APITokens(ctx)
	if err != nil {
		return nil, classify(err)
	}
	for _, t := range tokens {
		if t.Enabled && (t.Scope == "node-sync" || t.Scope == "node-admin") {
			v.Fatal = fmt.Sprintf("3x-ui API token %q has scope %s, which lets another 3x-ui manage this one as a node; "+
				"RouteVPN must be its only manager: delete the token (Settings → Security → API Token)", t.Name, t.Scope)
			return v, nil
		}
	}
	if !v.XrayRunning {
		v.Problems = append(v.Problems, "Xray is not running in 3x-ui ("+strings.TrimSpace(st.Xray.State+" "+st.Xray.ErrorMsg)+")")
	}

	inbounds, err := x.c.Inbounds(ctx)
	if err != nil {
		return nil, classify(err)
	}
	var awg []xui.Inbound
	for _, in := range inbounds {
		if in.Protocol == Kind && in.NodeID == nil {
			awg = append(awg, in)
		}
	}
	type pick struct {
		id string
		in xui.Inbound
	}
	var picks []pick
	if x.engines == nil {
		switch len(awg) {
		case 0:
			v.Problems = append(v.Problems, "no AmneziaWG inbound in 3x-ui: create one (see docs/install.md)")
		case 1:
			picks = append(picks, pick{DefaultID, awg[0]})
		default:
			ports := make([]string, len(awg))
			for i, in := range awg {
				ports[i] = strconv.Itoa(in.Port)
			}
			v.Problems = append(v.Problems, "several AmneziaWG inbounds (ports "+strings.Join(ports, ", ")+
				"): list the ones RouteVPN manages in ENGINES, for example ENGINES=default="+ports[0])
		}
	} else {
		ids := make([]string, 0, len(x.engines))
		for id := range x.engines {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			port := x.engines[id]
			idx := slices.IndexFunc(awg, func(in xui.Inbound) bool { return in.Port == port })
			if idx < 0 {
				v.Problems = append(v.Problems, fmt.Sprintf("engine %q: no AmneziaWG inbound on port %d", id, port))
				continue
			}
			picks = append(picks, pick{id, awg[idx]})
		}
	}
	for _, p := range picks {
		info, problem := buildInfo(p.id, p.in)
		if problem != "" {
			v.Problems = append(v.Problems, fmt.Sprintf("engine %q (inbound port %d) is left out: %s", p.id, p.in.Port, problem))
			continue
		}
		// Subnets of one family must not overlap across engines: 3x-ui
		// enforces address uniqueness per instance.
		clash := ""
		for _, other := range v.Engines {
			if other.IPv4.Overlaps(info.IPv4) || (other.HasIPv6() && info.HasIPv6() && other.IPv6.Overlaps(info.IPv6)) {
				clash = other.ID
			}
		}
		if clash != "" {
			v.Problems = append(v.Problems, fmt.Sprintf("engine %q is left out: its subnets overlap engine %q's", p.id, clash))
			continue
		}
		v.Engines[p.id] = info
	}
	if len(v.Engines) > 0 {
		tpl, err := x.c.XrayTemplate(ctx)
		if err != nil {
			return nil, classify(err)
		}
		tags := make([]string, 0, len(v.Engines))
		for _, e := range v.EngineList() {
			tags = append(tags, e.Tag)
		}
		if why := checkLoopback(tpl, tags); why != "" {
			v.Fatal = "3x-ui is not safe to manage: " + why
			v.Engines = map[string]*Info{}
		}
	}
	return v, nil
}

// stringParams are the inbound's text parameters by configuration-file
// key; blank means absent. The AmneziaWG 3.1 fields are reported like the
// others: the Core decides whether they are used (ADR-0035).
func stringParams(s *xui.AWGServer) map[string]string {
	return map[string]string{
		"H1": s.H1, "H2": s.H2, "H3": s.H3, "H4": s.H4,
		"I1": s.I1, "I2": s.I2, "I3": s.I3, "I4": s.I4, "I5": s.I5,
		"HeaderProtectionKey": s.HeaderProtectionKey, "ContentPaddingAddition": s.ContentPaddingAddition,
		"RekeyAfterTime": s.RekeyAfterTime, "RekeyTimeout": s.RekeyTimeout, "RejectAfterTime": s.RejectAfterTime,
		"KeepaliveTimeout": s.KeepaliveTimeout, "MaxHandshakeAttempts": s.MaxHandshakeAttempts,
	}
}

// buildInfo checks one inbound and converts it; problem says why it cannot
// be used.
func buildInfo(id string, in xui.Inbound) (*Info, string) {
	if !in.Enable {
		return nil, "the inbound is disabled"
	}
	s, err := in.AWG()
	if err != nil {
		return nil, err.Error()
	}
	key, err := base64.StdEncoding.DecodeString(s.PublicKey)
	if err != nil || len(key) != 32 {
		return nil, "its server public key is not a 32-byte base64 key"
	}
	v4ip, err := netip.ParseAddr(s.SubnetIP)
	if err != nil || !v4ip.Is4() || s.SubnetCIDR < 8 || s.SubnetCIDR > 30 {
		return nil, fmt.Sprintf("its IPv4 subnet %s/%d is not a valid IPv4 network (/8 to /30)", s.SubnetIP, s.SubnetCIDR)
	}
	v4 := netip.PrefixFrom(v4ip, s.SubnetCIDR)
	if v4.Masked() != v4 {
		return nil, fmt.Sprintf("its IPv4 subnet %s has host bits set; use the network address %s", v4, v4.Masked())
	}
	info := &Info{ID: id, InboundID: in.ID, Tag: in.Tag, ListenPort: in.Port, PublicKey: key, IPv4: v4}
	if s.IPv6Enabled {
		v6, err := netip.ParsePrefix(s.IPv6Subnet)
		switch {
		case err != nil || !v6.Addr().Is6() || v6.Addr().Is4In6():
			return nil, fmt.Sprintf("its IPv6 subnet %q is not an IPv6 prefix", s.IPv6Subnet)
		case v6.Bits() < 64 || v6.Bits() > 120:
			return nil, fmt.Sprintf("its IPv6 subnet %s must be /64 to /120", v6)
		case v6.Masked() != v6:
			return nil, fmt.Sprintf("its IPv6 subnet %s has host bits set; use %s", v6, v6.Masked())
		}
		info.IPv6 = v6
	}
	if s.ExternalInterface != "" || s.IPv6ExternalInterface != "" {
		return nil, "externalInterface / ipv6ExternalInterface must be blank (ADR-0025)"
	}
	if s.KernelMode {
		// On the kernel module the tunnel traffic is routed by the host, not
		// by Xray, whose routing keeps VPN clients away from the panel and the
		// host's private addresses (docs/3x-ui.md).
		return nil, "it runs in kernel mode, where its traffic bypasses Xray's routing rules; turn kernel mode off"
	}
	raw := map[string]string{
		"Jc": strconv.FormatInt(s.Jc, 10), "Jmin": strconv.FormatInt(s.Jmin, 10), "Jmax": strconv.FormatInt(s.Jmax, 10),
		"S1": strconv.FormatInt(s.S1, 10), "S2": strconv.FormatInt(s.S2, 10),
	}
	// S3/S4 = 0 is the same as absent; leaving them out keeps the client
	// configuration readable by AmneziaWG 1.x clients.
	if s.S3 != 0 {
		raw["S3"] = strconv.FormatInt(s.S3, 10)
	}
	if s.S4 != 0 {
		raw["S4"] = strconv.FormatInt(s.S4, 10)
	}
	for k, val := range stringParams(s) {
		if val != "" {
			raw[k] = val
		}
	}
	for k, on := range map[string]bool{"RandomTrailers": s.RandomTrailers, "DisableCookies": s.DisableCookies} {
		if on {
			raw[k] = "on"
		}
	}
	for _, k := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"} {
		if strings.HasPrefix(raw[k], "-") {
			return nil, fmt.Sprintf("parameter %s is negative", k)
		}
	}
	params, err := CheckParams(raw)
	if err != nil {
		return nil, "its obfuscation parameters are not accepted by the Core: " + err.Error()
	}
	info.Params = params
	return info, ""
}

// Current is a managed client as the panel holds it.
type Current struct {
	Email      string
	InboundIDs []int
	PublicKey  string
	IPs        []netip.Prefix
	IPsOK      bool
	Enable     bool
	Unlimited  bool // no traffic quota and no expiry
	// Extras is true when the client has fields the Agent never sets
	// (extra WireGuard devices, forwarded ports, a preshared key): someone
	// changed it by hand. Such a client is created again.
	Extras bool
	Rx, Tx uint64
}

// Clients reads the panel's clients: the managed ones by peer ID, and the
// owner (email) of every public key, managed or not.
func (x *XUI) Clients(ctx context.Context) (managed map[string]*Current, keyOwner map[string]string, err error) {
	managed, owners, err := x.clients(ctx)
	if err != nil {
		return nil, nil, err
	}
	keyOwner = make(map[string]string, len(owners))
	for k, emails := range owners {
		keyOwner[k] = emails[0]
	}
	return managed, keyOwner, nil
}

// clients is Clients with every owner of each public key, in panel order:
// a key can be held by more than one client, and the key check must see
// all of them.
func (x *XUI) clients(ctx context.Context) (managed map[string]*Current, keyOwners map[string][]string, err error) {
	list, err := x.c.Clients(ctx)
	if err != nil {
		return nil, nil, classify(err)
	}
	managed = map[string]*Current{}
	keyOwners = map[string][]string{}
	for _, c := range list {
		if c.PublicKey != "" {
			keyOwners[c.PublicKey] = append(keyOwners[c.PublicKey], c.Email)
		}
		id := PeerIDFromEmail(c.Email)
		if id == "" {
			continue
		}
		ips, ok := ParseIPList(c.AllowedIPs)
		cur := &Current{Email: c.Email, InboundIDs: c.InboundIDs, PublicKey: c.PublicKey, IPs: ips, IPsOK: ok,
			Enable: c.Enable, Unlimited: c.TotalGB == 0 && c.ExpiryTime == 0, Extras: c.ClientExtras.Any()}
		if c.Traffic != nil {
			cur.Rx, cur.Tx = c.Traffic.Up, c.Traffic.Down
		}
		managed[id] = cur
	}
	return managed, keyOwners, nil
}

func spec(p Peer) xui.ClientSpec {
	return xui.ClientSpec{
		Email: Email(p.ID), SubID: p.ID, PublicKey: KeyString(p.PublicKey), AllowedIPs: IPStrings(p.AllowedIPs),
		Enable: true, Comment: "RouteVPN peer, managed by routevpn-agent: do not edit",
	}
}

// matches reports whether the panel's client is exactly the peer on the
// engine.
func matches(c *Current, p Peer, e *Info) bool {
	return len(c.InboundIDs) == 1 && c.InboundIDs[0] == e.InboundID && c.PublicKey == KeyString(p.PublicKey) &&
		c.IPsOK && SameIPs(c.IPs, p.AllowedIPs) && c.Enable && c.Unlimited && !c.Extras
}

// recreate reports whether the client must be deleted and created again
// rather than updated: it is on another inbound (a move), or it has extras
// an update cannot be trusted to remove.
func recreate(c *Current, e *Info) bool {
	return len(c.InboundIDs) != 1 || c.InboundIDs[0] != e.InboundID || c.Extras
}

func (x *XUI) checkKey(p Peer, keyOwners map[string][]string, freed map[string]bool) error {
	for _, owner := range keyOwners[KeyString(p.PublicKey)] {
		if owner == Email(p.ID) || freed[owner] {
			continue
		}
		// 3x-ui does not detect duplicate keys: it merges the two clients into
		// one device peer (ADR-0006).
		if PeerIDFromEmail(owner) != "" {
			return invalid("public key is already used by RouteVPN peer %s on this node", PeerIDFromEmail(owner))
		}
		return invalid("public key is already used by a 3x-ui client not managed by RouteVPN")
	}
	return nil
}

// verify reads a client back and compares what the engine holds.
func (x *XUI) verify(ctx context.Context, p Peer, e *Info) error {
	d, err := x.c.GetClient(ctx, Email(p.ID))
	if err != nil {
		return classify(err)
	}
	if len(d.InboundIDs) != 1 || d.InboundIDs[0] != e.InboundID {
		return precondition("the client is on inbounds %v, not %d", d.InboundIDs, e.InboundID)
	}
	got, ok := ParseIPList(d.TunnelAllowedIPs[strconv.Itoa(e.InboundID)])
	if !ok || !SameIPs(got, p.AllowedIPs) {
		// 3x-ui silently replaces (add) or ignores (update) addresses
		// outside the inbound's subnets.
		return precondition("3x-ui holds %q for the peer instead of %q (subnet mismatch?)",
			d.TunnelAllowedIPs[strconv.Itoa(e.InboundID)], strings.Join(IPStrings(p.AllowedIPs), ","))
	}
	if d.Client.PublicKey != KeyString(p.PublicKey) || !d.Client.Enable || d.Client.TotalGB != 0 || d.Client.ExpiryTime != 0 ||
		d.Client.ClientExtras.Any() {
		return precondition("3x-ui did not store the client as sent")
	}
	return nil
}

// Ensure makes the peer exist on its engine exactly as given. created is
// true when the client was (re)created, so its counters restart.
func (x *XUI) Ensure(ctx context.Context, v *View, p Peer) (created bool, err error) {
	e := v.Engines[p.Engine]
	if e == nil {
		return false, precondition("engine %q is not available on this node", p.Engine)
	}
	if err := CheckPlacement(p, e); err != nil {
		return false, err
	}
	managed, keyOwners, err := x.clients(ctx)
	if err != nil {
		return false, err
	}
	if err := x.checkKey(p, keyOwners, nil); err != nil {
		return false, err
	}
	sp := spec(p)
	cur := managed[p.ID]
	switch {
	case cur == nil:
		if err := x.c.AddClient(ctx, sp, e.InboundID); err != nil {
			return false, classify(err)
		}
		created = true
	case recreate(cur, e):
		// Moving between inbounds, or extras added by hand: delete and
		// create again.
		if err := x.c.DeleteClient(ctx, sp.Email); err != nil && !errors.Is(err, xui.ErrNotFound) {
			return false, classify(err)
		}
		if err := x.c.AddClient(ctx, sp, e.InboundID); err != nil {
			return false, classify(err)
		}
		created = true
	case !matches(cur, p, e):
		if err := x.c.UpdateClient(ctx, sp); err != nil {
			return false, classify(err)
		}
	default:
		return false, nil
	}
	if err := x.verify(ctx, p, e); err != nil {
		if created {
			// Do not leave a client with addresses the Core did not assign.
			_ = x.c.DeleteClient(context.WithoutCancel(ctx), sp.Email)
		}
		return created, err
	}
	return created, nil
}

// Remove deletes the peer's client; removed is false when there was none.
func (x *XUI) Remove(ctx context.Context, peerID string) (removed bool, err error) {
	err = x.c.DeleteClient(ctx, Email(peerID))
	if errors.Is(err, xui.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, classify(err)
	}
	return true, nil
}

// Outcome is the result of a reconciliation.
type Outcome struct {
	Created, Updated, Removed int
	// Applied holds every desired peer the engine now holds exactly, with
	// its generation.
	Applied map[string]uint64
	// Recreated lists peers whose clients were (re)created (counters
	// restart).
	Recreated []string
	// RemovedIDs lists managed peers that were removed.
	RemovedIDs []string
	// Failed explains desired peers that were not applied.
	Failed map[string]error
}

// bulkChunk bounds one bulk request.
const bulkChunk = 500

// Reconcile makes the managed clients equal to desired: missing ones are
// created, changed ones updated, extras removed. Clients without the
// managed prefix are never touched.
func (x *XUI) Reconcile(ctx context.Context, v *View, desired []Peer) (*Outcome, error) {
	return x.change(ctx, v, desired, nil, true)
}

// Apply makes the peers in ensure exist exactly as given and removes the
// managed clients of the peers in remove, leaving every other client alone,
// in as few panel changes as possible: one bulk delete and one bulk create
// (plus one update per changed client). Every change of an inbound's
// clients resets the sessions of all of them (docs/3x-ui.md), so commands
// that arrive together are applied together. A peer must not be in both
// lists. RemovedIDs lists the peers in remove that had a client.
func (x *XUI) Apply(ctx context.Context, v *View, ensure []Peer, remove []string) (*Outcome, error) {
	return x.change(ctx, v, ensure, remove, false)
}

// change is Reconcile (all=true: every managed client that is not desired
// is removed) and Apply (all=false: only the managed clients of remove).
func (x *XUI) change(ctx context.Context, v *View, desired []Peer, remove []string, all bool) (*Outcome, error) {
	managed, keyOwners, err := x.clients(ctx)
	if err != nil {
		return nil, err
	}
	out := &Outcome{Applied: map[string]uint64{}, Failed: map[string]error{}}
	want := map[string]Peer{}
	keys := map[string]string{} // key -> desired peer
	for _, p := range desired {
		if _, dup := want[p.ID]; dup {
			out.Failed[p.ID] = invalid("listed twice in the desired set")
			continue
		}
		want[p.ID] = p
	}
	// Managed clients that are not desired (all of them, or those listed)
	// are removed; their keys and addresses are free for the desired ones.
	freed := map[string]bool{}
	var removes []string
	if all {
		for id, cur := range managed {
			if _, ok := want[id]; !ok {
				removes = append(removes, id)
				freed[cur.Email] = true
			}
		}
	} else {
		seen := map[string]bool{}
		for _, id := range remove {
			if _, ok := want[id]; ok {
				return nil, invalid("peer %s is both ensured and removed", id)
			}
			if cur := managed[id]; cur != nil && !seen[id] {
				seen[id] = true
				removes = append(removes, id)
				freed[cur.Email] = true
			}
		}
	}
	var creates, updates []Peer
	var moves []string
	for _, p := range desired {
		if _, failed := out.Failed[p.ID]; failed {
			continue
		}
		e := v.Engines[p.Engine]
		if e == nil {
			out.Failed[p.ID] = precondition("engine %q is not available on this node", p.Engine)
			continue
		}
		if err := CheckPlacement(p, e); err != nil {
			out.Failed[p.ID] = err
			continue
		}
		k := KeyString(p.PublicKey)
		if other, dup := keys[k]; dup {
			out.Failed[p.ID] = invalid("public key is also used by desired peer %s", other)
			continue
		}
		if err := x.checkKey(p, keyOwners, freed); err != nil {
			out.Failed[p.ID] = err
			continue
		}
		keys[k] = p.ID
		cur := managed[p.ID]
		switch {
		case cur == nil:
			creates = append(creates, p)
		case recreate(cur, e):
			moves = append(moves, p.ID)
			creates = append(creates, p)
		case !matches(cur, p, e):
			updates = append(updates, p)
		default:
			out.Applied[p.ID] = p.Generation
		}
	}
	// Desired peers that failed a check are left exactly as they are: an
	// engine left out for a moment (a parameter being edited) must not cost
	// its users their tunnels. Only peers that are not desired are removed.
	sort.Strings(removes)

	// Removals first: they free keys and addresses.
	dels := append(append([]string(nil), removes...), moves...)
	for i := 0; i < len(dels); i += bulkChunk {
		chunk := dels[i:min(i+bulkChunk, len(dels))]
		emails := make([]string, len(chunk))
		for j, id := range chunk {
			emails[j] = Email(id)
		}
		if _, _, err := x.c.BulkDelete(ctx, emails); err != nil {
			return nil, classify(err)
		}
	}
	if len(dels) > 0 && len(creates) > 0 {
		// A client 3x-ui did not delete still holds its key and address:
		// creating a peer with them would merge two devices (ADR-0006).
		left, _, err := x.Clients(ctx)
		if err != nil {
			return nil, err
		}
		for _, id := range dels {
			if _, still := left[id]; still {
				return nil, fmt.Errorf("%w: 3x-ui did not remove client %s", ErrUnavailable, Email(id))
			}
		}
	}
	for i := 0; i < len(creates); i += bulkChunk {
		chunk := creates[i:min(i+bulkChunk, len(creates))]
		items := make([]xui.BulkItem, len(chunk))
		for j, p := range chunk {
			items[j] = xui.BulkItem{Spec: spec(p), InboundID: v.Engines[p.Engine].InboundID}
		}
		if _, _, err := x.c.BulkCreate(ctx, items); err != nil {
			return nil, classify(err)
		}
	}
	for _, p := range updates {
		if err := x.c.UpdateClient(ctx, spec(p)); err != nil {
			if errors.Is(classify(err), ErrUnavailable) {
				return nil, classify(err)
			}
			out.Failed[p.ID] = classify(err)
		}
	}

	// Read everything back: bulk calls report counts, not outcomes, and
	// updates are silently ignored for wrong addresses.
	after, _, err := x.Clients(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range removes {
		if _, still := after[id]; still {
			return nil, fmt.Errorf("3x-ui did not remove client %s", Email(id))
		}
	}
	out.RemovedIDs = removes
	out.Removed = len(removes)
	for _, p := range append(append([]Peer(nil), creates...), updates...) {
		if _, failed := out.Failed[p.ID]; failed {
			continue
		}
		cur := after[p.ID]
		if cur == nil || !matches(cur, p, v.Engines[p.Engine]) {
			out.Failed[p.ID] = precondition("3x-ui did not store the client as sent")
			continue
		}
		out.Applied[p.ID] = p.Generation
	}
	// A created client that does not read back exactly is deleted again,
	// as Ensure does: it must not serve with addresses 3x-ui rewrote.
	var undo []string
	for _, p := range creates {
		if _, ok := out.Applied[p.ID]; ok {
			out.Recreated = append(out.Recreated, p.ID)
			out.Created++
		} else if after[p.ID] != nil {
			undo = append(undo, Email(p.ID))
		}
	}
	for i := 0; i < len(undo); i += bulkChunk {
		if _, _, err := x.c.BulkDelete(ctx, undo[i:min(i+bulkChunk, len(undo))]); err != nil {
			return nil, classify(err)
		}
	}
	for _, p := range updates {
		if _, ok := out.Applied[p.ID]; ok {
			out.Updated++
		}
	}
	return out, nil
}

// Handshake is one managed peer's live engine state.
type Handshake struct {
	PeerID    string
	InboundID int
	UnixMilli int64
	Rx, Tx    uint64 // live device counters (reset on every peer change of the inbound)
	Online    bool
	// EndpointIP is where the peer connects from. Only the awg engine
	// reports it; it is unknown on 3x-ui.
	EndpointIP EndpointIP
}

// DeviceEvent is the newest line 3x-ui logged about one inbound's
// AmneziaWG device: that it failed to come up or be updated, or that it
// was started or stopped.
//
// 3x-ui v3.12.0 retries a failed device on every pass of its AmneziaWG job
// (every 10 s) and logs each failure, so a failure that persists keeps
// producing new lines. Its API has no per-inbound device state: the
// "running" flag is true while any inbound's device runs, and false also
// when an inbound has no enabled client.
type DeviceEvent struct {
	InboundID int
	Failed    bool
	// Line is the log line as logged; it starts with the time to the
	// second, so a repeated failure is a new line.
	Line string
	// Error is what failed (for a failure).
	Error string
}

var (
	deviceFailed = regexp.MustCompile(`amneziawgnet: reconcile failed for inbound (\d+): (.*)$`)
	deviceUp     = regexp.MustCompile(`amneziawgnet: (?:started embedded interface \S+ for inbound|stopped embedded interface for removed inbound) (\d+)\b`)
)

// deviceEvents returns the newest device event of each of the inbounds in
// lines (newest first, as the panel returns them).
func deviceEvents(lines []string, inbounds map[int]bool) map[int]DeviceEvent {
	out := map[int]DeviceEvent{}
	for _, l := range lines {
		ev := DeviceEvent{Line: l}
		if m := deviceFailed.FindStringSubmatch(l); m != nil {
			ev.Failed, ev.Error = true, m[2]
			ev.InboundID, _ = strconv.Atoi(m[1])
		} else if m := deviceUp.FindStringSubmatch(l); m != nil {
			ev.InboundID, _ = strconv.Atoi(m[1])
		} else {
			continue
		}
		if _, seen := out[ev.InboundID]; !seen && inbounds[ev.InboundID] {
			out[ev.InboundID] = ev
		}
	}
	return out
}

// Handshakes reads the managed peers' latest handshakes and the engines'
// newest device events. The panel returns at most xui.MaxLogPeers rows,
// the most recent handshakes first.
func (x *XUI) Handshakes(ctx context.Context, v *View) ([]Handshake, map[int]DeviceEvent, error) {
	logs, err := x.c.AmneziaWGLogs(ctx, xui.MaxLogPeers, "")
	if err != nil {
		return nil, nil, classify(err)
	}
	inbounds := map[int]bool{}
	for _, e := range v.Engines {
		inbounds[e.InboundID] = true
	}
	var out []Handshake
	for _, p := range logs.Peers {
		id := PeerIDFromEmail(p.Email)
		if id == "" || !inbounds[p.InboundID] {
			continue
		}
		out = append(out, Handshake{PeerID: id, InboundID: p.InboundID, UnixMilli: p.Handshake, Rx: p.Up, Tx: p.Down, Online: p.Online})
	}
	return out, deviceEvents(logs.Events, inbounds), nil
}
