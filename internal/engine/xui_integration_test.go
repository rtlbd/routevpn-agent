//go:build xui

// Integration tests against a real 3x-ui v3.12.0 panel. Run with
// test/xui/run.sh (make test-xui), which starts the panel in a container
// and runs this test binary in the container's network namespace.
package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/xui"
)

type panel struct {
	t     *testing.T
	url   string
	token string
	c     *xui.Client
}

func newPanel(t *testing.T) *panel {
	t.Helper()
	url := os.Getenv("XUI_TEST_URL")
	raw, err := os.ReadFile(os.Getenv("XUI_TEST_TOKEN_FILE"))
	if url == "" || err != nil {
		t.Skip("XUI_TEST_URL / XUI_TEST_TOKEN_FILE not set (run test/xui/run.sh)")
	}
	token := strings.TrimSpace(string(raw))
	c, err := xui.New(url, token, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return &panel{t: t, url: strings.TrimRight(url, "/"), token: token, c: c}
}

// api calls the panel directly, for setup the Agent never does.
func (p *panel) api(path string, body any) json.RawMessage {
	p.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, p.url+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	var env struct {
		Success bool            `json:"success"`
		Msg     string          `json:"msg"`
		Obj     json.RawMessage `json:"obj"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil || !env.Success {
		p.t.Fatalf("%s: %v %s", path, err, env.Msg)
	}
	return env.Obj
}

const params = `"jc":4,"jmin":40,"jmax":70,"s1":20,"s2":30,"s3":0,"s4":0,"h1":"1000","h2":"2000","h3":"3000","h4":"4000",` +
	`"primaryDns":"1.1.1.1","secondaryDns":"","randomTrailers":false,"disableCookies":false`

func (p *panel) inbound(port int, v4 string, v6 string) int {
	p.t.Helper()
	ip, cidr, _ := strings.Cut(v4, "/")
	v6part := `"ipv6Enabled":false,"ipv6Subnet":""`
	if v6 != "" {
		v6part = `"ipv6Enabled":true,"ipv6Subnet":"` + v6 + `"`
	}
	body := json.RawMessage(fmt.Sprintf(`{"enable":true,"remark":"rv-test-%d","listen":"","port":%d,"protocol":"amneziawg",`+
		`"settings":{"server":{"subnetIp":"%s","subnetCidr":%s,%s,%s},"clients":[]}}`, port, port, ip, cidr, v6part, params))
	var obj struct {
		ID int `json:"id"`
	}
	if err := json.Unmarshal(p.api("/panel/api/inbounds/add", body), &obj); err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { p.api(fmt.Sprintf("/panel/api/inbounds/del/%d", obj.ID), map[string]any{}) })
	return obj.ID
}

func key(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func uuid4(t *testing.T) string {
	t.Helper()
	b := key(t)[:16]
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func peer(t *testing.T, engineID string, gen uint64, ips ...string) Peer {
	t.Helper()
	p, err := ParsePeer(uuid4(t), key(t), ips, gen, engineID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRealPanel(t *testing.T) {
	p := newPanel(t)
	ctx := context.Background()
	defID := p.inbound(51900, "10.66.0.0/24", "fd66::/120")
	altID := p.inbound(51901, "10.67.0.0/24", "")
	x := NewXUI(p.c, map[string]int{"default": 51900, "alt": 51901})

	v, err := x.Inspect(ctx)
	if err != nil || v.Fatal != "" || len(v.Engines) != 2 {
		t.Fatalf("inspect: %+v %v", v, err)
	}
	def, alt := v.Engines["default"], v.Engines["alt"]
	if def.InboundID != defID || def.IPv4.String() != "10.66.0.0/24" || def.IPv6.String() != "fd66::/120" || len(def.PublicKey) != 32 ||
		alt.InboundID != altID || alt.HasIPv6() || def.Params["Jc"] != "4" || def.Params["H4"] != "4000" || def.Params["S3"] != "" {
		t.Fatalf("engine info: %+v %+v", def, alt)
	}

	t.Run("ensure create, no-op, update, move", func(t *testing.T) {
		a := peer(t, "default", 1, "10.66.0.2/32", "fd66::2/128")
		created, err := x.Ensure(ctx, v, a)
		if err != nil || !created {
			t.Fatalf("create: %v %v", created, err)
		}
		d, err := p.c.GetClient(ctx, Email(a.ID))
		if err != nil || d.TunnelAllowedIPs[fmt.Sprint(defID)] != "10.66.0.2/32,fd66::2/128" || d.Client.PublicKey != KeyString(a.PublicKey) ||
			d.Client.SubID != a.ID || !d.Client.Enable {
			t.Fatalf("stored: %+v %v", d, err)
		}
		if created, err := x.Ensure(ctx, v, a); err != nil || created {
			t.Fatalf("no-op: %v %v", created, err)
		}
		a.PublicKey, a.Generation = key(t), 2
		if created, err := x.Ensure(ctx, v, a); err != nil || created {
			t.Fatalf("update: %v %v", created, err)
		}
		if d, _ := p.c.GetClient(ctx, Email(a.ID)); d.Client.PublicKey != KeyString(a.PublicKey) {
			t.Fatal("update not stored")
		}
		moved := a
		moved.Engine, moved.AllowedIPs, moved.Generation = "alt", []netip.Prefix{netip.MustParsePrefix("10.67.0.9/32")}, 3
		if created, err := x.Ensure(ctx, v, moved); err != nil || !created {
			t.Fatalf("move: %v %v", created, err)
		}
		if d, _ := p.c.GetClient(ctx, Email(a.ID)); len(d.InboundIDs) != 1 || d.InboundIDs[0] != altID ||
			d.TunnelAllowedIPs[fmt.Sprint(altID)] != "10.67.0.9/32" {
			t.Fatalf("moved: %+v", d)
		}
		if removed, err := x.Remove(ctx, a.ID); err != nil || !removed {
			t.Fatalf("remove: %v %v", removed, err)
		}
		if removed, err := x.Remove(ctx, a.ID); err != nil || removed {
			t.Fatalf("remove again: %v %v", removed, err)
		}
	})

	t.Run("refusals before any panel change", func(t *testing.T) {
		out := peer(t, "default", 1, "10.99.0.2/32")
		if _, err := x.Ensure(ctx, v, out); !errors.Is(err, ErrPrecondition) {
			t.Fatalf("out of subnet: %v", err)
		}
		v6onV4 := peer(t, "alt", 1, "10.67.0.3/32", "fd66::3/128")
		if _, err := x.Ensure(ctx, v, v6onV4); !errors.Is(err, ErrPrecondition) {
			t.Fatalf("IPv6 on an IPv4-only engine: %v", err)
		}
		if _, err := x.Ensure(ctx, v, peer(t, "nope", 1, "10.66.0.4/32")); !errors.Is(err, ErrPrecondition) {
			t.Fatalf("unknown engine: %v", err)
		}
		first := peer(t, "default", 1, "10.66.0.5/32")
		if _, err := x.Ensure(ctx, v, first); err != nil {
			t.Fatal(err)
		}
		dup := peer(t, "default", 1, "10.66.0.6/32")
		dup.PublicKey = first.PublicKey
		if _, err := x.Ensure(ctx, v, dup); !errors.Is(err, ErrInvalid) {
			t.Fatalf("duplicate key: %v", err)
		}
		_, _ = x.Remove(ctx, first.ID)
		if _, err := p.c.GetClient(ctx, Email(dup.ID)); !errors.Is(err, xui.ErrNotFound) {
			t.Fatalf("the refused peer reached the panel: %v", err)
		}
	})

	t.Run("read-back catches what 3x-ui silently rewrites", func(t *testing.T) {
		// Bypass the Agent's own check to see 3x-ui's behaviour: an add
		// with an address outside the subnet is silently re-allocated.
		bad := peer(t, "default", 1, "10.66.0.7/32")
		sp := spec(bad)
		sp.AllowedIPs = []string{"10.200.0.7/32"}
		if err := p.c.AddClient(ctx, sp, defID); err != nil {
			t.Fatal(err)
		}
		bad.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.200.0.7/32")}
		if err := x.verify(ctx, bad, def); !errors.Is(err, ErrPrecondition) {
			t.Fatalf("verify accepted a rewritten address: %v", err)
		}
		_, _ = x.Remove(ctx, bad.ID)
	})

	t.Run("reconcile", func(t *testing.T) {
		// An unmanaged client must never be touched.
		other := map[string]any{"client": map[string]any{"email": "alice@example.com", "publicKey": KeyString(key(t)), "enable": true,
			"allowedIPs": []string{"10.66.0.250/32"}}, "inboundIds": []int{defID}}
		p.api("/panel/api/clients/add", other)
		t.Cleanup(func() { _ = p.c.DeleteClient(context.Background(), "alice@example.com") })

		var desired []Peer
		for i := 0; i < 60; i++ {
			if i%2 == 0 {
				desired = append(desired, peer(t, "default", 1, fmt.Sprintf("10.66.0.%d/32", 10+i), fmt.Sprintf("fd66::%x/128", 0x10+i)))
			} else {
				desired = append(desired, peer(t, "alt", 1, fmt.Sprintf("10.67.0.%d/32", 10+i)))
			}
		}
		// Prior state: some already right, one changed, one extra.
		for _, d := range desired[:10] {
			if _, err := x.Ensure(ctx, v, d); err != nil {
				t.Fatal(err)
			}
		}
		changed := desired[3]
		changed.PublicKey = key(t)
		if _, err := x.Ensure(ctx, v, changed); err != nil {
			t.Fatal(err)
		}
		extra := peer(t, "alt", 1, "10.67.0.200/32")
		if _, err := x.Ensure(ctx, v, extra); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		out, err := x.Reconcile(ctx, v, desired)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("reconcile of %d peers took %s", len(desired), time.Since(start))
		if out.Created != 50 || out.Updated != 1 || out.Removed != 1 || len(out.Applied) != 60 || len(out.Failed) != 0 ||
			out.RemovedIDs[0] != extra.ID {
			t.Fatalf("outcome: created %d updated %d removed %d applied %d failed %v", out.Created, out.Updated, out.Removed, len(out.Applied), out.Failed)
		}
		managed, owners, err := x.Clients(ctx)
		if err != nil || len(managed) != 60 || owners[KeyString(desired[3].PublicKey)] != Email(desired[3].ID) {
			t.Fatalf("after: %d managed, %v", len(managed), err)
		}
		if _, err := p.c.GetClient(ctx, "alice@example.com"); err != nil {
			t.Fatalf("the unmanaged client was touched: %v", err)
		}
		// Everything in place: a second run changes nothing.
		out, err = x.Reconcile(ctx, v, desired)
		if err != nil || out.Created+out.Updated+out.Removed != 0 || len(out.Applied) != 60 {
			t.Fatalf("second run: %+v %v", out, err)
		}
		// A desired peer that cannot be placed is reported, not applied,
		// and nothing else is disturbed; an empty set removes all managed
		// clients and only those.
		bad := peer(t, "default", 1, "10.99.0.1/32")
		out, err = x.Reconcile(ctx, v, append(append([]Peer(nil), desired...), bad))
		if err != nil || !errors.Is(out.Failed[bad.ID], ErrPrecondition) || len(out.Applied) != 60 {
			t.Fatalf("bad desired peer: %+v %v", out, err)
		}
		out, err = x.Reconcile(ctx, v, nil)
		if err != nil || out.Removed != 60 {
			t.Fatalf("empty desired set: %+v %v", out, err)
		}
		if managed, _, _ := x.Clients(ctx); len(managed) != 0 {
			t.Fatalf("%d managed clients left", len(managed))
		}
		if _, err := p.c.GetClient(ctx, "alice@example.com"); err != nil {
			t.Fatalf("the unmanaged client was removed: %v", err)
		}
	})

	t.Run("fields added by hand are removed", func(t *testing.T) {
		a := peer(t, "default", 1, "10.66.0.30/32")
		if _, err := x.Ensure(ctx, v, a); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = x.Remove(ctx, a.ID) }()
		// A forwarded port and a preshared key, as an operator would set them.
		p.api("/panel/api/clients/update/"+Email(a.ID), map[string]any{"email": Email(a.ID), "forwardedPorts": "8080",
			"preSharedKey": KeyString(key(t))})
		managed, _, err := x.Clients(ctx)
		if err != nil || managed[a.ID] == nil || !managed[a.ID].Extras {
			t.Fatalf("extras not seen: %+v %v", managed[a.ID], err)
		}
		// An update would keep the preshared key (3x-ui keeps omitted
		// fields), so the client is created again.
		created, err := x.Ensure(ctx, v, a)
		if err != nil || !created {
			t.Fatalf("ensure: %v %v", created, err)
		}
		d, err := p.c.GetClient(ctx, Email(a.ID))
		if err != nil || d.Client.ClientExtras.Any() || d.Client.PublicKey != KeyString(a.PublicKey) {
			t.Fatalf("after: %+v %v", d, err)
		}
		// The same through a reconciliation.
		p.api("/panel/api/clients/update/"+Email(a.ID), map[string]any{"email": Email(a.ID), "forwardedPorts": "9090"})
		out, err := x.Reconcile(ctx, v, []Peer{a})
		if err != nil || out.Created != 1 || len(out.Recreated) != 1 || out.Applied[a.ID] != 1 {
			t.Fatalf("reconcile: %+v %v", out, err)
		}
		if d, err := p.c.GetClient(ctx, Email(a.ID)); err != nil || d.Client.ClientExtras.Any() {
			t.Fatalf("after reconcile: %+v %v", d, err)
		}
	})

	t.Run("a token for 3x-ui's multi-node mode refuses the panel", func(t *testing.T) {
		var tok struct {
			ID int `json:"id"`
		}
		if err := json.Unmarshal(p.api("/panel/api/setting/apiTokens/create", map[string]any{"name": "rv-test-master", "scope": "node-sync"}), &tok); err != nil {
			t.Fatal(err)
		}
		v2, err := x.Inspect(ctx)
		p.api(fmt.Sprintf("/panel/api/setting/apiTokens/delete/%d", tok.ID), map[string]any{"expectedScope": "node-sync"})
		if err != nil || !strings.Contains(v2.Fatal, `"rv-test-master" has scope node-sync`) || len(v2.Engines) != 0 {
			t.Fatalf("inspect: %+v %v", v2, err)
		}
		if v3, err := x.Inspect(ctx); err != nil || v3.Fatal != "" || len(v3.Engines) != 2 {
			t.Fatalf("after deleting the token: %+v %v", v3, err)
		}
	})

	t.Run("handshakes and counters", func(t *testing.T) {
		a := peer(t, "default", 1, "10.66.0.40/32", "fd66::40/128")
		if _, err := x.Ensure(ctx, v, a); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = x.Remove(ctx, a.ID) }()
		var hs []Handshake
		for range 20 { // the device picks the peer up asynchronously
			hs, _, err = x.Handshakes(ctx, v)
			if err == nil && len(hs) > 0 {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if err != nil || len(hs) != 1 || hs[0].PeerID != a.ID || hs[0].InboundID != defID || hs[0].UnixMilli != 0 {
			t.Fatalf("handshakes: %+v %v", hs, err)
		}
		managed, _, err := x.Clients(ctx)
		if err != nil || managed[a.ID] == nil || managed[a.ID].Rx != 0 || !managed[a.ID].Unlimited {
			t.Fatalf("counters: %+v %v", managed[a.ID], err)
		}
	})
}

// TestRealPanelLargeReconcile measures a reconciliation of a large node.
func TestRealPanelLargeReconcile(t *testing.T) {
	p := newPanel(t)
	ctx := context.Background()
	p.inbound(51910, "10.68.0.0/16", "")
	x := NewXUI(p.c, map[string]int{"default": 51910})
	v, err := x.Inspect(ctx)
	if err != nil || len(v.Engines) != 1 {
		t.Fatalf("inspect: %v %v", v, err)
	}
	n := 2000
	if s := os.Getenv("XUI_TEST_LARGE"); s != "" {
		_, _ = fmt.Sscan(s, &n)
	}
	desired := make([]Peer, n)
	for i := range desired {
		desired[i] = peer(t, "default", 1, fmt.Sprintf("10.68.%d.%d/32", (i+2)/256, (i+2)%256))
	}
	start := time.Now()
	out, err := x.Reconcile(ctx, v, desired)
	if err != nil || out.Created != n || len(out.Applied) != n {
		t.Fatalf("create %d: %+v %v", n, out, err)
	}
	t.Logf("created %d peers in %s", n, time.Since(start))
	start = time.Now()
	out, err = x.Reconcile(ctx, v, desired)
	if err != nil || out.Created+out.Updated+out.Removed != 0 {
		t.Fatalf("no-op: %+v %v", out, err)
	}
	t.Logf("no-op reconcile of %d peers in %s", n, time.Since(start))
	start = time.Now()
	if out, err = x.Reconcile(ctx, v, nil); err != nil || out.Removed != n {
		t.Fatalf("remove: %+v %v", out, err)
	}
	t.Logf("removed %d peers in %s", n, time.Since(start))
}

// TestRealPanelDeviceDown: when 3x-ui cannot apply an inbound's clients to
// its AmneziaWG device, it retries and logs the failure on every run of its
// job, which Handshakes reports. (A taken port is the other cause, but
// 3x-ui v3.12.0 does not fail on it reliably: see docs/3x-ui.md.)
func TestRealPanelDeviceDown(t *testing.T) {
	p := newPanel(t)
	ctx := context.Background()
	id := p.inbound(51920, "10.69.0.0/24", "")
	x := NewXUI(p.c, map[string]int{"default": 51920})
	v, err := x.Inspect(ctx)
	if err != nil || len(v.Engines) != 1 {
		t.Fatalf("inspect: %v %v", v, err)
	}
	a := peer(t, "default", 1, "10.69.0.2/32")
	if _, err := x.Ensure(ctx, v, a); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = x.Remove(ctx, a.ID) }()

	device := func(failed bool) DeviceEvent {
		t.Helper()
		var last map[int]DeviceEvent
		for range 60 { // 3x-ui's AmneziaWG job runs every 10 s
			_, devices, err := x.Handshakes(ctx, v)
			if err != nil {
				t.Fatal(err)
			}
			last = devices
			if d, ok := devices[id]; ok && d.Failed == failed {
				return d
			}
			time.Sleep(time.Second)
		}
		t.Fatalf("no device event with failed=%v for inbound %d: %+v", failed, id, last)
		return DeviceEvent{}
	}
	// The device runs with the Agent's client.
	if d := device(false); !strings.Contains(d.Line, "started embedded interface") {
		t.Fatalf("start: %+v", d)
	}
	// A client whose key 3x-ui accepts but cannot apply (an operator's
	// mistake, made by hand) stops every later change from reaching the
	// device: 3x-ui logs a failure on each run of its job.
	bad := map[string]any{"client": map[string]any{"email": "rv-test-bad", "publicKey": "AAAA", "enable": true,
		"allowedIPs": []string{"10.69.0.250/32"}}, "inboundIds": []int{id}}
	p.api("/panel/api/clients/add", bad)
	removed := false
	defer func() {
		if !removed {
			_ = p.c.DeleteClient(context.Background(), "rv-test-bad")
		}
	}()
	d := device(true)
	if !strings.Contains(d.Error, "invalid public key") || !strings.Contains(d.Line, "WARNING") {
		t.Fatalf("failure: %+v", d)
	}
	// It keeps failing, with a new line each time.
	first := d.Line
	for i := 0; d.Line == first; i++ {
		if i == 30 {
			t.Fatalf("no new failure line after 30 s: %+v", d)
		}
		time.Sleep(time.Second)
		d = device(true)
	}
	if err := p.c.DeleteClient(ctx, "rv-test-bad"); err != nil {
		t.Fatal(err)
	}
	removed = true
	// A successful run logs nothing, so the failures stop: no new line
	// for 25 s (two runs of the job, at least), or a start.
	line, since := "", time.Now()
	for start := time.Now(); time.Since(since) < 25*time.Second; time.Sleep(time.Second) {
		if time.Since(start) > 90*time.Second {
			t.Fatalf("still failing after removing the client: %s", line)
		}
		_, devices, err := x.Handshakes(ctx, v)
		if err != nil {
			t.Fatal(err)
		}
		d := devices[id]
		if !d.Failed {
			break
		}
		if d.Line != line {
			line, since = d.Line, time.Now()
		}
	}
}

// TestRealPanelCreateInbound: create-inbound makes an inbound the real
// panel accepts and the Agent uses as an engine, with the parameters it
// drew; running it again changes nothing, and a taken port or an
// overlapping subnet is refused.
func TestRealPanelCreateInbound(t *testing.T) {
	p := newPanel(t)
	ctx := context.Background()
	const port = 51930
	subnet := netip.MustParsePrefix("10.93.0.0/16")
	x := NewXUI(p.c, nil)

	res, err := x.CreateInbound(ctx, port, subnet, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := res.Engine.InboundID
	t.Cleanup(func() { p.api(fmt.Sprintf("/panel/api/inbounds/del/%d", id), map[string]any{}) })
	if !res.Created || res.Engine.ListenPort != port || res.Engine.IPv4 != subnet || res.Engine.HasIPv6() || len(res.Engine.PublicKey) != 32 {
		t.Fatalf("create: %+v %+v", res, res.Engine)
	}

	// The engine as the Agent sees it, with the parameters that were drawn.
	v, err := NewXUI(p.c, map[string]int{DefaultID: port}).Inspect(ctx)
	if err != nil || v.Fatal != "" || len(v.Engines) != 1 {
		t.Fatalf("inspect: %+v %v", v, err)
	}
	e := v.Engines[DefaultID]
	if e.InboundID != id || e.IPv4 != subnet || e.Params["Jc"] != res.Engine.Params["Jc"] || e.Params["H4"] != res.Engine.Params["H4"] ||
		e.Params["S3"] != "" || e.Params["I1"] != "" {
		t.Fatalf("engine: %+v, created %+v", e, res.Engine)
	}
	for _, k := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"} {
		if e.Params[k] == "" {
			t.Fatalf("engine params: %v", e.Params)
		}
	}
	list, err := p.c.Inbounds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var created *xui.Inbound
	for i := range list {
		if list[i].ID == id {
			created = &list[i]
		}
	}
	s, err := created.AWG()
	if err != nil || s.KernelMode || s.IPv6Enabled || s.ExternalInterface != "" || s.RandomTrailers || s.DisableCookies ||
		s.HeaderProtectionKey != "" || created.Remark != InboundRemark || !created.Enable {
		t.Fatalf("stored: %+v %+v %v", created, s, err)
	}
	t.Logf("created inbound %d: Jc=%d Jmin=%d Jmax=%d S1=%d S2=%d H1..H4=%s,%s,%s,%s", id, s.Jc, s.Jmin, s.Jmax, s.S1, s.S2, s.H1, s.H2, s.H3, s.H4)

	// Again: a no-op.
	res, err = x.CreateInbound(ctx, port, subnet, rand.Reader)
	if err != nil || res.Created || res.Engine.InboundID != id {
		t.Fatalf("again: %+v %v", res, err)
	}
	after, err := p.c.Inbounds(ctx)
	if err != nil || len(after) != len(list) {
		t.Fatalf("again: %d inbounds, then %d (%v)", len(list), len(after), err)
	}

	// Refusals: the port with another subnet, and an overlapping subnet.
	if _, err := x.CreateInbound(ctx, port, netip.MustParsePrefix("10.94.0.0/16"), rand.Reader); err == nil || !strings.Contains(err.Error(), "instead of") {
		t.Fatalf("another subnet: %v", err)
	}
	if _, err := x.CreateInbound(ctx, port+1, netip.MustParsePrefix("10.93.4.0/24"), rand.Reader); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("overlap: %v", err)
	}
	if after, err = p.c.Inbounds(ctx); err != nil || len(after) != len(list) {
		t.Fatalf("a refusal changed the panel: %d inbounds, then %d (%v)", len(list), len(after), err)
	}
}

// TestRealPanelEngineSettings: the Core's key and parameters (its
// ADR-0035) written to a real inbound: every AmneziaWG 3.1 field, then a
// plain set that must clear them, the inbound's client kept throughout, the
// key read back for export, and no device failure after the change (3x-ui
// reconfigures the running device in place).
func TestRealPanelEngineSettings(t *testing.T) {
	p := newPanel(t)
	ctx := context.Background()
	id := p.inbound(51940, "10.95.0.0/24", "")
	x := NewXUI(p.c, map[string]int{"default": 51940})
	v, err := x.Inspect(ctx)
	if err != nil || len(v.Engines) != 1 {
		t.Fatalf("inspect: %v %v", v, err)
	}
	a := peer(t, "default", 1, "10.95.0.2/32")
	if _, err := x.Ensure(ctx, v, a); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = x.Remove(ctx, a.ID) }()

	// The panel's own key, as an export reads it.
	e := v.Engines[DefaultID]
	old, err := x.PrivateKey(ctx, e)
	if err != nil || len(old) != 32 {
		t.Fatalf("private key: %v", err)
	}
	if pub, _ := PublicKey(old); !bytes.Equal(pub, e.PublicKey) {
		t.Fatal("the read key is not the engine's")
	}

	apply := func(private []byte, params map[string]string) *Info {
		t.Helper()
		v, err := x.Inspect(ctx)
		if err != nil || v.Engines[DefaultID] == nil {
			t.Fatalf("inspect: %+v %v", v, err)
		}
		params, err = CheckParams(params)
		if err != nil {
			t.Fatal(err)
		}
		if err := x.SetEngine(ctx, v.Engines[DefaultID], private, params); err != nil {
			t.Fatal(err)
		}
		v, err = x.Inspect(ctx)
		if err != nil || v.Engines[DefaultID] == nil {
			t.Fatalf("inspect after: %+v %v", v, err)
		}
		pub, _ := PublicKey(private)
		got := v.Engines[DefaultID]
		if !Runs(got, pub, params) {
			t.Fatalf("engine runs %v, want %v", got.Params, params)
		}
		managed, _, err := x.Clients(ctx)
		if err != nil || managed[a.ID] == nil || !SameIPs(managed[a.ID].IPs, a.AllowedIPs) {
			t.Fatalf("the client was not kept: %+v %v", managed, err)
		}
		if k, err := x.PrivateKey(ctx, got); err != nil || !bytes.Equal(k, private) {
			t.Fatalf("read back: %v", err)
		}
		return got
	}

	hpk := key(t)
	hpk[0] |= 1 // never all zeros
	full := map[string]string{"Jc": "5", "Jmin": "50", "Jmax": "900", "S1": "30", "S2": "40", "S3": "50", "S4": "16",
		"H1": "100-200", "H2": "300", "H3": "400-500", "H4": "600", "I1": "<r 16>",
		"HeaderProtectionKey": base64.StdEncoding.EncodeToString(hpk), "ContentPaddingAddition": "12-40",
		"RekeyAfterTime": "110-130", "RekeyTimeout": "4-6", "RejectAfterTime": "170-220",
		"KeepaliveTimeout": "9-14", "MaxHandshakeAttempts": "18", "RandomTrailers": "on", "DisableCookies": "on"}
	apply(key(t), full)
	plain := map[string]string{"Jc": "3", "Jmin": "40", "Jmax": "70", "S1": "15", "S2": "35"}
	apply(key(t), plain)

	// The device takes the new settings: 3x-ui's AmneziaWG job (every
	// 10 s) logs no failure for the inbound in the 25 s after the change,
	// and the device runs.
	before := map[int]DeviceEvent{}
	if _, devices, err := x.Handshakes(ctx, v); err == nil {
		before = devices
	}
	changed := time.Now()
	apply(key(t), plain)
	var last DeviceEvent
	for time.Since(changed) < 25*time.Second {
		_, devices, err := x.Handshakes(ctx, v)
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := devices[id]; ok {
			if d.Failed && d.Line != before[id].Line {
				t.Fatalf("device failed after the change: %+v", d)
			}
			last = d
		}
		time.Sleep(time.Second)
	}
	t.Logf("device after the change: %q (before: %q)", last.Line, before[id].Line)

	// Equal settings are not written again: SetEngine is only called when
	// Runs is false, and Runs is true now.
	if v, err := x.Inspect(ctx); err != nil || !Runs(v.Engines[DefaultID], v.Engines[DefaultID].PublicKey, plain) {
		t.Fatalf("%v", err)
	}
}
