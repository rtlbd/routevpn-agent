package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rtlbd/routevpn-agent/internal/xui"
)

func TestParseSubnet(t *testing.T) {
	for _, tc := range []struct {
		in, err string
	}{
		{"10.70.0.0/16", ""},
		{"10.70.0.0/24", ""},
		{"10.70.0.8/29", ""},
		{"172.16.0.0/16", ""},
		{"172.31.255.0/24", ""},
		{"192.168.0.0/16", ""},
		{"100.64.0.0/16", ""},
		{"100.127.255.248/29", ""},
		{"10.70.0.0", "not a CIDR prefix"},
		{"bogus", "not a CIDR prefix"},
		{"fd00::/64", "not an IPv4 prefix"},
		{"::ffff:10.0.0.0/120", "not an IPv4 prefix"},
		{"10.0.0.0/8", "/16 to /29"},
		{"10.70.0.0/15", "/16 to /29"},
		{"10.70.0.0/30", "/16 to /29"},
		{"10.70.0.1/24", "use the network address 10.70.0.0/24"},
		{"8.8.8.0/24", "must be inside"},
		{"172.32.0.0/16", "must be inside"},
		{"192.169.0.0/16", "must be inside"},
		{"100.128.0.0/16", "must be inside"},
		{"169.254.0.0/16", "must be inside"},
	} {
		p, err := ParseSubnet(tc.in)
		switch {
		case tc.err == "" && (err != nil || p.String() != tc.in):
			t.Errorf("%s: %v %v", tc.in, p, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: got %v, want an error with %q", tc.in, err, tc.err)
		}
	}
}

// coreAccepts is the Core's rule set for client parameters
// (routevpn-core internal/nodes/amneziawg.go), written out again here so
// that the generator is not only checked against CheckParams, its copy.
func coreAccepts(o Obfuscation) error {
	switch {
	case o.Jc < 0 || o.Jc > 128:
		return fmt.Errorf("Jc %d", o.Jc)
	case o.Jmin < 0 || o.Jmin > o.Jmax || o.Jmax > 65535:
		return fmt.Errorf("Jmin %d Jmax %d", o.Jmin, o.Jmax)
	case o.S1 < 0 || o.S1 > 1552 || o.S2 < 0 || o.S2 > 1608:
		return fmt.Errorf("S1 %d S2 %d", o.S1, o.S2)
	case o.S1+56 == o.S2:
		return fmt.Errorf("S1+56 == S2 (%d, %d)", o.S1, o.S2)
	}
	hs := []uint32{o.H1, o.H2, o.H3, o.H4}
	for i := range hs {
		for j := i + 1; j < len(hs); j++ {
			if hs[i] == hs[j] {
				return fmt.Errorf("H%d == H%d", i+1, j+1)
			}
		}
	}
	return nil
}

// withinDesign checks the ranges the generator promises (like upstream
// AmneziaWG's suggestions), which are narrower than the Core's rules.
func withinDesign(o Obfuscation) error {
	switch {
	case o.Jc < 3 || o.Jc > 10:
		return fmt.Errorf("Jc %d", o.Jc)
	case o.Jmin < 40 || o.Jmin > 80:
		return fmt.Errorf("Jmin %d", o.Jmin)
	case o.Jmax < o.Jmin+10 || o.Jmax > o.Jmin+500 || o.Jmax > 1280:
		return fmt.Errorf("Jmax %d (Jmin %d)", o.Jmax, o.Jmin)
	case o.S1 < 15 || o.S1 > 150 || o.S2 < 15 || o.S2 > 150:
		return fmt.Errorf("S1 %d S2 %d", o.S1, o.S2)
	}
	for i, h := range []uint32{o.H1, o.H2, o.H3, o.H4} {
		if h < 5 || h > math.MaxInt32 {
			return fmt.Errorf("H%d %d is not in 5..2^31-1", i+1, h)
		}
	}
	return nil
}

func TestCoreAcceptsRejectsBadParameters(t *testing.T) {
	good := Obfuscation{Jc: 4, Jmin: 40, Jmax: 70, S1: 20, S2: 30, H1: 5, H2: 6, H3: 7, H4: 8}
	if err := coreAccepts(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Obfuscation){
		"Jc":     func(o *Obfuscation) { o.Jc = 129 },
		"Jmin":   func(o *Obfuscation) { o.Jmin = 71 },
		"Jmax":   func(o *Obfuscation) { o.Jmax = 65536 },
		"S1":     func(o *Obfuscation) { o.S1 = 1553 },
		"S2":     func(o *Obfuscation) { o.S2 = 1609 },
		"S1+56":  func(o *Obfuscation) { o.S2 = o.S1 + 56 },
		"H dup":  func(o *Obfuscation) { o.H4 = o.H1 },
		"H dup2": func(o *Obfuscation) { o.H3 = o.H2 },
	} {
		o := good
		change(&o)
		if coreAccepts(o) == nil {
			t.Errorf("%s: accepted %+v", name, o)
		}
		if _, err := CheckParams(o.Params()); err == nil && name != "Jc" && name != "Jmax" {
			// CheckParams lacks the Core's Jc and Jmax bounds (3x-ui v3.12.0's).
			t.Errorf("%s: CheckParams accepted %+v", name, o)
		}
	}
}

// Many draws, from the system's generator and from a seeded one, all
// pass the Core's rules and stay within the designed ranges.
func TestRandomObfuscationAlwaysValid(t *testing.T) {
	seeded := mrand.NewChaCha8([32]byte{1, 2, 3})
	for name, r := range map[string]interface{ Read([]byte) (int, error) }{"crypto/rand": rand.Reader, "seeded": seeded} {
		seen := map[int64]bool{}
		for i := 0; i < 20000; i++ {
			o, err := RandomObfuscation(r)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if err := coreAccepts(o); err != nil {
				t.Fatalf("%s: the Core would refuse %+v: %v", name, o, err)
			}
			if err := withinDesign(o); err != nil {
				t.Fatalf("%s: %+v: %v", name, o, err)
			}
			if _, err := CheckParams(o.Params()); err != nil {
				t.Fatalf("%s: %+v: %v", name, o, err)
			}
			seen[o.Jc] = true
		}
		if len(seen) != 8 { // every Jc in 3..10 is drawn
			t.Errorf("%s: Jc values drawn: %v", name, seen)
		}
	}
}

// S1+56 == S2 is drawn again rather than shifted: a reader that first
// yields that pair still ends with a valid S2.
func TestRandomObfuscationRedrawsS2(t *testing.T) {
	collisions := 0
	r := mrand.NewChaCha8([32]byte{9})
	for i := 0; i < 5000; i++ {
		o, err := RandomObfuscation(r)
		if err != nil || o.S1+56 == o.S2 {
			t.Fatalf("%+v %v", o, err)
		}
		if o.S1+56 >= 15 && o.S1+56 <= 150 {
			collisions++ // S2 could have been S1+56
		}
	}
	if collisions == 0 {
		t.Fatal("the test never reached a possible collision")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestRandomObfuscationReaderError(t *testing.T) {
	if _, err := RandomObfuscation(failingReader{}); err == nil || !strings.Contains(err.Error(), "no entropy") {
		t.Fatal(err)
	}
}

func inboundsOf(t *testing.T, list ...map[string]any) []xui.Inbound {
	t.Helper()
	raw, _ := json.Marshal(list)
	var out []xui.Inbound
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFindInbound(t *testing.T) {
	subnet := netip.MustParsePrefix("10.70.0.0/24")
	remote := awgInbound(8, 51820, "10.70.0.0/24", "")
	remote["nodeId"] = 2
	broken := awgInbound(9, 51830, "10.1.0.0/24", "")
	broken["settings"] = map[string]any{"clients": []any{}}
	for _, tc := range []struct {
		name   string
		list   []map[string]any
		wantID int
		err    string
	}{
		{"empty panel", nil, 0, ""},
		{"other inbounds only", []map[string]any{vlessInbound(1, 443), awgInbound(2, 51821, "10.71.0.0/24", "")}, 0, ""},
		{"exists", []map[string]any{vlessInbound(1, 443), awgInbound(2, 51820, "10.70.0.0/24", "")}, 2, ""},
		{"exists, dual stack", []map[string]any{awgInbound(2, 51820, "10.70.0.0/24", "fd70::/120")}, 2, ""},
		{"another node's inbound is ignored", []map[string]any{remote}, 0, ""},
		{"port used by another protocol", []map[string]any{vlessInbound(1, 51820)}, 0, "inbound 1 (vless, \"vless\") already uses port 51820"},
		{"port used with another subnet", []map[string]any{awgInbound(3, 51820, "10.80.0.0/24", "")}, 0, "with subnet 10.80.0.0/24 instead of 10.70.0.0/24"},
		{"port used with a wider subnet", []map[string]any{awgInbound(3, 51820, "10.70.0.0/16", "")}, 0, "instead of"},
		{"overlapping subnet", []map[string]any{awgInbound(4, 51821, "10.70.0.0/16", "")}, 0, "overlaps AmneziaWG inbound 4 (port 51821, subnet 10.70.0.0/16)"},
		{"overlapping smaller subnet", []map[string]any{awgInbound(4, 51821, "10.70.0.128/25", "")}, 0, "overlaps"},
		{"unreadable AmneziaWG inbound", []map[string]any{broken}, 0, "cannot read the subnet of AmneziaWG inbound 9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := findInbound(inboundsOf(t, tc.list...), 51820, subnet)
			switch {
			case tc.err != "":
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("got %v, want %q", err, tc.err)
				}
			case err != nil:
				t.Fatal(err)
			case tc.wantID == 0 && got != nil, tc.wantID != 0 && (got == nil || got.ID != tc.wantID):
				t.Fatalf("got %+v, want inbound %d", got, tc.wantID)
			}
		})
	}
}

// procNet writes fake /proc/net/udp and udp6 tables with sockets on ports.
func procNet(t *testing.T, ports ...int) string {
	t.Helper()
	dir := t.TempDir()
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
	v4, v6 := head, head
	for i, p := range ports {
		line := fmt.Sprintf("%4d: 00000000:%04X 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1234 2 0000000000000000 0\n", i, p)
		if i%2 == 0 {
			v4 += line
		} else {
			v6 += strings.Replace(line, "00000000:", "00000000000000000000000000000000:", 2)
		}
	}
	for name, s := range map[string]string{"udp": v4, "udp6": v6} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestUDPPortBound(t *testing.T) {
	dir := procNet(t, 53, 51820, 1194)
	for port, want := range map[int]bool{53: true, 51820: true, 1194: true, 51821: false, 5182: false, 820: false} {
		got, err := udpPortBound(dir, port)
		if err != nil || got != want {
			t.Errorf("port %d: %v %v", port, got, err)
		}
	}
	// No udp6 table (IPv6 disabled) is fine; no udp table is not.
	if err := os.Remove(filepath.Join(dir, "udp6")); err != nil {
		t.Fatal(err)
	}
	if got, err := udpPortBound(dir, 51820); err != nil || got { // it was in udp6
		t.Fatalf("%v %v", got, err)
	}
	if _, err := udpPortBound(t.TempDir(), 1194); err == nil {
		t.Fatal("a missing udp table must be an error")
	}
}

func newCreator(t *testing.T, boundPorts ...int) (*fakePanel, *XUI) {
	t.Helper()
	f, c := newFakePanel(t)
	x := NewXUI(c, nil)
	x.procNet = procNet(t, boundPorts...)
	return f, x
}

func TestCreateInboundThenNoOp(t *testing.T) {
	f, x := newCreator(t)
	f.inbounds = []map[string]any{vlessInbound(1, 443)}
	ctx := context.Background()
	subnet := netip.MustParsePrefix("10.70.0.0/16")

	res, err := x.CreateInbound(ctx, 51820, subnet, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || res.AWGInbounds != 1 || res.Engine.ListenPort != 51820 || res.Engine.IPv4 != subnet ||
		res.Engine.HasIPv6() || res.Engine.ID != DefaultID || res.Engine.InboundID != 2 {
		t.Fatalf("%+v %+v", res, res.Engine)
	}
	if len(f.addedInbounds) != 1 {
		t.Fatalf("%d adds", len(f.addedInbounds))
	}
	body := f.addedInbounds[0]
	server := body["settings"].(map[string]any)["server"].(map[string]any)
	if body["protocol"] != "amneziawg" || body["enable"] != true || body["remark"] != InboundRemark || body["listen"] != "" ||
		body["port"] != float64(51820) || server["subnetIp"] != "10.70.0.0" || server["subnetCidr"] != float64(16) ||
		server["kernelMode"] != false || server["ipv6Enabled"] != false || server["randomTrailers"] != false ||
		server["disableCookies"] != false || server["s3"] != float64(0) || server["s4"] != float64(0) {
		t.Fatalf("%v", body)
	}
	if clients, ok := body["settings"].(map[string]any)["clients"].([]any); !ok || len(clients) != 0 {
		t.Fatalf("clients: %v", body["settings"])
	}
	for _, k := range []string{"privateKey", "publicKey", "i1", "headerProtectionKey", "externalInterface"} {
		if _, sent := server[k]; sent {
			t.Errorf("%s was sent", k)
		}
	}

	// The engine the Agent sees is the new inbound, with the parameters
	// that were sent, and check passes.
	v, err := x.Inspect(ctx)
	if err != nil || v.Fatal != "" || len(v.Problems) != 0 || len(v.Engines) != 1 {
		t.Fatalf("%+v %v", v, err)
	}
	e := v.Engines[DefaultID]
	if e.ListenPort != 51820 || e.IPv4 != subnet || e.Params["Jc"] != fmt.Sprint(server["jc"]) || e.Params["H1"] != server["h1"] ||
		e.Params["S3"] != "" || e.Params["I1"] != "" {
		t.Fatalf("%+v", e)
	}

	// Again: nothing changes.
	f.resetCalls()
	res, err = x.CreateInbound(ctx, 51820, subnet, failingReader{})
	if err != nil || res.Created || res.Engine.InboundID != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	if len(f.addedInbounds) != 1 || f.called("POST /panel/api/inbounds/add") != 0 {
		t.Fatalf("a second inbound was added: %v", f.calls)
	}
}

func TestCreateInboundRefusals(t *testing.T) {
	subnet := netip.MustParsePrefix("10.70.0.0/24")
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(f *fakePanel)
		bound []int
		port  int
		err   string
	}{
		{"wrong panel version", func(f *fakePanel) { f.version = "3.11.0" }, nil, 51820, "3x-ui 3.11.0 is not supported"},
		{"port of another inbound", func(f *fakePanel) { f.inbounds = []map[string]any{vlessInbound(1, 51820)} }, nil, 51820, "already uses port 51820"},
		{"port with another subnet", func(f *fakePanel) { f.inbounds = []map[string]any{awgInbound(1, 51820, "10.9.0.0/24", "")} }, nil, 51820, "instead of"},
		{"overlap", func(f *fakePanel) { f.inbounds = []map[string]any{awgInbound(1, 51821, "10.70.0.0/23", "")} }, nil, 51820, "overlaps"},
		{"port held by another program", func(*fakePanel) {}, []int{51820}, 51820, "UDP port 51820 is already in use on this host"},
		{"panel refuses", func(f *fakePanel) { f.failOn["/panel/api/inbounds/add"] = "Port already exists" }, nil, 51820, "3x-ui refused the inbound: 3x-ui: Port already exists"},
		{"panel down", func(f *fakePanel) { f.status["/panel/api/inbounds/list"] = 502 }, nil, 51820, "unavailable"},
		{"bad port", func(*fakePanel) {}, nil, 0, "port 0 is not 1-65535"},
		{"existing inbound unusable", func(f *fakePanel) {
			in := awgInbound(1, 51820, "10.70.0.0/24", "")
			serverOf(in)["kernelMode"] = true
			f.inbounds = []map[string]any{in}
		}, nil, 51820, "exists, but the Agent cannot use it: it runs in kernel mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, x := newCreator(t, tc.bound...)
			tc.setup(f)
			before := len(f.inbounds)
			_, err := x.CreateInbound(ctx, tc.port, subnet, rand.Reader)
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("got %v, want %q", err, tc.err)
			}
			if len(f.inbounds) != before {
				t.Fatal("an inbound was added")
			}
		})
	}
	// A subnet that bypassed ParseSubnet.
	_, x := newCreator(t)
	if _, err := x.CreateInbound(ctx, 51820, netip.MustParsePrefix("8.8.8.0/24"), rand.Reader); err == nil {
		t.Fatal("a public subnet was accepted")
	}
}

// The new inbound is one of several AmneziaWG inbounds: it is created,
// and the count tells the caller ENGINES must list it.
func TestCreateInboundBesideAnother(t *testing.T) {
	f, x := newCreator(t)
	f.inbounds = []map[string]any{awgInbound(1, 51821, "10.71.0.0/24", "")}
	res, err := x.CreateInbound(context.Background(), 51820, netip.MustParsePrefix("10.70.0.0/24"), rand.Reader)
	if err != nil || !res.Created || res.AWGInbounds != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	v, err := NewXUI(x.c, map[string]int{DefaultID: 51820}).Inspect(context.Background())
	if err != nil || len(v.Engines) != 1 || v.Engines[DefaultID].ListenPort != 51820 {
		t.Fatalf("%+v %v", v, err)
	}
}
