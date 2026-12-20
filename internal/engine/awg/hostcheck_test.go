package awg

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHostNets(t *testing.T) {
	route := procRoute +
		"rvawg0\t0000C80A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" + // 10.200.0.0/24 dev rvawg0
		"docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" // 172.17.0.0/16
	fib := procFib + "     +-- 10.200.0.0/24 2 0 2\n        |-- 10.200.0.1\n           /32 host LOCAL\n" +
		"        |-- 10.201.0.9\n           /32 host LOCAL\n"
	proc := writeProc(t, route, fib)
	if err := os.WriteFile(filepath.Join(proc, "net", "if_inet6"),
		[]byte("fd000000000000000000000000000001 02 40 00 80     eth0\n"+
			"fd000200000000000000000000000001 03 40 00 80   rvawg0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "net", "ipv6_route"),
		[]byte("fd000200000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001   rvawg0\n"+
			"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nets, err := readHostNets(proc)
	if err != nil {
		t.Fatal(err)
	}
	check := func(v4, v6 string) string {
		ec := &EngineConfig{ID: "x", IPv4: netip.MustParsePrefix(v4)}
		if v6 != "" {
			ec.IPv6 = netip.MustParsePrefix(v6)
		}
		return hostOverlap(ec, nets, nil)
	}
	if p := check("10.200.0.0/24", "fd00:200::/64"); p != "" {
		t.Fatalf("own routes and addresses are not overlaps: %s", p)
	}
	for v4, want := range map[string]string{
		"192.168.0.0/16": "route 192.168.0.0/24 on eth0",
		"172.17.5.0/24":  "route 172.17.0.0/16 on docker0",
		"10.201.0.0/24":  "address 10.201.0.9/32",
	} {
		if p := check(v4, ""); !strings.Contains(p, want) {
			t.Errorf("%s: %q", v4, p)
		}
	}
	if p := check("10.202.0.0/24", "fd00::/64"); !strings.Contains(p, "fd00::1/128 on eth0") {
		t.Errorf("v6: %q", p)
	}
	// IPv6 files are optional; route is not.
	proc2 := writeProc(t, procRoute, procFib)
	if _, err := readHostNets(proc2); err != nil {
		t.Fatalf("without IPv6: %v", err)
	}
	if err := os.Remove(filepath.Join(proc2, "net", "route")); err != nil {
		t.Fatal(err)
	}
	_, err = readHostNets(proc2)
	if p := hostOverlap(&EngineConfig{IPv4: netip.MustParsePrefix("10.200.0.0/24")}, nil, err); err == nil || !strings.Contains(p, "could not be read") {
		t.Fatalf("missing route: %v %q", err, p)
	}
}

// An overlap keeps the engine out of the view.
func TestInspectHostOverlap(t *testing.T) {
	h := newHarness(t, 1, func(o *Options) { o.Engines[0].IPv4 = netip.MustParsePrefix("192.168.0.0/24") })
	v := h.view()
	if len(v.Engines) != 0 || !strings.Contains(v.Problems[0], "overlaps the host route 192.168.0.0/24 on eth0") {
		t.Fatalf("view %+v", v)
	}
}

// The engine reports no listen_port on a host without IPv6; the bound
// socket of the engine user is accepted instead.
func TestPortFromProcWhenEngineReportsNone(t *testing.T) {
	h := newHarness(t, 1)
	h.fake[0].with(func(d *fakeDev) { d.port = 0 })
	if v := h.view(); len(v.Engines) != 0 {
		t.Fatal("port 0 accepted without a bound socket")
	}
	udp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"  12: 00000000:A028 00000000:0000 07 00000000:00000000 00:00000000 00000000   990        0 12345 2 0000000000000000 0\n"
	if err := os.WriteFile(filepath.Join(h.proc, "net", "udp"), []byte(udp), 0o644); err != nil {
		t.Fatal(err)
	}
	h.tick(time.Minute)
	if v := h.view(); v.Engines["e0"] == nil {
		t.Fatalf("problems %q", v.Problems)
	}
	if udpBound(h.proc, 41000, 1234) {
		t.Fatal("another user's socket accepted")
	}
}
