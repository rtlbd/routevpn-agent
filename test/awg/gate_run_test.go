//go:build awg

package awggate

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// gate is the shared state of one run: one server engine, two client
// engines with tunnels to it, and a pinger through tunnel A.
type gate struct {
	c        config
	res      *results
	sec      *secretLog
	srv      keypair
	a, b     keypair
	peerA    gatePeer
	peerB    gatePeer
	pingA    *pinger
	beacons  *beacons
	raw      *rawApplier
	appliers []applier // raw, then the adapter's when it is in the tree
}

// TestGate runs the §15.2 tests in an order that leaves the engine usable
// for the next: 10, 3, 4, 2, 9 (partial application), 8 (scale), and 9
// (kill mid-set) last, because it restarts the engine.
func TestGate(t *testing.T) {
	c := loadConfig(t)
	g := &gate{c: c, res: &results{M: map[string]any{}}, sec: &secretLog{path: c.Secrets}}
	t.Cleanup(func() {
		if err := g.res.save(c.Results); err != nil {
			t.Errorf("results: %v", err)
		}
	})
	g.setup(t)
	defer func() { g.pingA.stop() }() // test10 replaces the pinger
	t.Run("test10_counter_calibration", g.test10)
	for _, ap := range g.appliers {
		t.Run("test3_new_peer_handshake/"+ap.Name(), func(t *testing.T) { g.test3(t, ap) })
		t.Run("test4_removed_peer_stops/"+ap.Name(), func(t *testing.T) { g.test4(t, ap) })
	}
	t.Run("test2_no_reset/raw", func(t *testing.T) {
		g.test2(t, "raw", g.raw, &rawApplier{u: c.Server, batch: 1000})
	})
	if ad, single := newAdapter(t, c, c.Batch), newAdapter(t, c, 1000); ad != nil {
		t.Run("test2_no_reset/adapter", func(t *testing.T) { g.test2(t, "adapter", ad, single) })
	} else {
		t.Run("test2_no_reset/adapter", func(t *testing.T) {
			t.Skip("internal/engine/awg is not in this tree: run.sh builds the adapter variant (tag awgadapter) once it is")
		})
	}
	t.Run("test9_partial_application", g.test9Partial)
	t.Run("test9_device_lines_and_secrets", g.test9Device)
	for _, ap := range g.appliers {
		if ap != applier(g.raw) && g.c.Scale > 30000 {
			continue // the adapter's /16 holds at most 65,533 peers; it is measured at smoke scale
		}
		t.Run("test8_scale/"+ap.Name(), func(t *testing.T) { g.test8(t, ap) })
	}
	t.Run("test9_kill_mid_set", g.test9Kill)
	// Test 7 (baseline.sh) runs next, on tunnels A and B as left here.
	g.raw.Apply(t, []gatePeer{g.peerA, g.peerB}, nil, nil)
	g.connect(t, g.c.ClientB, g.peerB)
}

func (g *gate) setup(t *testing.T) {
	g.srv, g.a, g.b = newKeypair(t), newKeypair(t), newKeypair(t)
	for _, k := range []key{g.srv.priv, g.a.priv, g.b.priv} {
		g.sec.add(t, k)
	}
	g.peerA = gatePeer{ID: "00000000-0000-4000-8000-00000000000a", Key: g.a.pub, IP: clientA}
	g.peerB = gatePeer{ID: "00000000-0000-4000-8000-00000000000b", Key: g.b.pub, IP: clientB}
	st := mustGet(t, g.c.Server)
	if len(st.Peers) != 0 || st.HasPrivateKey {
		t.Fatalf("the engine is not fresh: %d peers, key set %v", len(st.Peers), st.HasPrivateKey)
	}
	configureDevice(t, g.c.Server, g.srv.priv, g.c.Port)
	configureDevice(t, g.c.ClientA, g.a.priv, 0)
	configureDevice(t, g.c.ClientB, g.b.priv, 0)
	g.raw = &rawApplier{u: g.c.Server, batch: g.c.Batch}
	g.appliers = []applier{g.raw}
	if ad := newAdapter(t, g.c, g.c.Batch); ad != nil {
		g.appliers = append(g.appliers, ad)
	}
	g.raw.Apply(t, []gatePeer{g.peerA}, nil, nil)
	hs := g.connect(t, g.c.ClientA, g.peerA)
	t.Logf("tunnel A: handshake %.0f ms after the client was configured", hs)
	var err error
	if g.pingA, err = startPinger(netip.AddrPortFrom(clientA.Addr(), portEcho), 200, 90*time.Minute); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the first echo through tunnel A", 10*time.Second, func() bool { return g.pingA.lastEcho().Unix() > 0 })
	if g.beacons, err = listenBeacons(); err != nil {
		t.Fatal(err)
	}
	base := mustGet(t, g.c.Server)
	_, ipv6 := os.Stat("/proc/sys/net/ipv6")
	g.res.put(t, "engine", map[string]any{"listen_port_in_get": base.ListenPort, "udp_port_bound": udpBound(t, g.c.Port),
		"ipv6_available": ipv6 == nil, "params": base.Params, "get_bytes_with_1_peer": base.Bytes})
	if !udpBound(t, g.c.Port) {
		t.Fatalf("nothing listens on UDP %d", g.c.Port)
	}
}

// udpBound reports whether a UDP socket is bound to port in this network
// namespace (/proc/net/udp).
func udpBound(t testing.TB, port int) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/net/udp")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(":%04X ", port)
	for _, l := range strings.Split(string(b), "\n")[1:] {
		if f := strings.Fields(l); len(f) > 2 && strings.HasSuffix(f[1]+" ", want) {
			return true
		}
	}
	return false
}

// connect (re)configures a client's peer for the server: remove, then add
// with the endpoint and keepalive 25 (which sends a keepalive at once and so
// starts a handshake), all in one set, and waits for the server to see the
// handshake. It returns the latency from the client's set to the handshake
// in ms.
func (g *gate) connect(t testing.TB, client uapi, p gatePeer) float64 {
	t.Helper()
	before := g.serverPeer(t, p.Key)
	start := time.Now()
	g.clientUp(t, client)
	var hs int64
	waitFor(t, "a handshake of "+p.IP.String(), 10*time.Second, func() bool {
		ps := g.serverPeer(t, p.Key)
		if ps != nil && ps.HSNano > start.UnixNano() && (before == nil || ps.HSNano != before.HSNano) {
			hs = ps.HSNano
			return true
		}
		return false
	})
	return float64(hs-start.UnixNano()) / 1e6
}

func (g *gate) clientUp(t testing.TB, client uapi) {
	t.Helper()
	srv := g.srv.pub.hex()
	mustSet(t, client, []byte("public_key="+srv+"\nremove=true\npublic_key="+srv+"\nendpoint="+g.c.Endpoint+
		"\nallowed_ip="+subnet.String()+"\npersistent_keepalive_interval=25\n"))
}

func (g *gate) clientDown(t testing.TB, client uapi) {
	t.Helper()
	mustSet(t, client, []byte("public_key="+g.srv.pub.hex()+"\nremove=true\n"))
}

func (g *gate) serverPeer(t testing.TB, k key) *peerState {
	t.Helper()
	return mustGet(t, g.c.Server).Peers[k]
}

// serverHS is the server's last handshake with the peer of key k; the test
// fails (not panics) when the server has no such peer.
func (g *gate) serverHS(t testing.TB, k key, who string) int64 {
	t.Helper()
	ps := g.serverPeer(t, k)
	if ps == nil {
		t.Fatalf("the server has no peer for %s (%s)", who, k.hex()[:8])
	}
	return ps.HSNano
}

// clientHS is a client's last handshake with the server.
func (g *gate) clientHS(t testing.TB, client uapi) int64 {
	t.Helper()
	if ps := mustGet(t, client).Peers[g.srv.pub]; ps != nil {
		return ps.HSNano
	}
	return 0
}

// refreshA gives tunnel A a fresh session, so that a phase shorter than
// 110 s ends before A's next scheduled rekey (REKEY_AFTER_TIME = 120 s,
// device/constants.go): any new handshake within it was caused by the
// phase. Returns the server's handshake time of A.
func (g *gate) refreshA(t testing.TB) int64 {
	t.Helper()
	g.connect(t, g.c.ClientA, g.peerA)
	hs := g.serverHS(t, g.peerA.Key, "A")
	after := time.Now()
	waitFor(t, "echoes through the refreshed tunnel A", 10*time.Second, func() bool { return g.pingA.lastEcho().After(after) })
	time.Sleep(time.Second) // let the old session's last echoes drain
	return hs
}

// cleanPeers removes every peer but the ones kept (bulk left by a failed
// subtest).
func (g *gate) cleanPeers(t testing.TB, keep ...key) {
	t.Helper()
	var rm []byte
	n := 0
	for k := range mustGet(t, g.c.Server).Peers {
		if !containsKey(keep, k) {
			rm = appendRemove(rm, k)
			n++
			if n%1000 == 0 {
				mustSet(t, g.c.Server, rm)
				rm = rm[:0]
			}
		}
	}
	if len(rm) > 0 {
		mustSet(t, g.c.Server, rm)
	}
}

func containsKey(ks []key, k key) bool {
	for _, x := range ks {
		if x == k {
			return true
		}
	}
	return false
}

// bulkID is bulk peer i's peer ID. Bulk IDs have a namespace of their own
// (…-9000-…), apart from A's and B's (…-8000-…00a/00b): the adapter keys
// peers by ID, and a bulk peer that reused B's ID would be B's key rotation
// (the adapter then removes B's key, as it must).
func bulkID(i int) string { return fmt.Sprintf("00000000-0000-4000-9000-%012x", i+1) }

func bulk(t testing.TB, n, from int) []gatePeer {
	t.Helper()
	out := make([]gatePeer, n)
	for i := range out {
		out[i] = gatePeer{ID: bulkID(from + i), Key: randomKey(t), IP: bulkIP(from+i, 0)}
	}
	return out
}

func moved(ps []gatePeer, from int) ([]gatePeer, map[key]netip.Prefix) {
	out := make([]gatePeer, len(ps))
	prev := make(map[key]netip.Prefix, len(ps))
	for i, p := range ps {
		prev[p.Key] = p.IP
		p.IP = bulkIP(from+i, 1)
		out[i] = p
	}
	return out, prev
}

// asyncTB lets a helper that fails with t.Fatal run in another goroutine.
// FailNow is allowed only on the test's goroutine, so here it marks the
// test failed and ends the goroutine; the caller then stops the test.
type asyncTB struct{ testing.TB }

func (a asyncTB) Fatal(args ...any) { a.TB.Error(args...); runtime.Goexit() }

func (a asyncTB) Fatalf(format string, args ...any) { a.TB.Errorf(format, args...); runtime.Goexit() }

func (a asyncTB) FailNow() { a.TB.Fail(); runtime.Goexit() }

func waitFor(t testing.TB, what string, d time.Duration, ok func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", d, what)
}

// --- test 2: no reset ---------------------------------------------------------

// opResult is one change while tunnel A moves traffic.
type opResult struct {
	Op     string
	Apply  applyStats
	Window window // A's datagrams sent from the start of the change to 2 s after it
}

// test2 adds, updates and removes 10 peers, then 1000 in the Agent's batch
// size, then 1000 in one set, while tunnel A carries 200 datagrams a second.
// Pass: no datagram of A lost in any change window, no new handshake of A
// (server and client view), each phase within 110 s of A's handshake.
func (g *gate) test2(t *testing.T, name string, batched, single applier) {
	g.cleanPeers(t, g.a.pub)
	phases := []struct {
		name string
		n    int
		ap   applier
	}{
		{"10 peers, " + batched.Name(), 10, batched},
		{"1000 peers, " + batched.Name(), 1000, batched},
		{"1000 peers, " + single.Name(), 1000, single},
	}
	for _, ph := range phases {
		hsA := g.refreshA(t)
		hsClient := g.clientHS(t, g.c.ClientA)
		b0 := time.Now()
		time.Sleep(5 * time.Second)
		b1 := time.Now()
		peers := bulk(t, ph.n, 0)
		var ops []opResult
		var spans [][2]time.Time
		run := func(op string, f func() applyStats) {
			s := time.Now()
			st := f()
			e := time.Now()
			time.Sleep(2 * time.Second)
			ops = append(ops, opResult{Op: op, Apply: st})
			spans = append(spans, [2]time.Time{s, e.Add(2 * time.Second)})
		}
		run("add", func() applyStats { return ph.ap.Apply(t, peers, nil, nil) })
		upd, prev := moved(peers, 0)
		run("update", func() applyStats { return ph.ap.Apply(t, upd, prev, nil) })
		run("remove", func() applyStats { return ph.ap.Apply(t, nil, nil, upd) })
		time.Sleep(time.Second) // echoes later than 1 s count as lost
		for i := range ops {
			ops[i].Window = g.pingA.window(spans[i][0], spans[i][1])
		}
		base := g.pingA.window(b0, b1)
		end := time.Now()
		hsA2 := g.serverHS(t, g.peerA.Key, "A")
		hsClient2 := g.clientHS(t, g.c.ClientA)
		g.res.put(t, "test2 "+name+": "+ph.name, map[string]any{
			"baseline_5s": base, "ops": ops, "a_handshake_unchanged_server": hsA2 == hsA,
			"a_handshake_unchanged_client": hsClient2 == hsClient, "phase_s_since_a_handshake": float64(end.UnixNano()-hsA) / 1e9,
		})
		if base.Lost > 0 {
			t.Errorf("%s: %d of %d datagrams lost with no change at all: the environment is lossy, nothing can be attributed", ph.name, base.Lost, base.Sent)
		}
		for _, o := range ops {
			if o.Window.Sent == 0 {
				t.Errorf("%s %s: no datagram in the window", ph.name, o.Op)
			}
			if o.Window.Lost > 0 {
				t.Errorf("%s %s: tunnel A lost %d of %d datagrams (first %.3f s into the change, longest gap %.0f ms)",
					ph.name, o.Op, o.Window.Lost, o.Window.Sent, o.Window.FirstLostOffset, o.Window.MaxGapMs)
			}
		}
		if hsA2 != hsA || hsClient2 != hsClient {
			t.Errorf("%s: tunnel A has a new handshake (server %v, client %v)", ph.name, hsA2 != hsA, hsClient2 != hsClient)
		}
		if d := time.Duration(end.UnixNano() - hsA); d >= 110*time.Second {
			t.Errorf("%s: took %s from A's handshake: a rekey could have happened, the phase proves nothing", ph.name, d)
		}
	}
}

// --- test 3: a new peer's handshake --------------------------------------------

// test3: Ensure B, and once it returned, the client starts (as an app does
// with the configuration it got); the handshake must complete < 1 s after
// the Ensure returned. Five rounds.
func (g *gate) test3(t *testing.T, ap applier) {
	var lat, fromClient []float64
	for range 5 {
		g.clientDown(t, g.c.ClientB)
		ap.Apply(t, nil, nil, []gatePeer{g.peerB})
		ap.Apply(t, []gatePeer{g.peerB}, nil, nil)
		ok := time.Now()
		fromClient = append(fromClient, g.connect(t, g.c.ClientB, g.peerB))
		lat = append(lat, float64(g.serverHS(t, g.peerB.Key, "B")-ok.UnixNano())/1e6)
	}
	g.res.put(t, "test3 "+ap.Name(), map[string]any{"handshake_ms_after_ensure": lat, "handshake_ms_after_client_start": fromClient})
	for _, l := range lat {
		if l >= 1000 {
			t.Errorf("handshake %.0f ms after Ensure returned: want < 1000 ms", l)
		}
	}
}

// --- test 4: a removed peer's traffic stops -------------------------------------

// test4: B moves traffic both ways (the driver's 100/s echo and B's own
// 100/s beacon); Remove B; the last datagram of either must arrive within
// 2 s of Remove returning and none in the 3 s after that.
func (g *gate) test4(t *testing.T, ap applier) {
	if g.serverPeer(t, g.peerB.Key) == nil {
		ap.Apply(t, []gatePeer{g.peerB}, nil, nil)
		g.connect(t, g.c.ClientB, g.peerB)
	}
	pb, err := startPinger(netip.AddrPortFrom(clientB.Addr(), portEcho), 100, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer pb.stop()
	start := time.Now()
	waitFor(t, "echoes of B", 10*time.Second, func() bool { return pb.lastEcho().After(start) })
	time.Sleep(time.Second)
	// B's own beacon to the node is new traffic from a customer to the node,
	// which the network baseline drops (input chain): with the table loaded
	// only the echo (started by the node, answered by B) is measured.
	_, beaconsBefore := g.beacons.from(clientB.Addr())
	ap.Apply(t, nil, nil, []gatePeer{g.peerB})
	ok := time.Now()
	time.Sleep(5 * time.Second)
	lastBeacon, nb := g.beacons.from(clientB.Addr())
	lastEcho := pb.lastEcho()
	echo := lastEcho.Sub(ok).Seconds()
	beacon := lastBeacon.Sub(ok).Seconds()
	m := map[string]any{"last_echo_s_after_remove": echo, "beacons_total": nb}
	if beaconsBefore == 0 {
		m["beacon"] = "none arrived (dropped by the network baseline's input chain)"
		beacon = 0
	} else {
		m["last_beacon_s_after_remove"] = beacon
	}
	g.res.put(t, "test4 "+ap.Name(), m)
	if echo > 2 || beacon > 2 {
		t.Errorf("traffic of the removed peer still arrived %.3f s (echo) / %.3f s (beacon) after Remove returned: want <= 2 s", echo, beacon)
	}
}

// --- test 10: counters ----------------------------------------------------------

// test10 records the engine's counters against known payloads: 1000
// datagrams of 1000 bytes from the server to A (A's download), then 1000
// echoed (both ways), and a handshake with no data (are junk packets, jc=4
// of 40..70 bytes, counted?). Recorded, not judged: the result goes to the
// Core's ADR-0048 before awg usage is billed.
func (g *gate) test10(t *testing.T) {
	const n, size = 1000, 1000
	g.pingA.stop()
	defer func() {
		var err error
		if g.pingA, err = startPinger(netip.AddrPortFrom(clientA.Addr(), portEcho), 200, 90*time.Minute); err != nil {
			t.Fatal(err)
		}
	}()
	time.Sleep(time.Second)
	snap := func() (srvRx, srvTx, cliRx, cliTx uint64) {
		s := g.serverPeer(t, g.peerA.Key)
		c := mustGet(t, g.c.ClientA).Peers[g.srv.pub]
		return s.Rx, s.Tx, c.Rx, c.Tx
	}
	// A handshake with no data.
	r0, t0, cr0, ct0 := snap()
	g.connect(t, g.c.ClientA, g.peerA)
	time.Sleep(500 * time.Millisecond)
	r1, t1, cr1, ct1 := snap()
	// The client's counters restart with the re-created peer.
	g.res.put(t, "test10 handshake only", map[string]any{
		"server_rx_delta": r1 - r0, "server_tx_delta": t1 - t0,
		"client_rx_after_new_peer": cr1, "client_tx_after_new_peer": ct1, "client_before": []uint64{cr0, ct0},
		"note": "client counters are of a re-created peer (start at 0); jc=4 junk of 40..70 bytes precedes each initiation",
	})
	if _, _, err := reflectorStats(clientA.Addr(), "reset"); err != nil {
		t.Fatal(err)
	}
	// Download: server -> A only.
	r1, t1, cr1, ct1 = snap()
	if err := blast(clientA.Addr(), n, size, 500); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	r2, t2, cr2, ct2 := snap()
	got, gotBytes, err := reflectorStats(clientA.Addr(), "get")
	if err != nil {
		t.Fatal(err)
	}
	inner := uint64(size + 28) // the inner IPv4 + UDP packet
	g.res.put(t, "test10 download 1000x1000 B", map[string]any{
		"payload_bytes": n * size, "delivered_datagrams": got, "delivered_bytes": gotBytes,
		"server_tx_delta": t2 - t1, "server_rx_delta": r2 - r1, "client_rx_delta": cr2 - cr1, "client_tx_delta": ct2 - ct1,
		"server_tx_per_datagram": float64(t2-t1) / n, "server_tx_overhead_per_datagram_over_inner_packet": (float64(t2-t1) - float64(n*inner)) / n,
	})
	r2, t2, _, _ = snap() // after the stats query and its answer
	// Echo: n datagrams each way.
	p, err := startPinger(netip.AddrPortFrom(clientA.Addr(), portEcho), 500, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second) // 1000 datagrams of 64 bytes each way
	p.stop()
	time.Sleep(500 * time.Millisecond)
	r3, t3, _, _ := snap()
	sent := int(p.next.Load())
	echoed := 0
	for i := range sent {
		if p.recv[i].Load() != 0 {
			echoed++
		}
	}
	g.res.put(t, "test10 echo 64 B", map[string]any{
		"sent": sent, "echoed": echoed, "server_rx_delta": r3 - r2, "server_tx_delta": t3 - t2,
		"server_rx_per_datagram": float64(r3-r2) / float64(max(echoed, 1)), "server_tx_per_datagram": float64(t3-t2) / float64(max(sent, 1)),
	})
	if got != n {
		t.Errorf("A received %d of %d datagrams: the calibration is off by the loss", got, n)
	}
	// Transport padding (S4 = 32) on both ends: is it counted?
	mustSet(t, g.c.Server, []byte("s4=32\n"))
	mustSet(t, g.c.ClientA, []byte("s4=32\n"))
	g.connect(t, g.c.ClientA, g.peerA)
	time.Sleep(500 * time.Millisecond)
	if _, _, err := reflectorStats(clientA.Addr(), "reset"); err != nil {
		t.Fatal(err)
	}
	r4, t4, cr4, _ := snap()
	if err := blast(clientA.Addr(), n, size, 500); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	r5, t5, cr5, _ := snap()
	got, _, err = reflectorStats(clientA.Addr(), "get")
	if err != nil {
		t.Fatal(err)
	}
	g.res.put(t, "test10 download 1000x1000 B with s4=32", map[string]any{
		"delivered_datagrams": got, "server_tx_delta": t5 - t4, "server_rx_delta": r5 - r4, "client_rx_delta": cr5 - cr4,
		"server_tx_per_datagram": float64(t5-t4) / n,
	})
	mustSet(t, g.c.Server, []byte("s4=0\n"))
	mustSet(t, g.c.ClientA, []byte("s4=0\n"))
	g.connect(t, g.c.ClientA, g.peerA)
}

// --- test 9: partial application --------------------------------------------------

// test9Partial sends 1000-peer sets with one bad entry at #500 and records
// what the engine holds afterwards; then the retry (the applier's normal
// path) must end with engine state = desired. The bad entry's key is B's,
// to see whether a peer left half-made by a failed set answers handshakes.
func (g *gate) test9Partial(t *testing.T) {
	cases := []struct{ name, line string }{
		{"invalid allowed_ip at #500", "allowed_ip=10.200.300.7/32"},
		{"invalid public_key at #500", ""},
		{"unknown key at #500", "bogus_key=1"},
	}
	for _, tc := range cases {
		g.cleanPeers(t, g.a.pub)
		g.clientDown(t, g.c.ClientB)
		peers := bulk(t, 1000, 0)
		peers[499].Key, peers[499].ID = g.b.pub, g.peerB.ID
		var b []byte
		for i, p := range peers {
			switch {
			case i != 499:
				b = appendCreate(b, p)
			case tc.line == "":
				b = append(b, "public_key=zz"+p.Key.hex()[2:]+"\nreplace_allowed_ips=true\nallowed_ip="+p.IP.String()+"\n"...)
			default:
				b = append(b, "public_key="+p.Key.hex()+"\nreplace_allowed_ips=true\n"+tc.line+"\n"...)
			}
		}
		start := time.Now()
		r, err := g.c.Server.set(b)
		ms := msSince(start)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		st := mustGet(t, g.c.Server)
		var before, after []int
		badIPs := "absent"
		for i, p := range peers {
			ps, ok := st.Peers[p.Key]
			switch {
			case i == 499 && ok:
				badIPs = fmt.Sprint(ps.Allowed)
			case i < 499 && ok && len(ps.Allowed) == 1 && ps.Allowed[0] == p.IP:
				before = append(before, i)
			case i > 499 && ok:
				after = append(after, i)
			}
		}
		// Does the half-made peer (created at its public_key line, then the
		// set stopped) answer a handshake?
		half := "n/a (not created)"
		if badIPs != "absent" {
			g.clientUp(t, g.c.ClientB)
			time.Sleep(3 * time.Second)
			half = "no"
			if ps := g.serverPeer(t, g.b.pub); ps != nil && ps.HSNano > start.UnixNano() {
				half = "yes"
			}
			g.clientDown(t, g.c.ClientB)
		}
		g.res.put(t, "test9 "+tc.name, map[string]any{
			"errno": r.Errno, "connection_after_reply": r.After, "set_ms": ms,
			"peers_1_to_499_applied": len(before), "peer_500": badIPs, "peers_501_to_1000_present": len(after),
			"half_made_peer_answers_handshake": half,
		})
		if r.Errno == 0 {
			t.Errorf("%s: the engine accepted the set", tc.name)
		}
		// The retry: the desired set, as the applier sends it.
		g.raw.Apply(t, peers, nil, nil)
		g.connect(t, g.c.ClientB, g.peerB)
		g.clientDown(t, g.c.ClientB)
	}
	g.cleanPeers(t, g.a.pub)
}

// test9Device records how a failing device-level set behaves: which lines
// took effect (jc..h4 are staged and merged at the end, private_key,
// listen_port and i1..i5 apply at once: device/uapi.go:306-540, 830-), and
// whether the engine logs a line read after the failing one. The payload is
// written in two parts, as a large payload reaches the engine: the failing
// line first, then (200 ms later) a canary key in header_protection_key
// position. run.sh greps the engine's log for the canary and reports it.
func (g *gate) test9Device(t *testing.T) {
	canary := randomKey(t)
	if p := os.Getenv("AWG_GATE_CANARY"); p != "" {
		if err := os.WriteFile(p, []byte(canary.hex()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := mustGet(t, g.c.Server)
	conn, err := g.c.Server.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("set=1\njc=5\ni1=<b 0x0102030405>\nh4=not-a-number\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	_, werr := conn.Write([]byte("header_protection_key=" + canary.hex() + "\n\n"))
	r, err := readSetReply(conn)
	if err != nil {
		t.Fatal(err)
	}
	after := mustGet(t, g.c.Server)
	g.res.put(t, "test9 failing device set (jc=5, i1, h4=bad | header_protection_key)", map[string]any{
		"errno": r.Errno, "connection_after_reply": r.After, "second_write": errString(werr),
		"jc_before": before.Params["jc"], "jc_after": after.Params["jc"],
		"i1_after": after.Params["i1"], "header_protection_key_set_after": after.Params["header_protection_key"] != "",
		"note": "run.sh reports whether the engine logged the canary (the line after the failing one)",
	})
	if r.Errno == 0 {
		t.Fatal("the engine accepted h4=not-a-number")
	}
	// Restore the device as configured (i1 may have been applied).
	mustSet(t, g.c.Server, []byte(strings.Join(params, "\n")+"\ni1=\n"))
	v := mustGet(t, g.c.Server).Params["i1"]
	g.res.put(t, "test9 i1= (empty) clears i1", map[string]any{"cleared": v == "", "i1_after": v})
}

// --- test 8: scale ----------------------------------------------------------------

// procStats reads the engine's resident memory (KiB) and CPU time (s).
func procStats(t testing.TB, pid int) (rssKiB int, cpuS float64) {
	t.Helper()
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "VmRSS:"); ok {
			rssKiB, _ = strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(v), " kB"))
		}
	}
	s, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	// Fields after the command name: utime and stime are 14 and 15.
	f := strings.Fields(string(s[strings.LastIndexByte(string(s), ')')+2:]))
	ut, _ := strconv.ParseFloat(f[11], 64)
	st, _ := strconv.ParseFloat(f[12], 64)
	return rssKiB, (ut + st) / 100
}

// test8 fills the engine to AWG_GATE_SCALE peers (A and B included), the
// last 1000 as one measured change while A moves traffic and B makes a new
// handshake; at MaxPeers one more must be refused. Records memory, CPU,
// apply and get times and the handshake latency of an existing peer.
func (g *gate) test8(t *testing.T, ap applier) {
	g.cleanPeers(t, g.a.pub)
	if g.serverPeer(t, g.peerB.Key) == nil {
		ap.Apply(t, []gatePeer{g.peerB}, nil, nil)
	}
	g.connect(t, g.c.ClientB, g.peerB)
	pid, uid, err := g.c.Server.enginePID()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{"total_peers": g.c.Scale, "engine_uid": uid}
	rss0, cpu0 := procStats(t, pid)
	first := bulk(t, g.c.Scale-2-1000, 0)
	st := ap.Apply(t, first, nil, nil)
	rss1, cpu1 := procStats(t, pid)
	m["fill"] = map[string]any{"peers": len(first), "apply": st, "peers_per_s": float64(len(first)) / (st.Ms / 1000), "cpu_s": cpu1 - cpu0}
	var gets []float64
	var getBytes int
	for range 3 {
		s := time.Now()
		getBytes = mustGet(t, g.c.Server).Bytes
		gets = append(gets, msSince(s))
	}
	m["get_at_fill"] = map[string]any{"ms": gets, "bytes": getBytes}

	hsA := g.refreshA(t)
	b0 := time.Now()
	time.Sleep(5 * time.Second)
	b1 := time.Now()
	last := bulk(t, 1000, len(first))
	started, done := make(chan struct{}), make(chan struct{})
	ap.notifyStart(started)
	applied := false
	s := time.Now()
	go func() {
		defer close(done)
		st = ap.Apply(asyncTB{t}, last, nil, nil)
		applied = true
	}()
	select {
	case <-started:
	case <-done:
	}
	// Taken before the client starts: its first initiation goes out at once
	// (persistent keepalive) and the handshake can complete in under a
	// millisecond, before clientUp returns. A later timestamp would miss it,
	// and the next handshake comes only minutes later.
	trig := time.Now()
	g.clientUp(t, g.c.ClientB) // an existing peer's new handshake, during the change
	<-done
	if !applied {
		t.FailNow()
	}
	e := time.Now()
	rss2, cpu2 := procStats(t, pid)
	waitFor(t, "B's handshake", 10*time.Second, func() bool { return g.serverHS(t, g.peerB.Key, "B") > trig.UnixNano() })
	hsB := float64(g.serverHS(t, g.peerB.Key, "B")-trig.UnixNano()) / 1e6
	time.Sleep(3 * time.Second)
	w := g.pingA.window(s, e.Add(2*time.Second))
	base := g.pingA.window(b0, b1)
	m["change_1000"] = map[string]any{"apply": st, "cpu_s": cpu2 - cpu1, "a_window": w, "a_baseline_5s": base,
		"b_handshake_ms_after_client_start": hsB, "a_handshake_unchanged": g.serverHS(t, g.peerA.Key, "A") == hsA}
	m["rss_kib"] = map[string]any{"start": rss0, "after_fill": rss1, "at_total": rss2, "per_peer_bytes": float64(rss2-rss0) * 1024 / float64(g.c.Scale-1)}
	if w.Lost > 0 {
		t.Errorf("tunnel A lost %d of %d datagrams during the 1000-peer change at %d peers", w.Lost, w.Sent, g.c.Scale)
	}
	if g.serverHS(t, g.peerA.Key, "A") != hsA {
		t.Error("tunnel A has a new handshake after the 1000-peer change")
	}
	if g.c.Scale == MaxPeers {
		one := bulk(t, 1, MaxPeers)
		r, err := g.c.Server.set(appendCreate(nil, one[0]))
		if err != nil {
			t.Fatal(err)
		}
		n := len(mustGet(t, g.c.Server).Peers)
		m["peer_65537"] = map[string]any{"errno": r.Errno, "peers_after": n}
		if r.Errno == 0 || n != MaxPeers {
			t.Errorf("peer %d: errno=%d, %d peers after: want a refusal and %d", MaxPeers+1, r.Errno, n, MaxPeers)
		}
	}
	all := append(first, last...)
	st = ap.Apply(t, nil, nil, all)
	rss3, cpu3 := procStats(t, pid)
	m["remove_all"] = map[string]any{"apply": st, "peers_per_s": float64(len(all)) / (st.Ms / 1000), "cpu_s": cpu3 - cpu2, "rss_kib_after": rss3}
	g.res.put(t, "test8 "+ap.Name(), m)
}

// --- test 9: kill mid-set -----------------------------------------------------------

// test9Kill writes half of a 20,000-peer set, kills the engine (SIGKILL; the
// driver runs as root), waits for the supervisor to start it again
// (Restart=on-failure, RestartSec=2) and records what the new engine holds.
// Then it restores the device and the desired peers (what the Agent's
// restore does, §6.3) and checks state = desired and that tunnel A works.
func (g *gate) test9Kill(t *testing.T) {
	g.cleanPeers(t, g.a.pub)
	pid, _, err := g.c.Server.enginePID()
	if err != nil {
		t.Fatal(err)
	}
	peers := bulk(t, 20000, 0)
	var b []byte
	for _, p := range peers {
		b = appendCreate(b, p)
	}
	conn, err := g.c.Server.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	half := len(b) / 2
	if _, err := conn.Write(append([]byte("set=1\n"), b[:half]...)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	killed := time.Now()
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill %d: %v (the driver must run as root)", pid, err)
	}
	_, werr := conn.Write(b[half:])
	_, rerr := conn.Read(make([]byte, 64))
	var newPID int
	waitFor(t, "the engine to be started again", 20*time.Second, func() bool {
		p, _, err := g.c.Server.enginePID()
		if err == nil && p != pid {
			newPID = p
			return true
		}
		return false
	})
	restarted := time.Since(killed).Seconds()
	st := mustGet(t, g.c.Server)
	g.res.put(t, "test9 kill -9 during a 20,000-peer set", map[string]any{
		"bytes_written_before_kill": half, "write_after_kill": errString(werr), "read_after_kill": errString(rerr),
		"new_engine_s_after_kill": restarted, "new_pid": newPID != pid,
		"peers_after_restart": len(st.Peers), "private_key_after_restart": st.HasPrivateKey, "listen_port_after_restart": st.ListenPort,
	})
	// Restore: the device, then A and the desired peers.
	configureDevice(t, g.c.Server, g.srv.priv, g.c.Port)
	s := time.Now()
	g.raw.Apply(t, append([]gatePeer{g.peerA}, peers...), nil, nil)
	g.res.put(t, "test9 restore after the restart", map[string]any{"peers": len(peers) + 1, "ms": msSince(s)})
	g.connect(t, g.c.ClientA, g.peerA)
	after := time.Now()
	waitFor(t, "echoes through tunnel A after the restore", 10*time.Second, func() bool { return g.pingA.lastEcho().After(after) })
	g.cleanPeers(t, g.a.pub)
}

func errString(err error) string {
	if err == nil {
		return "ok"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return err.Error()
}
