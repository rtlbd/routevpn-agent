//go:build awg

package awg

// Integration test against a real amneziawg-go (the pinned build) through
// its UAPI socket. Run by `make test-awg` in a container, or by hand:
//
//	AWG_TEST_SOCKET=/run/amneziawg/rvawg0.sock AWG_TEST_ENGINE_UID=990 \
//	  go test -tags awg -run Integration ./internal/engine/awg/
//
// The socket directory must be the engine user's, group the UAPI group,
// mode 2750, and the socket 0660, bound by the engine's launcher (never
// chmod it: the engine exits on an inotify IN_ATTRIB event). The engine's
// peers are wiped at the start and the end. Optional:
// AWG_TEST_PORT (default 51999; never 51820), AWG_TEST_SUBNET (default
// 10.200.0.0/24).

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

type realEngine struct {
	t    *testing.T
	sock string
	e    *Engine
	dir  *memDir
	cfg  EngineConfig
}

func newRealEngine(t *testing.T) *realEngine {
	t.Helper()
	sock := os.Getenv("AWG_TEST_SOCKET")
	if sock == "" {
		t.Skip("AWG_TEST_SOCKET is not set: no real engine to test against")
	}
	uid, err := strconv.ParseUint(os.Getenv("AWG_TEST_ENGINE_UID"), 10, 32)
	if err != nil {
		t.Fatalf("AWG_TEST_ENGINE_UID: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(filepath.Dir(sock), &st); err != nil {
		t.Fatal(err)
	}
	port := 51999
	if v := os.Getenv("AWG_TEST_PORT"); v != "" {
		if port, err = strconv.Atoi(v); err != nil {
			t.Fatal(err)
		}
	}
	if port == 51820 {
		t.Fatal("UDP 51820 belongs to the host's WireGuard: never used here")
	}
	subnet := netip.MustParsePrefix("10.200.0.0/24")
	if v := os.Getenv("AWG_TEST_SUBNET"); v != "" {
		subnet = netip.MustParsePrefix(v)
	}
	iface := strings.TrimSuffix(filepath.Base(sock), ".sock")
	r := &realEngine{t: t, sock: sock, dir: &memDir{peers: map[string]engine.Peer{}},
		cfg: EngineConfig{ID: "it", Interface: iface, InboundID: 1, ListenPort: port, IPv4: subnet}}
	r.e, err = New(Options{Engines: []EngineConfig{r.cfg}, SocketDir: filepath.Dir(sock), EngineUID: uint32(uid),
		UAPIGID: st.Gid, Directory: r.dir, Timeout: 20 * time.Second, StateTTL: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.e.Wipe(context.Background(), "it"); err != nil {
		t.Fatalf("wipe at start: %v", err)
	}
	t.Cleanup(func() { _ = r.e.Wipe(context.Background(), "it") })
	return r
}

// raw sends one operation to the engine as written and returns its reply.
func (r *realEngine) raw(op string) string {
	r.t.Helper()
	c, err := net.Dial("unix", r.sock)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, op); err != nil {
		r.t.Fatal(err)
	}
	var b strings.Builder
	br := bufio.NewReader(c)
	for !strings.HasSuffix(b.String(), "\n\n") {
		line, err := br.ReadString('\n')
		b.WriteString(line)
		if err != nil {
			break
		}
	}
	return b.String()
}

func (r *realEngine) peers() map[[32]byte]peerState {
	r.t.Helper()
	ec := r.e.byID["it"]
	st, _, err := r.e.fresh(context.Background(), ec)
	if err != nil {
		r.t.Fatal(err)
	}
	out := map[[32]byte]peerState{}
	for _, p := range st.peers {
		out[p.key] = p
	}
	return out
}

func nthAddr(p netip.Prefix, n int) netip.Addr {
	a := p.Addr()
	for range n {
		a = a.Next()
	}
	return a
}

func randKey(t *testing.T) [32]byte {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

func TestIntegrationEngine(t *testing.T) {
	r := newRealEngine(t)
	ctx := context.Background()
	info := r.e.Configured()[0]

	// Settings on the real engine, with every parameter kind.
	priv := randKey(t)
	hpk := randKey(t)
	params := testParams()
	params["S1"], params["S2"], params["S3"], params["S4"] = "20", "30", "15", "14"
	params["HeaderProtectionKey"] = base64.StdEncoding.EncodeToString(hpk[:])
	params["I1"] = "<b 0xf6ab3267fa><r 10>"
	params["I2"] = "<b 0x01><t>"
	params["RandomTrailers"] = "on"
	params["RekeyAfterTime"] = "100-110"
	params["ContentPaddingAddition"] = "1-8"
	canonical, err := engine.CheckParams(params)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.e.SetEngine(ctx, info, priv[:], canonical); err != nil {
		t.Fatalf("SetEngine: %v", err)
	}
	v, err := r.e.Inspect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e := v.Engines["it"]
	pub := pubOf(priv)
	if e == nil || !engine.Runs(e, pub[:], canonical) {
		t.Fatalf("view %+v (problems %q), want %v", e, v.Problems, canonical)
	}
	t.Logf("engine runs %d parameters", len(e.Params))

	// Proven here: an empty iN= clears the signature on the pinned build.
	delete(params, "I1")
	delete(params, "HeaderProtectionKey")
	delete(params, "RekeyAfterTime")
	canonical, _ = engine.CheckParams(params)
	if err := r.e.SetEngine(ctx, info, priv[:], canonical); err != nil {
		t.Fatalf("SetEngine removing I1: %v", err)
	}
	get := r.raw("get=1\n\n")
	if strings.Contains(get, "\ni1=") || strings.Contains(get, "header_protection_key=") || strings.Contains(get, "rekey_after_time=") {
		t.Fatal("i1 / header_protection_key / rekey_after_time not cleared")
	}
	t.Log("proven: i1= (empty) clears a signature; header_protection_key of zeros and rekey_after_time=0 clear theirs")

	got, err := r.e.PrivateKey(ctx, &engine.Info{ID: "it", PublicKey: pub[:]})
	if err != nil || string(got) != string(priv[:]) {
		t.Fatalf("PrivateKey: %v", err)
	}
	clear(got)

	v, _ = r.e.Inspect(ctx)
	// 50 peers in one Apply.
	var ps []engine.Peer
	for n := 1; n <= 50; n++ {
		p := mkPeer(n, 0)
		p.Engine = "it"
		p.AllowedIPs = []netip.Prefix{netip.PrefixFrom(nthAddr(r.cfg.IPv4, n+1), 32)}
		ps = append(ps, p)
	}
	r.dir.put(ps...)
	out, err := r.e.Apply(ctx, v, ps, nil)
	if err != nil || len(out.Applied) != 50 || len(out.Failed) != 0 {
		t.Fatalf("Apply: %v %+v", err, out.Failed)
	}
	// Update one peer's address (update_only, add before remove).
	upd := ps[0]
	upd.AllowedIPs = []netip.Prefix{netip.PrefixFrom(nthAddr(r.cfg.IPv4, 200), 32)}
	upd.Generation = 2
	r.dir.put(upd)
	out, err = r.e.Apply(ctx, v, []engine.Peer{upd}, []string{ps[1].ID})
	if err != nil || out.Updated != 1 || len(out.RemovedIDs) != 1 {
		t.Fatalf("update: %v %+v", err, out)
	}
	cur := r.peers()
	if p := cur[[32]byte(upd.PublicKey)]; !sameIPSet(p.ips, upd.AllowedIPs) {
		t.Fatalf("updated peer holds %v", p.ips)
	}
	if _, ok := cur[[32]byte(ps[1].PublicKey)]; ok {
		t.Fatal("removed peer still held")
	}

	// Facts of the real engine the adapter relies on.
	foreign := randKey(t)
	held := ps[2]
	reply := r.raw("set=1\npublic_key=" + hexKey(foreign) + "\nallowed_ip=" + held.AllowedIPs[0].String() + "\n\n")
	cur = r.peers()
	if !strings.HasPrefix(reply, "errno=0") || len(cur[[32]byte(held.PublicKey)].ips) != 0 || len(cur[foreign].ips) != 1 {
		t.Fatalf("expected the address to move: %q %v", reply, cur[[32]byte(held.PublicKey)].ips)
	}
	t.Log("proven: re-inserting another peer's allowed IP moves it silently")
	reply = r.raw("set=1\npublic_key=" + hexKey(pub) + "\nallowed_ip=" + nthAddr(r.cfg.IPv4, 250).String() + "/32\n\n")
	if _, ok := r.peers()[pub]; ok || !strings.HasPrefix(reply, "errno=0") {
		t.Fatal("the engine's own key became a peer")
	}
	t.Log("proven: the engine's own public key is a dummy peer")
	k1, k2 := randKey(t), randKey(t)
	reply = r.raw("set=1\npublic_key=" + hexKey(k1) + "\nallowed_ip=" + nthAddr(r.cfg.IPv4, 251).String() + "/32\nallowed_ip=bogus\npublic_key=" + hexKey(k2) + "\n\n")
	cur = r.peers()
	if !strings.HasPrefix(reply, "errno=-22") {
		t.Fatalf("reply %q", reply)
	}
	if _, ok := cur[k1]; !ok {
		t.Fatal("lines before the error were rolled back")
	}
	if _, ok := cur[k2]; ok {
		t.Fatal("lines after the error were applied")
	}
	t.Log("proven: set applies line by line, no rollback, stops at the first error")

	// The adapter refuses what the engine would get wrong: the address
	// held by the foreign key is not taken.
	fix := held
	fix.Generation = 2
	out, err = r.e.Apply(ctx, v, []engine.Peer{fix}, nil)
	if err != nil || out.Failed[fix.ID] == nil {
		t.Fatalf("stolen address: %v %+v", err, out)
	}

	// Reconcile removes foreign keys and restores the desired set.
	desired := append([]engine.Peer{upd}, ps[2:]...)
	out, err = r.e.Reconcile(ctx, v, desired)
	if err != nil || len(out.Failed) != 0 || len(out.Applied) != len(desired) {
		t.Fatalf("Reconcile: %v %+v", err, out.Failed)
	}
	cur = r.peers()
	if len(cur) != len(desired) {
		t.Fatalf("engine holds %d peers, want %d", len(cur), len(desired))
	}
	for _, p := range desired {
		if c, ok := cur[[32]byte(p.PublicKey)]; !ok || !sameIPSet(c.ips, p.AllowedIPs) || c.hasPSK || c.keepalive {
			t.Fatalf("peer %s: %+v", p.ID, c)
		}
	}
	managed, _, err := r.e.Clients(ctx)
	if err != nil || len(managed) != len(desired) {
		t.Fatalf("Clients: %v %d", err, len(managed))
	}

	// The engine prints an endpoint as ip:port, and the adapter keeps the
	// address (F22). A peer without one has none.
	for in, want := range map[string]string{"192.0.2.77:5000": "192.0.2.77", "[2001:db8::7]:5000": "2001:db8::7"} {
		reply = r.raw("set=1\npublic_key=" + hexKey([32]byte(desired[0].PublicKey)) + "\nupdate_only=true\nendpoint=" + in + "\n\n")
		cur = r.peers()
		ep := cur[[32]byte(desired[0].PublicKey)].endpoint
		if !strings.HasPrefix(reply, "errno=0") || ep == nil || ep.Reveal() != want || cur[[32]byte(desired[1].PublicKey)].endpoint != nil {
			t.Fatalf("endpoint %s: %q", in, reply)
		}
	}
	t.Log("proven: get prints a known endpoint as ip:port")

	// Wipe: replace_peers, read back empty.
	if err := r.e.Wipe(ctx, "it"); err != nil {
		t.Fatal(err)
	}
	if n := len(r.peers()); n != 0 {
		t.Fatalf("%d peers after Wipe", n)
	}
	fmt.Fprintln(os.Stderr, "awg integration: done")
}
