package awg

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

const (
	testUID = 990
	testGID = 991
)

// fakeSys stands in for the operating system: modes and owners are what
// the test says, connections are real (to the fake engines' sockets), and
// SO_PEERCRED reports the fake engine's PID (0 with foreignPIDs, as
// across PID namespaces) and the test's uid. Each start of a fake engine
// gives its socket a new inode and bind time, as a new bind does.
type fakeSys struct {
	mu          sync.Mutex
	dir         string
	dirSt       statInfo
	dirGone     bool
	foreignPIDs bool
	socks       map[string]*fakeSock // by path
}

type fakeSock struct {
	eng   *fakeEngine
	st    statInfo
	uid   uint32
	dials int
}

func (s *fakeSys) lstat(path string) (statInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if path == s.dir {
		if s.dirGone {
			return statInfo{}, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
		}
		return s.dirSt, nil
	}
	sk := s.socks[path]
	if sk == nil {
		return statInfo{}, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
	sk.eng.mu.Lock()
	running := sk.eng.running
	sk.eng.mu.Unlock()
	if !running {
		return statInfo{}, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
	st := sk.st
	pid := sk.eng.currentPID()
	st.ino, st.mtime = uint64(pid), int64(pid)*int64(time.Millisecond)
	return st, nil
}

func (s *fakeSys) dial(ctx context.Context, path string) (net.Conn, error) {
	s.mu.Lock()
	if sk := s.socks[path]; sk != nil {
		sk.dials++
	}
	s.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, "unix", path)
}

func (s *fakeSys) peerCred(c net.Conn) (int32, uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sk := s.socks[c.RemoteAddr().String()]
	if sk == nil {
		return 0, 0, fmt.Errorf("unknown socket %s", c.RemoteAddr())
	}
	if s.foreignPIDs {
		return 0, sk.uid, nil
	}
	return sk.eng.currentPID(), sk.uid, nil
}

func (s *fakeSys) setSock(f *fakeEngine, fn func(*fakeSock)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.socks[f.path])
}

// memDir is the Agent's desired peers.
type memDir struct {
	mu    sync.Mutex
	peers map[string]engine.Peer
	err   error
}

func (d *memDir) Peer(id string) (engine.Peer, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return engine.Peer{}, false, d.err
	}
	p, ok := d.peers[id]
	return p, ok, nil
}

func (d *memDir) Peers() (map[string]engine.Peer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	return maps.Clone(d.peers), nil
}

func (d *memDir) put(ps ...engine.Peer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range ps {
		d.peers[p.ID] = p
	}
}

func (d *memDir) del(ids ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, id := range ids {
		delete(d.peers, id)
	}
}

type harness struct {
	t    *testing.T
	sys  *fakeSys
	fake []*fakeEngine
	cfgs []EngineConfig
	dir  *memDir
	e    *Engine
	log  *bytes.Buffer
	proc string

	clock sync.Mutex
	now   time.Time
}

func (h *harness) tick(d time.Duration) {
	h.clock.Lock()
	h.now = h.now.Add(d)
	h.clock.Unlock()
}

func (h *harness) Now() time.Time {
	h.clock.Lock()
	defer h.clock.Unlock()
	return h.now
}

// serverKey is engine i's deterministic server private key.
func serverKey(i int) [32]byte {
	k := sha256.Sum256([]byte(fmt.Sprintf("server-%d", i)))
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

func pubOf(priv [32]byte) [32]byte {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		panic(err)
	}
	return [32]byte(k.PublicKey().Bytes())
}

// testParams are valid parameters as the Core sends them (canonical).
func testParams() map[string]string {
	return map[string]string{"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "50", "S2": "100",
		"H1": "100000-100100", "H2": "200000-200100", "H3": "300000", "H4": "400000"}
}

// configure puts the engine in the state SetEngine would leave it in.
func configure(f *fakeEngine, i int, port uint16) {
	f.with(func(d *fakeDev) {
		d.priv = serverKey(i)
		d.pub = pubOf(d.priv)
		d.port = port
		d.jc, d.jmin, d.jmax = 4, 40, 70
		d.s = [4]uint32{50, 100, 0, 0}
		d.h = [4]rng{{100000, 100100}, {200000, 200100}, {300000, 300000}, {400000, 400000}}
	})
}

func writeProc(t *testing.T, route, fib string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"route": route, "fib_trie": fib} {
		if err := os.WriteFile(filepath.Join(dir, "net", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const (
	procRoute = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	procFib = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n" +
		"     +-- 192.168.0.0/24 2 0 2\n        |-- 192.168.0.5\n           /32 host LOCAL\n"
)

type harnessOpt func(*Options)

// newHarness starts n keyed fake engines e0..e(n-1) on rvawg0.., ports
// 41000+i, subnets 10.200.i.0/24, and an Engine for them.
func newHarness(t *testing.T, n int, opts ...harnessOpt) *harness {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "awg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	h := &harness{t: t, dir: &memDir{peers: map[string]engine.Peer{}}, log: &bytes.Buffer{},
		now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	h.sys = &fakeSys{dir: sockDir, dirSt: statInfo{mode: sIFDIR | 0o2750, uid: testUID, gid: testGID}, socks: map[string]*fakeSock{}}
	for i := range n {
		iface := fmt.Sprintf("rvawg%d", i)
		f := newFakeEngine(t, sockDir, iface)
		configure(f, i, uint16(41000+i))
		h.fake = append(h.fake, f)
		h.sys.socks[f.path] = &fakeSock{eng: f, st: statInfo{mode: sIFSOCK | 0o660, uid: testUID, gid: testGID}, uid: testUID}
		h.cfgs = append(h.cfgs, EngineConfig{ID: fmt.Sprintf("e%d", i), Interface: iface, InboundID: i + 1,
			ListenPort: 41000 + i, IPv4: netip.MustParsePrefix(fmt.Sprintf("10.200.%d.0/24", i))})
	}
	h.proc = writeProc(t, procRoute, procFib)
	o := Options{Engines: h.cfgs, SocketDir: sockDir, EngineUID: testUID, UAPIGID: testGID, Directory: h.dir,
		Log: slog.New(slog.NewTextHandler(h.log, &slog.HandlerOptions{Level: slog.LevelDebug})), Now: h.Now,
		Timeout: 5 * time.Second}
	for _, f := range opts {
		f(&o)
	}
	h.cfgs = o.Engines
	h.e, err = newEngine(o, h.sys, h.proc)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) view() *engine.View {
	h.t.Helper()
	v, err := h.e.Inspect(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return v
}

// peerID is a canonical UUID for test peer n.
func peerID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", n) }

func peerKey(n int) [32]byte { return sha256.Sum256([]byte(fmt.Sprintf("peer-%d", n))) }

// mkPeer is test peer n on engine i with address 10.200.i.(n%250+2).
func mkPeer(n, i int) engine.Peer {
	k := peerKey(n)
	return engine.Peer{ID: peerID(n), PublicKey: k[:], Generation: 1, Engine: fmt.Sprintf("e%d", i),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("10.200.%d.%d/32", i, n%250+2))}}
}

// desire records peers in the Directory (the Agent does before applying).
func (h *harness) desire(ps ...engine.Peer) []engine.Peer {
	h.dir.put(ps...)
	return ps
}

func (h *harness) apply(ensure []engine.Peer, remove ...string) *engine.Outcome {
	h.t.Helper()
	out, err := h.e.Apply(context.Background(), h.view(), ensure, remove)
	if err != nil {
		h.t.Fatalf("Apply: %v", err)
	}
	return out
}

func (h *harness) holds(i int, p engine.Peer) bool {
	ips, ok := h.fake[i].peerIPs([32]byte(p.PublicKey))
	return ok && sameIPSet(ips, p.AllowedIPs)
}

func (h *harness) present(i int, key [32]byte) bool {
	_, ok := h.fake[i].peerIPs(key)
	return ok
}
