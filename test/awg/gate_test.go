//go:build awg

// Package awggate is the Phase 1 hard-gate harness of the direct AmneziaWG
// engine (the Core's docs/roadmap/instant-connect-final-plan.md §15.2): it
// drives a real, pinned amneziawg-go over its UAPI socket, with real
// tunnels from real client engines, and measures what the plan asks to be
// measured. test/awg/run.sh (make test-awg) builds it with -tags awg and runs
// it in the engine's container; nothing here is meant to run on a host.
//
// The same binary is the helper of the other containers (AWG_GATE_ROLE):
// the clients' reflectors and beacons, and test 7's listener and prober.
//
// Every peer change is made twice over: by the raw text protocol from this
// harness (the engine's own behaviour, which is what the gate decides on),
// and, when the Agent's adapter is in the tree (tag awgadapter, set by
// run.sh when internal/engine/awg exists), through it.
package awggate

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// MaxPeers is the pinned engine's limit (device/constants.go:40).
const MaxPeers = 1 << 16

// Obfuscation parameters of the test engine (the values of the end-to-end
// test's inbound). jc > 0 so that test 10 sees whether junk is counted.
var params = []string{"jc=4", "jmin=40", "jmax=70", "s1=20", "s2=30", "h1=1000", "h2=2000", "h3=3000", "h4=4000"}

func TestMain(m *testing.M) {
	if role := os.Getenv("AWG_GATE_ROLE"); role != "" {
		os.Exit(runRole(role))
	}
	os.Exit(m.Run())
}

// config is what run.sh passes in.
type config struct {
	Server, ClientA, ClientB uapi   // sockets
	Endpoint                 string // the server's uplink address:port, for the clients
	Port                     int
	Batch                    int
	Scale                    int
	Results                  string
	Secrets                  string
}

func loadConfig(t *testing.T) config {
	t.Helper()
	get := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Skipf("%s is not set: run test/awg/run.sh (make test-awg)", k)
		}
		return v
	}
	num := func(k string, def int) int {
		v := os.Getenv(k)
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("%s=%q is not a positive number", k, v)
		}
		return n
	}
	to := 2 * time.Minute
	sent := &sentLog{path: os.Getenv("AWG_GATE_SENT")}
	c := config{
		Server:   uapi{path: get("AWG_GATE_SOCKET"), timeout: to, sent: sent},
		ClientA:  uapi{path: get("AWG_GATE_CLIENT_A_SOCKET"), timeout: to, sent: sent},
		ClientB:  uapi{path: get("AWG_GATE_CLIENT_B_SOCKET"), timeout: to, sent: sent},
		Endpoint: get("AWG_GATE_ENDPOINT"),
		Port:     num("AWG_GATE_PORT", 41820),
		Batch:    num("AWG_GATE_BATCH", 256),
		Scale:    num("AWG_GATE_SCALE", 10000),
		Results:  os.Getenv("AWG_GATE_RESULTS"),
		Secrets:  os.Getenv("AWG_GATE_SECRETS"),
	}
	if c.Batch > 1000 {
		t.Fatalf("AWG_GATE_BATCH=%d: the Agent's range is 1..1000", c.Batch)
	}
	if c.Scale < 1100 || c.Scale > MaxPeers {
		t.Fatalf("AWG_GATE_SCALE=%d: want 1100..%d", c.Scale, MaxPeers)
	}
	return c
}

// Addresses: the engine is 10.200.0.1/16 (Phase 1 fleet range), client A
// 10.200.0.2, client B 10.200.0.3.
var (
	serverIP = netip.MustParseAddr("10.200.0.1")
	clientA  = netip.MustParsePrefix("10.200.0.2/32")
	clientB  = netip.MustParsePrefix("10.200.0.3/32")
	subnet   = netip.MustParsePrefix("10.200.0.0/16")
)

// bulkIP is the address of bulk peer i in generation g (0 or 1). Up to
// 32,000 peers they lie inside the engine's /16 (10.200.1.0 and
// 10.200.128.0 onwards), as the Agent's placement check requires; beyond
// that (raw test 8 at 65,536) in 10.201/16 and 10.202/16, which the engine
// does not care about.
func bulkIP(i, g int) netip.Prefix {
	var base uint32
	switch {
	case i < 32000 && g == 0:
		base = 10<<24 | 200<<16 | 1<<8
	case i < 32000:
		base = 10<<24 | 200<<16 | 128<<8
	default:
		base = 10<<24 | uint32(201+g)<<16
		i -= 32000
	}
	v := base + uint32(i)
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), 32)
}

// keypair is a Curve25519 key pair.
type keypair struct{ priv, pub key }

func newKeypair(t testing.TB) keypair {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var kp keypair
	copy(kp.priv[:], k.Bytes())
	copy(kp.pub[:], k.PublicKey().Bytes())
	return kp
}

// randomKey is a public key nobody holds the private half of (bulk peers).
func randomKey(t testing.TB) key {
	t.Helper()
	var k key
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	return k
}

// secrets records every private key the harness sets, hex and base64, so
// that run.sh can check that no log holds one (test 7, logs).
type secretLog struct {
	mu   sync.Mutex
	path string
}

func (s *secretLog) add(t testing.TB, k key) {
	t.Helper()
	if s.path == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := fmt.Fprintf(f, "%s\n%s\n", k.hex(), base64.StdEncoding.EncodeToString(k[:])); err != nil {
		t.Fatal(err)
	}
}

// --- payloads ---------------------------------------------------------------

// gatePeer is a peer of the gate: its key and its one IPv4 /32.
type gatePeer struct {
	ID  string
	Key key
	IP  netip.Prefix
}

func appendCreate(b []byte, p gatePeer) []byte {
	b = append(b, "public_key="...)
	b = append(b, p.Key.hex()...)
	b = append(b, "\nreplace_allowed_ips=true\nallowed_ip="...)
	b = append(b, p.IP.String()...)
	return append(b, '\n')
}

// appendUpdate moves a live peer from old to its new address the way the
// contract's plan does: update_only, the new address before the old one is
// removed (no replace_allowed_ips: no window without a route), and the
// drift fixes.
func appendUpdate(b []byte, p gatePeer, old netip.Prefix) []byte {
	b = append(b, "public_key="...)
	b = append(b, p.Key.hex()...)
	b = append(b, "\nupdate_only=true\nallowed_ip="...)
	b = append(b, p.IP.String()...)
	b = append(b, "\nallowed_ip=-"...)
	b = append(b, old.String()...)
	b = append(b, "\npreshared_key="...)
	b = append(b, strings.Repeat("0", 64)...)
	return append(b, "\npersistent_keepalive_interval=0\n"...)
}

func appendRemove(b []byte, k key) []byte {
	b = append(b, "public_key="...)
	b = append(b, k.hex()...)
	return append(b, "\nremove=true\n"...)
}

// deviceSet is the engine's device configuration: the private key first
// and alone in its operation (U9), then port and parameters.
func configureDevice(t testing.TB, u uapi, priv key, port int) {
	t.Helper()
	mustSet(t, u, []byte("private_key="+priv.hex()+"\n"))
	lines := strings.Join(params, "\n") + "\n"
	if port > 0 {
		lines = "listen_port=" + strconv.Itoa(port) + "\n" + lines
	}
	mustSet(t, u, []byte(lines))
}

func mustSet(t testing.TB, u uapi, lines []byte) {
	t.Helper()
	r, err := u.set(lines)
	if err != nil {
		t.Fatalf("set on %s: %v", u.path, err)
	}
	if r.Errno != 0 {
		t.Fatalf("set on %s: errno=%d", u.path, r.Errno)
	}
}

func mustGet(t testing.TB, u uapi) *devState {
	t.Helper()
	st, err := u.get()
	if err != nil {
		t.Fatalf("get on %s: %v", u.path, err)
	}
	return st
}

// --- results ----------------------------------------------------------------

// results collects the measurements of a run; run.sh keeps the file.
type results struct {
	mu sync.Mutex
	M  map[string]any `json:"measurements"`
}

func (r *results) put(t testing.TB, name string, v any) {
	t.Helper()
	r.mu.Lock()
	r.M[name] = v
	r.mu.Unlock()
	b, _ := json.Marshal(v)
	t.Logf("MEASURED %s: %s", name, b)
}

func (r *results) save(path string) error {
	if path == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// u64 helpers for packets.
func putU64(b []byte, v uint64) { binary.BigEndian.PutUint64(b, v) }
func getU64(b []byte) uint64    { return binary.BigEndian.Uint64(b) }
