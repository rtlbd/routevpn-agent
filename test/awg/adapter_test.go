//go:build awg && awgadapter

package awggate

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/engine/awg"
)

// The gate through the Agent's adapter (Phase 1 contract, "Go API between
// A and C"): the same changes as the raw applier, made with awg.Engine's
// Apply, which batches, validates and reads back by itself. The harness
// still reads the result back on its own (verify), so a wrong Outcome
// cannot pass.

// directory is the desired set as the Agent's store would hold it.
type directory struct {
	mu    sync.Mutex
	peers map[string]engine.Peer
}

func (d *directory) Peer(id string) (engine.Peer, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.peers[id]
	return p, ok, nil
}

func (d *directory) Peers() (map[string]engine.Peer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return maps.Clone(d.peers), nil
}

type adapterApplier struct {
	startSignal
	e     *awg.Engine
	d     *directory
	u     uapi
	batch int
	gen   uint64
}

const gateEngineID = "gate"

// newAdapter builds an awg.Engine for the gate's engine. It fails the test
// when the adapter refuses the engine (socket checks, U1-U4).
func newAdapter(t testing.TB, c config, batch int) applier {
	t.Helper()
	num := func(k string) uint32 {
		n, err := strconv.ParseUint(os.Getenv(k), 10, 32)
		if err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		return uint32(n)
	}
	d := &directory{peers: map[string]engine.Peer{}}
	e, err := awg.New(awg.Options{
		Engines: []awg.EngineConfig{{
			ID: gateEngineID, Interface: strings.TrimSuffix(filepath.Base(c.Server.path), ".sock"),
			InboundID: 1, ListenPort: c.Port, IPv4: subnet,
		}},
		SocketDir: filepath.Dir(c.Server.path),
		EngineUID: num("AWG_GATE_ENGINE_UID"),
		UAPIGID:   num("AWG_GATE_UAPI_GID"),
		BatchSize: batch,
		Timeout:   2 * time.Minute,
		StateTTL:  time.Millisecond, // the raw applier changes the engine between calls
		Directory: d,
		Log:       slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
		Now:       time.Now,
	})
	if err != nil {
		t.Fatalf("awg.New: %v", err)
	}
	return &adapterApplier{e: e, d: d, u: c.Server, batch: batch}
}

func (a *adapterApplier) Name() string { return "adapter, batches of " + strconv.Itoa(a.batch) }

func (a *adapterApplier) Apply(t testing.TB, ensure []gatePeer, _ map[key]netip.Prefix, remove []gatePeer) applyStats {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	before := mustGet(t, a.u)
	a.started()
	start := time.Now()
	a.gen++
	want := make([]engine.Peer, 0, len(ensure))
	a.d.mu.Lock()
	for _, p := range ensure {
		ep := engine.Peer{ID: p.ID, PublicKey: append([]byte(nil), p.Key[:]...), AllowedIPs: []netip.Prefix{p.IP}, Generation: a.gen, Engine: gateEngineID}
		a.d.peers[p.ID] = ep // desired first, as the Agent's store
		want = append(want, ep)
	}
	ids := make([]string, 0, len(remove))
	for _, p := range remove {
		if _, ok := a.d.peers[p.ID]; !ok {
			a.d.peers[p.ID] = engine.Peer{ID: p.ID, PublicKey: append([]byte(nil), p.Key[:]...), AllowedIPs: []netip.Prefix{p.IP}, Generation: a.gen, Engine: gateEngineID}
		}
		ids = append(ids, p.ID)
	}
	a.d.mu.Unlock()
	v, err := a.e.Inspect(ctx)
	if err != nil {
		t.Fatalf("adapter Inspect: %v", err)
	}
	if v.Engines[gateEngineID] == nil {
		t.Fatalf("adapter Inspect: the gate's engine is not usable: %v", v.Problems)
	}
	out, err := a.e.Apply(ctx, v, want, ids)
	if err != nil {
		t.Fatalf("adapter Apply: %v", err)
	}
	if len(out.Failed) > 0 {
		n := 0
		for id, err := range out.Failed {
			if n++; n <= 3 {
				t.Errorf("adapter Apply: peer %s: %v", id, err)
			}
		}
		t.Fatalf("adapter Apply: %d peers failed", len(out.Failed))
	}
	for _, p := range want {
		if out.Applied[p.ID] != p.Generation {
			t.Fatalf("adapter Apply: peer %s not reported applied at generation %d", p.ID, p.Generation)
		}
	}
	a.d.mu.Lock()
	for _, id := range ids {
		delete(a.d.peers, id)
	}
	a.d.mu.Unlock()
	ms := msSince(start)
	rb := time.Now()
	after := mustGet(t, a.u)
	verify(t, after, ensure, remove)
	st := applyStats{Peers: len(ensure) + len(remove), Ms: ms, ReadBack: msSince(rb)}
	untouched(t, before, after, ensure, remove)
	return st
}
