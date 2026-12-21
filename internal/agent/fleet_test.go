package agent

// ADR-0048 Phase 3 (fleet nodes): the fleet_address.v1 capability (A1)
// and renewals that never touch the engine (A2).

import (
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

func awgEngine(id, iface, subnet string) config.AWGEngine {
	return config.AWGEngine{ID: id, Interface: iface, ListenPort: 41820, IPv4: netip.MustParsePrefix(subnet), MTU: 1420}
}

func TestFleetAddressCapability(t *testing.T) {
	fleet := awgEngine("default", "rvawg0", "10.200.0.0/16")
	for _, tc := range []struct {
		name    string
		backend string
		engines []config.AWGEngine
		node    string
		want    bool
	}{
		{"awg, one engine on the fleet range", config.BackendAWG, []config.AWGEngine{fleet}, syncNode, true},
		{"3x-ui", config.BackendXUI, []config.AWGEngine{fleet}, syncNode, false},
		{"awg, two engines", config.BackendAWG, []config.AWGEngine{awgEngine("a", "rvawg0", "10.200.0.0/17"), awgEngine("b", "rvawg1", "10.200.128.0/17")}, syncNode, false},
		{"awg, one engine on a /24 of the range", config.BackendAWG, []config.AWGEngine{awgEngine("default", "rvawg0", "10.200.0.0/24")}, syncNode, false},
		// The Core installs fleet peers and the probe peer on "default".
		{"awg, one engine on the fleet range not called default", config.BackendAWG, []config.AWGEngine{awgEngine("fleet", "rvawg0", "10.200.0.0/16")}, syncNode, false},
		{"awg, one engine on a /17 of the range", config.BackendAWG, []config.AWGEngine{awgEngine("default", "rvawg0", "10.200.0.0/17")}, syncNode, false},
		{"awg, one fleet engine with an IPv6 subnet", config.BackendAWG, []config.AWGEngine{func() config.AWGEngine {
			e := fleet
			e.IPv6 = netip.MustParsePrefix("fd12:3456:789a::/64")
			return e
		}()}, syncNode, false},
		{"awg, no engine loaded", config.BackendAWG, nil, syncNode, false},
		{"awg without revision sync (no node ID)", config.BackendAWG, []config.AWGEngine{fleet}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{EngineBackend: tc.backend, StateDir: t.TempDir(), HandshakeInterval: time.Hour,
				UsageInterval: time.Hour, DriftInterval: time.Hour}
			cfg.AWG.Engines = tc.engines
			o := Options{Config: cfg, Node: &identity.Node{NodeID: tc.node}, Identity: &identity.Identity{}, Store: newStore(t),
				Engine: newFakeEngine(), Sampler: sysinfo.NewAt(t.TempDir()), Log: discardLog(), Version: "t"}
			if tc.backend == config.BackendAWG {
				o.Local = newFakeLocal(engine.DefaultID)
			}
			a := New(o)
			caps := a.heartbeatRequest().GetCapabilities()
			if got := slices.Contains(caps, CapFleetAddress); got != tc.want {
				t.Fatalf("capabilities %v: fleet_address.v1 %v, want %v", caps, got, tc.want)
			}
			if tc.want && !slices.Contains(caps, CapPeerSync) {
				t.Fatalf("fleet_address.v1 without peersync.v1: %v", caps)
			}
		})
	}
}

// The capability does not follow the engine's state: an engine that is
// down (no view, an error) keeps it, so the Agent never makes it flap.
func TestFleetAddressCapabilityIsFixed(t *testing.T) {
	cfg := &config.Config{EngineBackend: config.BackendAWG, StateDir: t.TempDir(), HandshakeInterval: time.Hour,
		UsageInterval: time.Hour, DriftInterval: time.Hour}
	cfg.AWG.Engines = []config.AWGEngine{awgEngine("default", "rvawg0", "10.200.0.0/16")}
	a := New(Options{Config: cfg, Node: &identity.Node{NodeID: syncNode}, Identity: &identity.Identity{}, Store: newStore(t),
		Engine: newFakeEngine(), Local: newFakeLocal(engine.DefaultID), Sampler: sysinfo.NewAt(t.TempDir()), Log: discardLog(), Version: "t"})
	for _, set := range []func(){
		func() { a.setView(nil, nil) },
		func() { a.setView(nil, engine.ErrUnavailable) },
		func() { a.setView(&engine.View{Engines: map[string]*engine.Info{}}, nil) },
	} {
		set()
		if caps := a.heartbeatRequest().GetCapabilities(); !slices.Contains(caps, CapFleetAddress) {
			t.Fatalf("capability withdrawn with the engine's state: %v", caps)
		}
	}
}

// countingEngine counts every Engine call.
type countingEngine struct {
	Engine
	calls atomic.Int64
}

func (c *countingEngine) Inspect(ctx context.Context) (*engine.View, error) {
	c.calls.Add(1)
	return c.Engine.Inspect(ctx)
}

func (c *countingEngine) Ensure(ctx context.Context, v *engine.View, p engine.Peer) (bool, error) {
	c.calls.Add(1)
	return c.Engine.Ensure(ctx, v, p)
}

func (c *countingEngine) Remove(ctx context.Context, id string) (bool, error) {
	c.calls.Add(1)
	return c.Engine.Remove(ctx, id)
}

func (c *countingEngine) Reconcile(ctx context.Context, v *engine.View, d []engine.Peer) (*engine.Outcome, error) {
	c.calls.Add(1)
	return c.Engine.Reconcile(ctx, v, d)
}

func (c *countingEngine) Apply(ctx context.Context, v *engine.View, e []engine.Peer, r []string) (*engine.Outcome, error) {
	c.calls.Add(1)
	return c.Engine.Apply(ctx, v, e, r)
}

func (c *countingEngine) Clients(ctx context.Context) (map[string]*engine.Current, map[string]string, error) {
	c.calls.Add(1)
	return c.Engine.Clients(ctx)
}

func (c *countingEngine) Handshakes(ctx context.Context, v *engine.View) ([]engine.Handshake, map[int]engine.DeviceEvent, error) {
	c.calls.Add(1)
	return c.Engine.Handshakes(ctx, v)
}

func (c *countingEngine) SetEngine(ctx context.Context, e *engine.Info, private []byte, params map[string]string) error {
	c.calls.Add(1)
	return c.Engine.SetEngine(ctx, e, private, params)
}

func (c *countingEngine) PrivateKey(ctx context.Context, e *engine.Info) ([]byte, error) {
	c.calls.Add(1)
	return c.Engine.PrivateKey(ctx, e)
}

// woken reports (and takes) a pending wake of the apply loop.
func woken(f *awgFixture) bool {
	select {
	case <-f.a.proc.sync.wake:
		return true
	default:
		return false
	}
}

func notAfter(p *agentv1.Peer, t time.Time) *agentv1.Peer {
	p.NotAfter = timestamppb.New(t)
	return p
}

// A renewal (the same key and address at a higher generation, with a new
// not_after) makes no engine call at all: no Inspect, no Apply (so no
// removal and re-creation and no session reset), no usage flush (Clients)
// and no new usage epoch. It is reported ok at the new generation, and
// local expiry follows the new not_after.
func TestRenewalDoesNotTouchTheEngine(t *testing.T) {
	f := newAWG(t, nil, nil)
	newKeyEngine(f, f.st)
	ch := f.a.openSend(256)
	ctx := context.Background()
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{notAfter(syncPeer(peerA, 1, 1), t0.Add(time.Hour))})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f.a.syncRound(ctx)
	if r := result(applyResults(ch), peerA); r == nil || !r.GetOk() || r.GetGeneration() != 1 {
		t.Fatalf("first apply %v", r)
	}
	before, err := f.st.ObserveUsage(map[string][2]uint64{peerA: {100, 200}})
	if err != nil || len(before) != 1 {
		t.Fatalf("usage %v %v", before, err)
	}

	cnt := &countingEngine{Engine: f.eng}
	f.a.proc.eng, f.a.o.Engine = cnt, cnt
	wantAck(t, f.handle(delta("c2", 1, 2, []*agentv1.Peer{notAfter(syncPeer(peerA, 2, 1), t0.Add(48*time.Hour))})), agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	if !woken(f) {
		t.Fatal("the apply loop was not woken to report the renewal")
	}
	f.a.syncRound(ctx)
	if n := cnt.calls.Load(); n != 0 {
		t.Fatalf("a renewal made %d engine calls", n)
	}
	r := result(applyResults(ch), peerA)
	if r == nil || !r.GetOk() || r.GetGeneration() != 2 || r.GetOp() != agentv1.PeerApplyOp_PEER_APPLY_OP_UPSERT {
		t.Fatalf("renewal result %v", r)
	}
	if ap, _, err := f.st.PeerState(peerA); err != nil || ap == nil || ap.Generation != 2 {
		t.Fatalf("applied record %+v %v", ap, err)
	}
	st, err := f.a.proc.sync.statusMsg()
	if err != nil || st.GetPendingPeers() != 0 || st.GetFailedPeers() != 0 || st.GetDesiredCount() != 1 {
		t.Fatalf("status %v %v", st, err)
	}
	after, err := f.st.ObserveUsage(map[string][2]uint64{peerA: {150, 250}})
	if err != nil || len(after) != 1 || after[0].Epoch != before[0].Epoch || after[0].Seq != before[0].Seq+1 {
		t.Fatalf("usage epoch restarted: before %+v, after %+v (%v)", before, after, err)
	}

	// The old not_after passes in the Core's clock: nothing happens.
	f.a.mu.Lock()
	f.a.clockOffset = 2 * time.Hour
	f.a.mu.Unlock()
	f.a.syncRound(ctx)
	if n := cnt.calls.Load(); n != 0 || f.desired(t, peerA) == nil {
		t.Fatalf("expired at the old not_after (%d engine calls)", n)
	}
	// The new one passes: removed locally (now the engine is used).
	f.a.mu.Lock()
	f.a.clockOffset = 49 * time.Hour
	f.a.mu.Unlock()
	f.a.syncRound(ctx)
	if r := result(applyResults(ch), peerA); r == nil || !r.GetOk() || r.GetOp() != agentv1.PeerApplyOp_PEER_APPLY_OP_REMOVE || r.GetGeneration() != 2 {
		t.Fatalf("expiry at the new not_after %v", r)
	}
}

// The same higher generation with a new address is engine work: Apply
// runs (the control case for the test above).
func TestUpsertWithANewAddressTouchesTheEngine(t *testing.T) {
	f := newAWG(t, nil, nil)
	newKeyEngine(f, f.st)
	ctx := context.Background()
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{notAfter(syncPeer(peerA, 1, 1), t0.Add(time.Hour))})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f.a.syncRound(ctx)
	f.eng.reset()
	moved := notAfter(syncPeer(peerA, 2, 1), t0.Add(48*time.Hour))
	moved.AllowedIps = []string{"10.200.0.77/32"}
	wantAck(t, f.handle(delta("c2", 1, 2, []*agentv1.Peer{moved})), agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	f.a.syncRound(ctx)
	calls := applyCalls(f.eng)
	if len(calls) != 1 || len(calls[0].ensure) != 1 || calls[0].ensure[0].Generation != 2 {
		t.Fatalf("apply calls %+v", calls)
	}
}

// A renewal that arrives before the first generation was applied is
// applied through the engine like any upsert.
func TestRenewalOfAPendingPeerIsEngineWork(t *testing.T) {
	f := newAWG(t, nil, nil)
	newKeyEngine(f, f.st)
	ctx := context.Background()
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{notAfter(syncPeer(peerA, 1, 1), t0.Add(time.Hour))})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	wantAck(t, f.handle(delta("c2", 1, 2, []*agentv1.Peer{notAfter(syncPeer(peerA, 2, 1), t0.Add(48*time.Hour))})), agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	f.a.syncRound(ctx)
	calls := applyCalls(f.eng)
	if len(calls) != 1 || len(calls[0].ensure) != 1 || calls[0].ensure[0].Generation != 2 {
		t.Fatalf("apply calls %+v", calls)
	}
}
