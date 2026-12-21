package agent

// ADR-0048 Phase 3 (fleet nodes): what the Core's step 3C relies on from
// the Agent (its requirements R1 to R4; R5 is in fleet_test.go).

import (
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

// fleetAgent is an awg Agent with revision sync and the given engines.
func fleetAgent(t *testing.T, engines ...config.AWGEngine) *Agent {
	t.Helper()
	cfg := &config.Config{EngineBackend: config.BackendAWG, StateDir: t.TempDir(), HandshakeInterval: time.Hour,
		UsageInterval: time.Hour, DriftInterval: time.Hour}
	cfg.AWG.Engines = engines
	return New(Options{Config: cfg, Node: &identity.Node{NodeID: syncNode}, Identity: &identity.Identity{}, Store: newStore(t),
		Engine: newFakeEngine(), Local: newFakeLocal(engine.DefaultID), Sampler: sysinfo.NewAt(t.TempDir()), Log: discardLog(), Version: "t"})
}

// R1: the Core reads capabilities from heartbeats (RegisterNode carries
// only peers.v1), and applies its hysteresis to a capability that stops
// coming. fleet_address.v1 is in every heartbeat the loop sends: the first,
// the ones after a failed call, and the ones sent while the engine is
// down, unreadable or not read yet. A node that is not a fleet node never
// sends it.
func TestFleetAddressInEveryHeartbeat(t *testing.T) {
	fleet := awgEngine(engine.DefaultID, "rvawg0", "10.200.0.0/16")
	for _, tc := range []struct {
		name string
		eng  config.AWGEngine
		want bool
	}{
		{"fleet node", fleet, true},
		{"one /24 engine", awgEngine(engine.DefaultID, "rvawg0", "10.200.0.0/24"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fleetAgent(t, tc.eng)
			states := []func(){
				func() { a.setView(&engine.View{Engines: map[string]*engine.Info{}, XrayRunning: true}, nil) },
				func() { a.setView(nil, engine.ErrUnavailable) },
				func() { a.setView(nil, nil) },
			}
			calls := 0
			fc := &fakeClient{heartbeat: func(*agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
				calls++
				states[calls%len(states)]() // the engine's state changes between heartbeats
				if calls == 3 || calls == 4 {
					return nil, status.Error(codes.Unavailable, "the Core is away")
				}
				return &agentv1.HeartbeatResponse{HeartbeatInterval: durationpb.New(15 * time.Second)}, nil
			}}
			const rounds = 8
			s := &sleepRecorder{rounds: rounds}
			a.sleep = s.sleep
			a.heartbeatLoop(context.Background(), fakeConn(fc))
			if len(fc.hbReqs) != rounds {
				t.Fatalf("%d heartbeats sent, want %d", len(fc.hbReqs), rounds)
			}
			for i, req := range fc.hbReqs {
				caps := req.GetCapabilities()
				if got := slices.Contains(caps, CapFleetAddress); got != tc.want {
					t.Fatalf("heartbeat %d: capabilities %v, fleet_address.v1 %v, want %v", i+1, caps, got, tc.want)
				}
				if !slices.Contains(caps, CapPeerSync) {
					t.Fatalf("heartbeat %d without peersync.v1: %v", i+1, caps)
				}
			}
		})
	}
}

// R2, snapshot path (the delta path is TestRenewalDoesNotTouchTheEngine):
// a snapshot that names an applied peer with only a new generation and
// not_after stores the renewal without any engine call (no removal and
// re-creation), reports it ok at the new generation, and starts no local
// reconcile (the node already had a cursor).
func TestRenewalBySnapshotDoesNotTouchTheEngine(t *testing.T) {
	f := newAWG(t, nil, nil)
	k := newKeyEngine(f, f.st)
	ch := f.a.openSend(256)
	ctx := context.Background()
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{notAfter(syncPeer(peerA, 1, 1), t0.Add(time.Hour))})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f.a.syncRound(ctx)
	if r := result(applyResults(ch), peerA); r == nil || !r.GetOk() || r.GetGeneration() != 1 || !k.holds(1) {
		t.Fatalf("first apply %v", r)
	}

	cnt := &countingEngine{Engine: f.eng}
	f.a.proc.eng, f.a.o.Engine = cnt, cnt
	wantAck(t, f.handle(begin("s1", snapA, 2, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	wantAck(t, f.handle(chunk("s2", snapA, 0, 1, []*agentv1.Peer{notAfter(syncPeer(peerA, 2, 1), t0.Add(48*time.Hour))})),
		agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	wantAck(t, f.handle(end("s3", snapA, 2, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	if kicked(f) {
		t.Fatal("a snapshot onto a cursor asked for a local reconcile")
	}
	f.a.syncRound(ctx)
	if n := cnt.calls.Load(); n != 0 {
		t.Fatalf("a renewing snapshot made %d engine calls", n)
	}
	r := result(applyResults(ch), peerA)
	if r == nil || !r.GetOk() || r.GetGeneration() != 2 || r.GetOp() != agentv1.PeerApplyOp_PEER_APPLY_OP_UPSERT {
		t.Fatalf("renewal result %v", r)
	}
	if d := f.desired(t, peerA); d == nil || d.Generation != 2 || !d.NotAfter.Equal(t0.Add(48*time.Hour)) || !k.holds(1) {
		t.Fatalf("desired %+v", d)
	}
}

// R3: the Core sends a priority remove beyond the next delta as
// REMOVE_ONLY first. With the cursor at 3, the Core's log holds at
// revision 4 a renewal of peerA (applied) and a new peerD, and at
// revision 5 the removal of both. The REMOVE_ONLY is accepted at cursor 3
// (the cursor stays), peerA leaves the engine at once, and the tombstones
// fence the older upserts of the delta 3..4: peerD is never installed and
// peerA is not put back, renewal or not. The delta 4..5 repeats the
// removes; the cursor ends at 5 with neither peer desired or held.
func TestRemoveOnlyAheadOfDeltasForLowerRevisions(t *testing.T) {
	f := newAWG(t, nil, nil)
	k := newKeyEngine(f, f.st)
	k.serveClients(f)
	ch := f.a.openSend(512)
	ctx := context.Background()
	wantAck(t, f.handle(delta("c1", 0, 3, []*agentv1.Peer{notAfter(syncPeer(peerA, 1, 1), t0.Add(time.Hour)), syncPeer(peerB, 1, 2)})),
		agentv1.CommandStatus_COMMAND_STATUS_OK, 3)
	f.a.syncRound(ctx)
	if !k.holds(1) || !k.holds(2) {
		t.Fatal("the first delta was not applied")
	}
	drain(ch)

	removeOnly := func(id string) *agentv1.ConnectResponse {
		return syncCmd(id, &agentv1.PeerSync{Mode: agentv1.PeerSyncMode_PEER_SYNC_MODE_REMOVE_ONLY, Priority: 1,
			Remove: []*agentv1.PeerRemove{remove(peerA, 3), remove(peerD, 2)}})
	}
	wantAck(t, f.handle(removeOnly("r1")), agentv1.CommandStatus_COMMAND_STATUS_OK, 3)
	f.a.syncRound(ctx)
	if k.holds(1) {
		t.Fatal("REMOVE_ONLY ahead of the deltas did not remove peerA")
	}
	rs := applyResults(ch)
	for _, id := range []string{peerA, peerD} {
		gen := map[string]uint64{peerA: 3, peerD: 2}[id]
		if r := result(rs, id); r == nil || !r.GetOk() || r.GetOp() != agentv1.PeerApplyOp_PEER_APPLY_OP_REMOVE || r.GetGeneration() != gen {
			t.Fatalf("REMOVE_ONLY result for %s: %v", id, r)
		}
	}

	// The delta for the lower revision: a renewal of peerA and the upsert
	// of peerD, both at or below their tombstones.
	wantAck(t, f.handle(delta("c2", 3, 4, []*agentv1.Peer{notAfter(syncPeer(peerA, 2, 1), t0.Add(48*time.Hour)), syncPeer(peerD, 1, 4)})),
		agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	f.a.syncRound(ctx)
	wantAck(t, f.handle(delta("c3", 4, 5, nil, remove(peerA, 3), remove(peerD, 2))), agentv1.CommandStatus_COMMAND_STATUS_OK, 5)
	f.a.syncRound(ctx)
	// A replay of the REMOVE_ONLY (a new command ID) at the new cursor.
	wantAck(t, f.handle(removeOnly("r2")), agentv1.CommandStatus_COMMAND_STATUS_OK, 5)
	f.a.syncRound(ctx)

	if k.holds(1) || k.holds(4) || !k.holds(2) {
		t.Fatalf("engine holds peerA %v, peerD %v, peerB %v", k.holds(1), k.holds(4), k.holds(2))
	}
	for _, c := range applyCalls(f.eng) {
		for _, p := range c.ensure {
			if p.ID == peerA && p.Generation > 1 || p.ID == peerD {
				t.Fatalf("the engine was asked to install %s at generation %d", p.ID, p.Generation)
			}
		}
	}
	for _, r := range applyResults(ch) {
		if (r.GetPeerId() == peerA || r.GetPeerId() == peerD) && r.GetOp() == agentv1.PeerApplyOp_PEER_APPLY_OP_UPSERT {
			t.Fatalf("an upsert was reported for a removed peer: %v", r)
		}
	}
	if f.desired(t, peerA) != nil || f.desired(t, peerD) != nil {
		t.Fatal("a removed peer is desired again")
	}
	tombs, err := f.st.Tombstones()
	if err != nil || tombs[peerA].Generation != 3 || tombs[peerD].Generation != 2 {
		t.Fatalf("tombstones %+v, %v", tombs, err)
	}
	st, err := f.a.proc.sync.statusMsg()
	if err != nil || st.GetDurableRevision() != 5 || st.GetDesiredCount() != 1 || st.GetPendingPeers() != 0 || st.GetFailedPeers() != 0 {
		t.Fatalf("status %v, %v", st, err)
	}
}

// R4: after a node leaves revision sync (the first mailbox peer command,
// sent when the Core's switch is off or after an Agent without
// peersync.v1), a mailbox Reconcile removes every engine peer that is not
// in its desired set, the peers revision sync installed included (here a
// fleet peer, renewed by sync, with a not_after), and keeps the ones it
// names (the probe peer, peerB). Nothing from the older sync store brings
// them back afterwards: no apply round, no local reconcile, no local
// expiry.
func TestMailboxReconcileAfterLeavingRemovesSyncPeers(t *testing.T) {
	for _, tc := range []struct {
		name       string
		leaveFirst bool
	}{
		{"the Reconcile leaves", false},
		{"after an EnsurePeer left", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, k := syncedFixture(t) // peerA (key 1) and the probe peerB (key 2), cursor 5
			k.serveMailbox(f)
			before := newStoreID(t, f)
			ctx := context.Background()
			wantAck(t, f.handle(delta("d1", 5, 6, []*agentv1.Peer{notAfter(syncPeer(peerD, 1, 4), t0.Add(time.Hour))})),
				agentv1.CommandStatus_COMMAND_STATUS_OK, 6)
			f.a.syncRound(ctx)
			wantAck(t, f.handle(delta("d2", 6, 7, []*agentv1.Peer{notAfter(syncPeer(peerD, 2, 4), t0.Add(48*time.Hour))})),
				agentv1.CommandStatus_COMMAND_STATUS_OK, 7)
			f.a.syncRound(ctx)
			if !k.holds(1) || !k.holds(2) || !k.holds(4) {
				t.Fatal("the synced peers are not in the engine")
			}
			if tc.leaveFirst {
				if r := f.handle(ensureCmd("m0", syncPeer(peerE, 1, 5))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
					t.Fatalf("EnsurePeer %v", r)
				}
				wantLeft(t, f, before)
			}

			res := f.handle(reconcileCmd("m1", syncPeer(peerB, 1, 2), syncPeer(peerE, 1, 5)))
			if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || res.GetReconcile() == nil {
				t.Fatalf("Reconcile %v", res)
			}
			if !tc.leaveFirst {
				wantLeft(t, f, before)
			}
			check := func(when string) {
				t.Helper()
				if k.holds(1) || k.holds(4) || !k.holds(2) || !k.holds(5) {
					t.Fatalf("%s: engine holds peerA %v, fleet peerD %v, probe peerB %v, peerE %v",
						when, k.holds(1), k.holds(4), k.holds(2), k.holds(5))
				}
				all, _, err := f.st.AllDesired()
				if err != nil || len(all) != 2 || all[peerB].Generation != 1 || all[peerE].Generation != 1 {
					t.Fatalf("%s: desired set %v, %v", when, all, err)
				}
				applied, err := f.st.AllApplied()
				if err != nil || len(applied) != 2 || applied[peerB].Generation != 1 || applied[peerE].Generation != 1 {
					t.Fatalf("%s: applied records %v, %v", when, applied, err)
				}
			}
			check("after the Reconcile")
			if c, _, err := f.st.SyncCursor(syncNode); err != nil || c.DurableRevision != 0 {
				t.Fatalf("cursor %+v, %v", c, err)
			}

			f.clock.Advance(49*time.Hour + localReconcileEvery + localReconcileJitter)
			f.a.syncRound(ctx)
			f.a.localRound(ctx)
			f.a.proc.sync.kickReconcile()
			f.a.localRound(ctx)
			check("after the sync loop's rounds")
		})
	}
}
