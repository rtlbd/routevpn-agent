package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/gateway"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
	"github.com/rtlbd/routevpn-agent/internal/store"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

// fakeLocal implements LocalEngine.
type fakeLocal struct {
	mu      sync.Mutex
	engines []*engine.Info
	inst    map[string]string
	instErr map[string]error
	wiped   []string
	wipeErr error
	// onWipe runs inside Wipe (to observe the store at that moment).
	onWipe func(id string)
}

func newFakeLocal(ids ...string) *fakeLocal {
	l := &fakeLocal{inst: map[string]string{}, instErr: map[string]error{}}
	for i, id := range ids {
		l.engines = append(l.engines, &engine.Info{ID: id, InboundID: i + 1, Tag: fmt.Sprintf("rvawg%d", i), ListenPort: 51900 + i,
			IPv4: netip.MustParsePrefix(fmt.Sprintf("10.200.%d.0/24", i))})
		l.inst[id] = "pid-1"
	}
	return l
}

func (l *fakeLocal) InstanceID(_ context.Context, id string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.instErr[id]; err != nil {
		return "", err
	}
	return l.inst[id], nil
}

func (l *fakeLocal) Configured() []*engine.Info {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*engine.Info, len(l.engines))
	for i, e := range l.engines {
		c := *e
		out[i] = &c
	}
	return out
}

func (l *fakeLocal) Wipe(_ context.Context, id string) error {
	l.mu.Lock()
	l.wiped = append(l.wiped, id)
	fn, err := l.onWipe, l.wipeErr
	l.mu.Unlock()
	if fn != nil {
		fn(id)
	}
	return err
}

func (l *fakeLocal) set(id, inst string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inst[id], l.instErr[id] = inst, err
}

func (l *fakeLocal) wipes() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.wiped...)
}

// awgView is a healthy awg view of the engines of l, each running key(0x55).
func awgView(l *fakeLocal) *engine.View {
	v := &engine.View{Engines: map[string]*engine.Info{}, XrayRunning: true, XrayUptime: 10}
	for _, e := range l.Configured() {
		e.PublicKey, e.Params = key(0x55), coreParams()
		v.Engines[e.ID] = e
	}
	return v
}

type awgFixture struct {
	a     *Agent
	eng   *fakeEngine
	loc   *fakeLocal
	st    *store.Store
	clock *fakeClock
	seal  *sealing.Key
	logs  *logBuffer
}

// newAWG builds an awg Agent; sleep advances the fake clock and never
// really waits; jitter is always the maximum.
func newAWG(t *testing.T, st *store.Store, seal *sealing.Key, ids ...string) *awgFixture {
	t.Helper()
	if len(ids) == 0 {
		ids = []string{engine.DefaultID}
	}
	if st == nil {
		st = newStore(t)
	}
	if seal == nil {
		seal = testSealing(t)
	}
	f := &awgFixture{eng: newFakeEngine(), loc: newFakeLocal(ids...), st: st, clock: newClock(), seal: seal, logs: &logBuffer{}}
	f.eng.setInspect(func() (*engine.View, error) { return awgView(f.loc), nil })
	cfg := &config.Config{EngineBackend: config.BackendAWG, StateDir: t.TempDir(), HandshakeInterval: time.Hour,
		UsageInterval: time.Hour, DriftInterval: time.Hour}
	f.a = New(Options{Config: cfg, Node: &identity.Node{NodeID: "node-1"}, Identity: &identity.Identity{}, Store: st,
		Engine: f.eng, Local: f.loc, Sealing: seal, Sampler: sysinfo.NewAt(t.TempDir()), Log: newLog(f.logs), Version: "t", Now: f.clock.Now})
	f.a.sleep = func(ctx context.Context, d time.Duration) bool {
		f.clock.Advance(d)
		return ctx.Err() == nil
	}
	f.a.proc.jitter = func(d time.Duration) time.Duration { return d }
	// A full peer_apply bucket (a running Agent's): tests that are about
	// the bucket set it themselves.
	f.a.proc.sync.pace = pacer{tokens: applyBurst, last: f.clock.Now()}
	return f
}

func (f *awgFixture) handle(cmd *agentv1.ConnectResponse) *agentv1.CommandResult {
	return f.a.proc.handle(context.Background(), cmd)
}

func (f *awgFixture) desired(t *testing.T, id string) *store.Desired {
	t.Helper()
	d, err := f.st.Desired(id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (f *awgFixture) putDesired(t *testing.T, p *agentv1.Peer) {
	t.Helper()
	peer, err := engine.ParsePeer(p.GetPeerId(), p.GetPublicKey(), p.GetAllowedIps(), p.GetGeneration(), p.GetEngineId())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.PutDesired(peer.ID, desiredRecord(peer, t0)); err != nil {
		t.Fatal(err)
	}
}

func applyCalls(f *fakeEngine) []applyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]applyCall(nil), f.applies...)
}

func reconcileCalls(f *fakeEngine) [][]engine.Peer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]engine.Peer(nil), f.reconciled...)
}

func peerIDs(ps []engine.Peer) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.ID
	}
	return out
}

func TestAWGModeOnlyWithBackend(t *testing.T) {
	x := newTestAgent(t, agentOpts{})
	if x.awg || x.proc.awg {
		t.Fatal("awg mode without ENGINE_BACKEND=awg")
	}
	f := newAWG(t, nil, nil)
	if !f.a.awg || !f.a.proc.awg || f.a.proc.local == nil {
		t.Fatal("awg mode not set")
	}
}

// --- write order and fencing ---------------------------------------------------

func TestAWGEnsureWritesDesiredBeforeEngine(t *testing.T) {
	f := newAWG(t, nil, nil)
	var seen *store.Desired
	f.eng.ensure = func(p engine.Peer) (bool, error) {
		seen = f.desired(t, p.ID)
		if a, _, _ := f.st.PeerState(p.ID); a != nil {
			t.Error("applied recorded before the engine change")
		}
		return true, nil
	}
	res := f.handle(ensureCmd("c1", pbPeer(peerA, 3, "")))
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || res.GetEnsurePeer().GetAppliedGeneration() != 3 {
		t.Fatalf("result %v", res)
	}
	if seen == nil || seen.Generation != 3 || !bytes.Equal(seen.PublicKey, key(4)) || seen.EngineID != engine.DefaultID ||
		!slices.Equal(seen.AllowedIPs, []string{"10.8.0.10/32"}) {
		t.Fatalf("desired at Ensure = %+v", seen)
	}
	if a, _, _ := f.st.PeerState(peerA); a == nil || a.Generation != 3 {
		t.Fatalf("applied = %+v", a)
	}
}

func TestAWGEnsureFailureKeepsDesiredAndRetries(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.eng.ensure = func(engine.Peer) (bool, error) { return false, fmt.Errorf("%w: engine down", engine.ErrUnavailable) }
	res := f.handle(ensureCmd("c1", pbPeer(peerA, 2, "")))
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		t.Fatalf("result %v", res)
	}
	if d := f.desired(t, peerA); d == nil || d.Generation != 2 {
		t.Fatalf("desired = %+v", d)
	}
	if a, _, _ := f.st.PeerState(peerA); a != nil {
		t.Fatalf("applied after a failure: %+v", a)
	}
	if r := f.a.proc.retry[peerA]; r == nil || r.attempts != 1 || !r.due.Equal(t0.Add(time.Second)) {
		t.Fatalf("retry = %+v", r)
	}
}

func TestAWGEnsureFencedByDesiredAndTombstone(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, pbPeer(peerA, 5, ""))
	if err := f.st.SetApplied(peerA, store.Applied{Generation: 4, Engine: engine.DefaultID, At: t0}); err != nil {
		t.Fatal(err)
	}
	res := f.handle(ensureCmd("c1", pbPeer(peerA, 4, "")))
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || res.GetEnsurePeer().GetAppliedGeneration() != 4 {
		t.Fatalf("older than desired: %v", res)
	}
	if len(f.eng.ensureCalls()) != 0 || f.desired(t, peerA).Generation != 5 {
		t.Fatal("a fenced EnsurePeer changed something")
	}
	if err := f.st.Revoke(peerB, 7, t0); err != nil {
		t.Fatal(err)
	}
	res = f.handle(ensureCmd("c2", pbPeer(peerB, 7, "")))
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || len(f.eng.ensureCalls()) != 0 || f.desired(t, peerB) != nil {
		t.Fatalf("tombstoned: %v", res)
	}
	// The desired generation again (the Core's retry) is applied.
	res = f.handle(ensureCmd("c3", pbPeer(peerA, 5, "")))
	if res.GetEnsurePeer().GetAppliedGeneration() != 5 || len(f.eng.ensureCalls()) != 1 {
		t.Fatalf("retry of the desired generation: %v", res)
	}
}

func TestAWGEnsureNewKeyRemovesTheOldOneFirst(t *testing.T) {
	f := newAWG(t, nil, nil)
	old := pbPeer(peerA, 1, "")
	f.putDesired(t, old)
	var order []string
	f.eng.remove = func(id string) (bool, error) {
		if d := f.desired(t, id); d == nil || !bytes.Equal(d.PublicKey, old.GetPublicKey()) {
			t.Error("Remove ran without the old record in the directory")
		}
		order = append(order, "remove")
		return true, nil
	}
	f.eng.ensure = func(engine.Peer) (bool, error) { order = append(order, "ensure"); return true, nil }
	next := pbPeer(peerA, 2, "") // a new key (key(3))
	if res := f.handle(ensureCmd("c1", next)); res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatal(res)
	}
	if !slices.Equal(order, []string{"remove", "ensure"}) {
		t.Fatalf("order = %v", order)
	}
	// Same key: no removal.
	order = nil
	if res := f.handle(ensureCmd("c2", pbPeer(peerA, 2, ""))); res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatal(res)
	}
	if !slices.Equal(order, []string{"ensure"}) {
		t.Fatalf("order = %v", order)
	}
}

func TestAWGRevokeOrderAndFence(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, pbPeer(peerA, 5, ""))
	if err := f.st.SetApplied(peerA, store.Applied{Generation: 5, Engine: engine.DefaultID, At: t0}); err != nil {
		t.Fatal(err)
	}
	// An older revocation never deletes the newer peer.
	res := f.handle(revokeCmd("r1", peerA, 4))
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || res.GetRevokePeer().GetRemoved() {
		t.Fatalf("older revoke: %v", res)
	}
	if len(f.eng.removeCalls()) != 0 || f.desired(t, peerA) == nil {
		t.Fatal("an older RevokePeer changed something")
	}
	if _, tb, _ := f.st.PeerState(peerA); tb != nil {
		t.Fatal("tombstone raised by a fenced revoke")
	}
	// A failed removal keeps the desired record.
	f.eng.remove = func(string) (bool, error) { return false, fmt.Errorf("%w: down", engine.ErrUnavailable) }
	if res := f.handle(revokeCmd("r2", peerA, 5)); res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		t.Fatalf("failed revoke: %v", res)
	}
	if f.desired(t, peerA) == nil {
		t.Fatal("desired deleted after a failed removal")
	}
	// Remove sees the record; afterwards desired and applied are gone and
	// the tombstone is raised.
	f.eng.remove = func(id string) (bool, error) {
		if f.desired(t, id) == nil {
			t.Error("desired deleted before the engine removal")
		}
		return true, nil
	}
	res = f.handle(revokeCmd("r3", peerA, 6))
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || !res.GetRevokePeer().GetRemoved() {
		t.Fatalf("revoke: %v", res)
	}
	a, tb, _ := f.st.PeerState(peerA)
	if a != nil || tb == nil || tb.Generation != 6 || f.desired(t, peerA) != nil {
		t.Fatalf("after revoke: applied %+v tomb %+v", a, tb)
	}
}

func TestXUIRevokeUnfenced(t *testing.T) {
	// Decision 5: the 3x-ui engine keeps today's behaviour.
	f := newProc(t)
	if err := f.st.SetApplied(peerA, store.Applied{Generation: 5, Engine: engine.DefaultID, At: t0}); err != nil {
		t.Fatal(err)
	}
	if res := f.handle(revokeCmd("r1", peerA, 4)); !res.GetRevokePeer().GetRemoved() || len(f.eng.removeCalls()) != 1 {
		t.Fatalf("xui revoke = %v", res)
	}
}

func TestAWGReconcileWritesTheSetFirst(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, pbPeer(peerC, 1, "")) // not in the snapshot: dropped
	if err := f.st.Revoke(peerB, 3, t0); err != nil {
		t.Fatal(err)
	}
	f.eng.reconcile = func(desired []engine.Peer) (*engine.Outcome, error) {
		all, _, _ := f.st.AllDesired()
		if !slices.Equal(sortedKeys(all), []string{peerA, peerD}) {
			t.Errorf("desired at Reconcile = %v", sortedKeys(all))
		}
		if ok, _ := f.st.DesiredComplete(); !ok {
			t.Error("not marked complete")
		}
		return &engine.Outcome{Applied: map[string]uint64{peerA: 1}, Failed: map[string]error{peerD: errors.New("x")}, Recreated: []string{peerA}}, nil
	}
	res := f.handle(reconcileCmd("k1", pbPeer(peerA, 1, ""), pbPeer(peerB, 3, ""), pbPeer(peerD, 2, "")))
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || len(res.GetReconcile().GetApplied()) != 1 {
		t.Fatalf("result %v", res)
	}
	if got := peerIDs(reconcileCalls(f.eng)[0]); !slices.Equal(got, []string{peerA, peerD}) {
		t.Fatalf("reconciled %v", got)
	}
	if _, ok := f.a.proc.retry[peerD]; !ok || len(f.a.proc.retry) != 1 {
		t.Fatalf("retry = %v", f.a.proc.retry)
	}
}

func TestAWGBatchFencesAndOrder(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, pbPeer(peerA, 5, ""))
	f.putDesired(t, pbPeer(peerC, 1, ""))
	f.eng.apply = func(ensure []engine.Peer, remove []string) (*engine.Outcome, error) {
		for _, p := range ensure {
			if d := f.desired(t, p.ID); d == nil || d.Generation != p.Generation {
				t.Errorf("desired of %s not written before Apply", p.ID)
			}
		}
		return &engine.Outcome{Applied: map[string]uint64{peerB: 1}, Failed: map[string]error{peerC: fmt.Errorf("%w: still there", engine.ErrUnavailable)},
			RemovedIDs: nil}, nil
	}
	res := f.a.proc.handleBatch(context.Background(), []*agentv1.ConnectResponse{
		revokeCmd("r1", peerA, 4),             // older than desired: fenced
		ensureCmd("e1", pbPeer(peerB, 1, "")), // applied
		revokeCmd("r2", peerC, 1),             // the engine still holds it: failed
	})
	if res[0].GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || res[0].GetRevokePeer().GetRemoved() {
		t.Errorf("fenced revoke: %v", res[0])
	}
	if res[1].GetEnsurePeer().GetAppliedGeneration() != 1 {
		t.Errorf("ensure: %v", res[1])
	}
	if res[2].GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE || f.desired(t, peerC) == nil {
		t.Errorf("failed revoke: %v", res[2])
	}
	calls := applyCalls(f.eng)
	if len(calls) != 1 || !slices.Equal(calls[0].remove, []string{peerC}) || !slices.Equal(peerIDs(calls[0].ensure), []string{peerB}) {
		t.Fatalf("apply calls %+v", calls)
	}
	if f.desired(t, peerA) == nil {
		t.Fatal("fenced revoke deleted the desired peer")
	}
}

func TestAWGDrainWithoutWindow(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.a.o.Config.BatchWindow = 0
	cmds := make(chan *agentv1.ConnectResponse, 8)
	cmds <- ensureCmd("2", pbPeer(peerB, 1, ""))
	cmds <- revokeCmd("3", peerC, 1)
	cmds <- ensureCmd("4", pbPeer(peerB, 2, "")) // the same peer again: ends the batch
	batch, next := f.a.gather(context.Background(), ensureCmd("1", pbPeer(peerA, 1, "")), cmds)
	if len(batch) != 3 || next.GetCommandId() != "4" {
		t.Fatalf("batch %d next %v", len(batch), next)
	}
	batch, next = f.a.gather(context.Background(), next, cmds)
	if len(batch) != 1 || next != nil {
		t.Fatalf("empty queue: batch %d next %v", len(batch), next)
	}
	// 3x-ui with BATCH_WINDOW=0 keeps applying one at a time.
	x := newTestAgent(t, agentOpts{cfg: &config.Config{BatchWindow: 0}})
	cmds <- ensureCmd("6", pbPeer(peerB, 1, ""))
	batch, next = x.gather(context.Background(), ensureCmd("5", pbPeer(peerA, 1, "")), cmds)
	if len(batch) != 1 || next != nil || len(cmds) != 1 {
		t.Fatalf("xui: batch %d next %v queued %d", len(batch), next, len(cmds))
	}
}

// --- startup restore -----------------------------------------------------------

func TestAWGStartFreshStoreWipesAndGeneratesAKey(t *testing.T) {
	f := newAWG(t, nil, nil)
	// A fresh engine has no key: it is not usable in the view.
	f.eng.setInspect(func() (*engine.View, error) { return &engine.View{Engines: map[string]*engine.Info{}}, nil })
	f.loc.onWipe = func(string) {
		if calls := f.eng.setEngineCalls(); len(calls) != 1 {
			t.Error("wiped before the key was set")
		}
	}
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.loc.wipes(); !slices.Equal(got, []string{engine.DefaultID}) {
		t.Fatalf("wipes %v", got)
	}
	calls := f.eng.setEngineCalls()
	if len(calls) != 1 || calls[0].engine != engine.DefaultID {
		t.Fatalf("SetEngine calls %+v", calls)
	}
	if calls[0].private[0]&7 != 0 || calls[0].private[31]&0xc0 != 0x40 {
		t.Error("the generated key is not clamped")
	}
	if _, err := engine.CheckParams(calls[0].params); err != nil {
		t.Errorf("generated params: %v", err)
	}
	rec, err := f.st.EngineSettings(engine.DefaultID)
	if err != nil || rec == nil || rec.Generation != 0 {
		t.Fatalf("record %+v %v", rec, err)
	}
	private, err := f.seal.Open(rec.SealedKey, "node-1", engine.DefaultID)
	if err != nil || !bytes.Equal(private, calls[0].private) || !maps.Equal(rec.Params, calls[0].params) {
		t.Fatalf("stored key does not open to the applied one: %v", err)
	}
	// The key is generated once: a restart with the record applies it.
	g := newAWG(t, f.st, f.seal)
	g.eng.setInspect(func() (*engine.View, error) { return &engine.View{Engines: map[string]*engine.Info{}}, nil })
	if err := g.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	again := g.eng.setEngineCalls()
	if len(again) != 1 || !bytes.Equal(again[0].private, calls[0].private) {
		t.Fatal("a second key was generated")
	}
	if logs := f.logs.String() + g.logs.String(); bytes.Contains([]byte(logs), []byte(engine.KeyString(calls[0].private))) {
		t.Fatal("the engine key was logged")
	}
}

func TestAWGStartAppliesIncompleteDesiredWithoutRemoving(t *testing.T) {
	f := newAWG(t, nil, nil, "a", "b")
	f.putDesired(t, pbPeer(peerA, 2, "a"))
	f.putDesired(t, pbPeer(peerB, 1, "b"))
	f.putDesired(t, pbPeer(peerC, 1, "a"))
	if err := f.st.Revoke(peerC, 1, t0); err != nil { // tombstoned: never restored
		t.Fatal(err)
	}
	f.eng.apply = func(ensure []engine.Peer, _ []string) (*engine.Outcome, error) {
		return &engine.Outcome{Applied: map[string]uint64{peerA: 2}, Recreated: []string{peerA},
			Failed: map[string]error{peerB: fmt.Errorf("%w: x", engine.ErrUnavailable)}}, nil
	}
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.loc.wipes()) != 0 || len(reconcileCalls(f.eng)) != 0 {
		t.Fatal("an incomplete desired set wiped or reconciled the engine")
	}
	calls := applyCalls(f.eng)
	if len(calls) != 1 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA, peerB}) || len(calls[0].remove) != 0 {
		t.Fatalf("apply %+v", calls)
	}
	if a, _, _ := f.st.PeerState(peerA); a == nil || a.Generation != 2 || a.Engine != "a" {
		t.Fatalf("applied %+v", a)
	}
	if u := usageOf(t, f.st, peerA); u != 1 {
		t.Fatalf("usage epoch %d", u)
	}
	if _, ok := f.a.proc.retry[peerB]; !ok {
		t.Fatal("failed peer not retried")
	}
}

// usageOf returns a peer's usage epoch (0 when none).
func usageOf(t *testing.T, st *store.Store, id string) uint64 {
	t.Helper()
	s, err := st.ObserveUsage(map[string][2]uint64{id: {0, 0}})
	if err != nil || len(s) != 1 {
		t.Fatal(err)
	}
	return s[0].Epoch
}

func TestAWGStartReconcilesACompleteSet(t *testing.T) {
	f := newAWG(t, nil, nil)
	if err := f.st.PutDesiredSet(map[string]store.Desired{peerA: desiredRecord(mustPeer(t, pbPeer(peerA, 1, "")), t0)}, true); err != nil {
		t.Fatal(err)
	}
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	rc := reconcileCalls(f.eng)
	if len(rc) != 1 || !slices.Equal(peerIDs(rc[0]), []string{peerA}) || len(f.loc.wipes()) != 0 || len(applyCalls(f.eng)) != 0 {
		t.Fatalf("reconcile %v wipes %v", rc, f.loc.wipes())
	}
	// An empty but complete set reconciles to nothing (no wipe needed).
	g := newAWG(t, nil, nil)
	if err := g.st.PutDesiredSet(nil, true); err != nil {
		t.Fatal(err)
	}
	if err := g.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rc := reconcileCalls(g.eng); len(rc) != 1 || len(rc[0]) != 0 || len(g.loc.wipes()) != 0 {
		t.Fatalf("empty complete set: %v %v", rc, g.loc.wipes())
	}
}

func mustPeer(t *testing.T, p *agentv1.Peer) engine.Peer {
	t.Helper()
	peer, err := engine.ParsePeer(p.GetPeerId(), p.GetPublicKey(), p.GetAllowedIps(), p.GetGeneration(), p.GetEngineId())
	if err != nil {
		t.Fatal(err)
	}
	return peer
}

func TestAWGStartCorruptRecordWipes(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, pbPeer(peerA, 1, ""))
	bad := store.Desired{Generation: 1, PublicKey: []byte{1, 2}, AllowedIPs: []string{"x"}}
	if err := f.st.PutDesired(peerB, bad); err != nil {
		t.Fatal(err)
	}
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.loc.wipes(), []string{engine.DefaultID}) {
		t.Fatalf("wipes %v", f.loc.wipes())
	}
	if f.desired(t, peerB) != nil {
		t.Fatal("the unusable record was kept")
	}
	if calls := applyCalls(f.eng); len(calls) != 1 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA}) {
		t.Fatalf("apply %+v", calls)
	}
}

func TestAWGStartUsesStoredSettings(t *testing.T) {
	f := newAWG(t, nil, nil)
	private := seqBytes(9)
	rec := store.EngineSettings{Generation: 4, SealedKey: sealFor(t, f.seal.Public(), "node-1", engine.DefaultID, private), Params: coreParams()}
	if err := f.st.SetEngineSettings(engine.DefaultID, rec); err != nil {
		t.Fatal(err)
	}
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls := f.eng.setEngineCalls()
	if len(calls) != 1 || !bytes.Equal(calls[0].private, private) {
		t.Fatalf("SetEngine %+v", calls)
	}
	// Running them already: nothing set.
	g := newAWG(t, f.st, f.seal)
	pub, _ := engine.PublicKey(private)
	g.eng.setInspect(func() (*engine.View, error) {
		v := awgView(g.loc)
		v.Engines[engine.DefaultID].PublicKey = pub
		return v, nil
	})
	if err := g.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(g.eng.setEngineCalls()); n != 0 {
		t.Fatalf("SetEngine called %d times on a running engine", n)
	}
}

func TestAWGStartAdoptsARunningKeyWithoutRecord(t *testing.T) {
	f := newAWG(t, nil, nil)
	private := seqBytes(3)
	pub, _ := engine.PublicKey(private)
	f.eng.setInspect(func() (*engine.View, error) {
		v := awgView(f.loc)
		v.Engines[engine.DefaultID].PublicKey = pub
		return v, nil
	})
	f.eng.privateKey = func(*engine.Info) ([]byte, error) { return append([]byte(nil), private...), nil }
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(f.eng.setEngineCalls()); n != 0 {
		t.Fatal("the running key was replaced")
	}
	rec, _ := f.st.EngineSettings(engine.DefaultID)
	got, err := f.seal.Open(rec.SealedKey, "node-1", engine.DefaultID)
	if err != nil || !bytes.Equal(got, private) || rec.Generation != 0 {
		t.Fatalf("adopted record: %v", err)
	}
}

func TestAWGStartWaitsBoundedForSockets(t *testing.T) {
	f := newAWG(t, nil, nil, "a", "b")
	f.loc.set("b", "", errors.New("no socket"))
	f.putDesired(t, pbPeer(peerA, 1, "a"))
	f.putDesired(t, pbPeer(peerB, 1, "b"))
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if waited := f.clock.Now().Sub(t0); waited != (engineWaitRounds-1)*time.Second {
		t.Fatalf("waited %v", waited)
	}
	calls := applyCalls(f.eng)
	if len(calls) != 1 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA}) {
		t.Fatalf("apply %+v", calls)
	}
	// The engine comes up: the watch loop restores it.
	f.loc.set("b", "pid-7", nil)
	f.a.watchEngines(context.Background())
	calls = applyCalls(f.eng)
	if len(calls) != 2 || !slices.Equal(peerIDs(calls[1].ensure), []string{peerB}) {
		t.Fatalf("apply after the engine came up %+v", calls)
	}
	// Nothing changed: nothing done.
	f.a.watchEngines(context.Background())
	if len(applyCalls(f.eng)) != 2 {
		t.Fatal("restored again without a restart")
	}
}

func TestAWGEngineRestartRestores(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, pbPeer(peerA, 1, ""))
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.eng.reset()
	f.loc.set(engine.DefaultID, "pid-2", nil)
	f.a.watchEngines(context.Background())
	if calls := applyCalls(f.eng); len(calls) != 1 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA}) {
		t.Fatalf("apply %+v", calls)
	}
	// A failed restore is tried again after the backoff, not every second.
	f.eng.reset()
	f.eng.setInspect(func() (*engine.View, error) { return &engine.View{Engines: map[string]*engine.Info{}}, nil })
	f.eng.setEngine = func(*engine.Info, []byte, map[string]string) error { return errors.New("refused") }
	f.loc.set(engine.DefaultID, "pid-3", nil)
	f.a.watchEngines(context.Background())
	n := len(f.eng.setEngineCalls())
	f.a.watchEngines(context.Background())
	if len(f.eng.setEngineCalls()) != n {
		t.Fatal("a failed restore was retried at once")
	}
	f.clock.Advance(2 * time.Second)
	f.a.watchEngines(context.Background())
	if len(f.eng.setEngineCalls()) != n+1 {
		t.Fatal("a failed restore was not retried after its backoff")
	}
}

// --- retry ---------------------------------------------------------------------

func TestRetryDelay(t *testing.T) {
	maxJ := func(d time.Duration) time.Duration { return d }
	zero := func(time.Duration) time.Duration { return 0 }
	for attempts, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second, 9: 256 * time.Second, 10: 5 * time.Minute, 64: 5 * time.Minute} {
		if got := retryDelay(attempts, maxJ); got != want {
			t.Errorf("retryDelay(%d) max = %v, want %v", attempts, got, want)
		}
		if got := retryDelay(attempts, zero); got != time.Second {
			t.Errorf("retryDelay(%d) min = %v", attempts, got)
		}
	}
	for range 100 {
		if d := randomJitter(time.Second); d < 0 || d > time.Second {
			t.Fatalf("jitter %v", d)
		}
	}
}

func TestAWGRetryLoop(t *testing.T) {
	f := newAWG(t, nil, nil)
	fail := true
	f.eng.ensure = func(engine.Peer) (bool, error) { return false, fmt.Errorf("%w: x", engine.ErrUnavailable) }
	f.handle(ensureCmd("c1", pbPeer(peerA, 1, "")))
	f.eng.apply = func(ensure []engine.Peer, _ []string) (*engine.Outcome, error) {
		if fail {
			return &engine.Outcome{Applied: map[string]uint64{}, Failed: map[string]error{peerA: errors.New("x")}}, nil
		}
		return &engine.Outcome{Applied: map[string]uint64{peerA: 1}, Recreated: []string{peerA}}, nil
	}
	f.a.retryDue(context.Background()) // not due yet
	if len(applyCalls(f.eng)) != 0 {
		t.Fatal("retried before due")
	}
	f.clock.Advance(time.Second)
	f.a.retryDue(context.Background())
	if r := f.a.proc.retry[peerA]; len(applyCalls(f.eng)) != 1 || r == nil || r.attempts != 2 || !r.due.Equal(f.clock.Now().Add(2*time.Second)) {
		t.Fatalf("after a failed retry: %+v", r)
	}
	fail = false
	f.clock.Advance(2 * time.Second)
	f.a.retryDue(context.Background())
	if _, ok := f.a.proc.retry[peerA]; ok {
		t.Fatal("still retried after success")
	}
	if a, _, _ := f.st.PeerState(peerA); a == nil || a.Generation != 1 {
		t.Fatalf("applied %+v", a)
	}
	// A revoked peer leaves the retry set.
	f.a.proc.mu.Lock()
	f.a.proc.scheduleRetry(peerB)
	f.a.proc.mu.Unlock()
	f.clock.Advance(time.Minute)
	f.a.retryDue(context.Background())
	if _, ok := f.a.proc.retry[peerB]; ok || len(applyCalls(f.eng)) != 2 {
		t.Fatal("a peer without a desired record was retried")
	}
}

// --- refusal (L1, L2) ----------------------------------------------------------

func unauth() error { return status.Error(codes.Unauthenticated, "client certificate not accepted") }

func TestAWGRefusalNeedsTwoFreshConnections(t *testing.T) {
	f := newAWG(t, nil, nil, "a", "b")
	ctx := context.Background()
	conn := fakeConn(&fakeClient{})
	if r, _ := f.a.refusal(ctx, conn, errors.New("plain"), 0); r {
		t.Fatal("a plain error counted")
	}
	if r, _ := f.a.refusal(ctx, conn, status.Error(codes.Unavailable, "x"), 0); r {
		t.Fatal("UNAVAILABLE counted")
	}
	r, w := f.a.refusal(ctx, conn, unauth(), f.a.connGeneration())
	if !r || w != refusalConfirm || f.a.connGeneration() != 1 {
		t.Fatalf("first: %v %v gen %d", r, w, f.a.connGeneration())
	}
	// The same (old) connection again, much later: not counted.
	f.clock.Advance(time.Minute)
	if _, w := f.a.refusal(ctx, conn, unauth(), 0); w != refusalConfirm || f.a.refusedNow() {
		t.Fatal("a refusal on the first connection confirmed it")
	}
	// A fresh connection too early: not counted.
	g := newAWG(t, nil, nil)
	g.a.refusal(ctx, conn, unauth(), 0)
	g.clock.Advance(10 * time.Second)
	if _, w := g.a.refusal(ctx, conn, unauth(), 1); w != 20*time.Second || g.a.refusedNow() {
		t.Fatalf("too early: wait %v", w)
	}
	// Fresh and 30 s later: persisted, every engine wiped.
	if _, w := f.a.refusal(ctx, conn, unauth(), 1); w != 5*time.Minute || !f.a.refusedNow() {
		t.Fatal("not confirmed")
	}
	if at, err := f.st.RefusedAt(); err != nil || at.IsZero() {
		t.Fatalf("refused_at %v %v", at, err)
	}
	if !slices.Equal(f.loc.wipes(), []string{"a", "b"}) {
		t.Fatalf("wipes %v", f.loc.wipes())
	}
	// Persisted across a restart: nothing restored, engines wiped again.
	h := newAWG(t, f.st, f.seal, "a", "b")
	h.putDesired(t, pbPeer(peerA, 1, "a"))
	if err := h.a.startLocal(ctx); err != nil {
		t.Fatal(err)
	}
	if !h.a.refusedNow() || len(applyCalls(h.eng)) != 0 || len(h.eng.setEngineCalls()) != 0 || !slices.Equal(h.loc.wipes(), []string{"a", "b"}) {
		t.Fatalf("restart while refused: apply %v wipes %v", applyCalls(h.eng), h.loc.wipes())
	}
	h.a.retryDue(ctx)
	// Only an accepted heartbeat clears it.
	h.a.accepted()
	if h.a.refusedNow() {
		t.Fatal("still refused")
	}
	if at, _ := h.st.RefusedAt(); !at.IsZero() {
		t.Fatal("refused_at not cleared")
	}
}

func TestAWGStreamWaitsWhileRefused(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.a.refusedPersisted = true
	connects := 0
	c := &fakeClient{connect: func() (agentv1.AgentService_ConnectClient, error) { connects++; return nil, errors.New("x") }}
	s := &sleepRecorder{rounds: 3}
	f.a.sleep = s.sleep
	f.a.streamLoop(context.Background(), fakeConn(c))
	if connects != 0 || s.Waits()[1] != refusedPoll {
		t.Fatalf("connects %d waits %v", connects, s.Waits())
	}
}

func TestAWGHeartbeatClearsRefusalAndRecordsTime(t *testing.T) {
	f := newAWG(t, nil, nil)
	if err := f.st.SetRefusedAt(t0); err != nil {
		t.Fatal(err)
	}
	f.a.refusedPersisted = true
	core := t0.Add(time.Hour)
	c := &fakeClient{heartbeat: func(*agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
		return &agentv1.HeartbeatResponse{ServerTime: timestamppb.New(core), HeartbeatInterval: durationpb.New(time.Minute)}, nil
	}}
	s := &sleepRecorder{rounds: 1}
	f.a.sleep = s.sleep
	f.a.heartbeatLoop(context.Background(), fakeConn(c))
	if f.a.refusedNow() {
		t.Fatal("refusal not cleared")
	}
	floor, off, err := f.st.TimeFloor()
	if err != nil || !floor.Equal(core) || off != time.Hour {
		t.Fatalf("floor %v offset %v %v", floor, off, err)
	}
}

func TestXUIRefusalUnchanged(t *testing.T) {
	a := newTestAgent(t, agentOpts{})
	if r, w := a.refusal(context.Background(), fakeConn(&fakeClient{}), unauth(), 0); !r || w != 5*time.Minute {
		t.Fatalf("xui refusal %v %v", r, w)
	}
	if at, _ := a.o.Store.RefusedAt(); !at.IsZero() {
		t.Fatal("xui persisted a refusal")
	}
}

// --- time (L4) -----------------------------------------------------------------

func TestAWGPruneTime(t *testing.T) {
	f := newAWG(t, nil, nil)
	if err := f.a.loadClock(); err != nil {
		t.Fatal(err)
	}
	if !f.a.pruneTime().Equal(t0) {
		t.Fatal("no floor: node time")
	}
	// The Core is an hour ahead.
	f.a.mu.Lock()
	f.a.clockOffset = time.Hour
	f.a.mu.Unlock()
	f.a.recordCoreTime(t0.Add(time.Hour), time.Hour)
	f.clock.Advance(time.Minute)
	if got := f.a.pruneTime(); !got.Equal(t0.Add(time.Hour + time.Minute)) {
		t.Fatalf("pruneTime %v", got)
	}
	// After a restart with the node clock reset far into the past, the
	// floor plus the time since start wins.
	g := newAWG(t, f.st, f.seal)
	g.clock.Set(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))
	if err := g.a.loadClock(); err != nil {
		t.Fatal(err)
	}
	g.clock.Advance(10 * time.Minute)
	if got := g.a.pruneTime(); !got.Equal(t0.Add(time.Hour + 10*time.Minute)) {
		t.Fatalf("pruneTime after a clock reset %v", got)
	}
	// The floor is never lowered.
	g.a.recordCoreTime(t0, time.Hour)
	if floor, _, _ := g.st.TimeFloor(); !floor.Equal(t0.Add(time.Hour)) {
		t.Fatalf("floor lowered to %v", floor)
	}
	// Housekeeping prunes by it: a tombstone 31 days older than the floor
	// goes although the node's clock says 2000.
	if err := g.st.Revoke(peerA, 1, t0.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := g.st.Revoke(peerB, 1, t0); err != nil {
		t.Fatal(err)
	}
	s := &sleepRecorder{rounds: 1}
	g.a.sleep = s.sleep
	g.a.housekeeping(context.Background(), nil)
	tombs, _ := g.st.Tombstones()
	if _, ok := tombs[peerA]; ok || len(tombs) != 1 {
		t.Fatalf("tombstones %v", tombs)
	}
}

// --- directory and sealing -----------------------------------------------------

func TestDirectory(t *testing.T) {
	st := newStore(t)
	d := NewDirectory(st)
	if _, ok, err := d.Peer(peerA); ok || err != nil {
		t.Fatal("peer in an empty directory")
	}
	if err := st.PutDesired(peerA, desiredRecord(mustPeer(t, pbPeer(peerA, 2, "alt")), t0)); err != nil {
		t.Fatal(err)
	}
	if err := st.PutDesired(peerB, store.Desired{Generation: 1, PublicKey: make([]byte, 32), AllowedIPs: []string{"10.8.0.2/32"}}); err != nil {
		t.Fatal(err) // an all-zero key: not a peer
	}
	p, ok, err := d.Peer(peerA)
	if err != nil || !ok || p.Generation != 2 || p.Engine != "alt" || !bytes.Equal(p.PublicKey, key(3)) || p.AllowedIPs[0].String() != "10.8.0.10/32" {
		t.Fatalf("Peer = %+v %v %v", p, ok, err)
	}
	if _, ok, err := d.Peer(peerB); ok || err != nil {
		t.Fatal("an invalid record is a peer")
	}
	all, err := d.Peers()
	if err != nil || len(all) != 1 || all[peerA].ID != peerA {
		t.Fatalf("Peers = %v %v", all, err)
	}
}

func TestSealToSelf(t *testing.T) {
	k := testSealing(t)
	private := seqBytes(1)
	sealed, err := sealToSelf(k, "node-1", "default", private)
	if err != nil || len(sealed) != sealing.SealedSize {
		t.Fatal(err)
	}
	got, err := k.Open(sealed, "node-1", "default")
	if err != nil || !bytes.Equal(got, private) {
		t.Fatal("does not open")
	}
	if _, err := k.Open(sealed, "node-1", "other"); err == nil {
		t.Fatal("opens for another engine")
	}
}

func TestAWGRunNeedsLocalEngine(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.a.o.Local = nil
	if err := f.a.Run(context.Background()); err == nil {
		t.Fatal("Run without the local engine")
	}
}

func TestAWGNoKeyGeneratedWhenTheEngineIsUnreadable(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.eng.setInspect(func() (*engine.View, error) { return nil, fmt.Errorf("%w: down", engine.ErrUnavailable) })
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec, _ := f.st.EngineSettings(engine.DefaultID); rec != nil || len(f.eng.setEngineCalls()) != 0 {
		t.Fatal("a key was generated for an engine that could not be read")
	}
	if _, ok := f.a.instances[engine.DefaultID]; ok {
		t.Fatal("a failed restore counts as done")
	}
}

func TestAWGRunRestoresBeforeDial(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, pbPeer(peerA, 1, ""))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	restored := false
	f.a.o.Dial = func() (*gateway.Conn, error) {
		restored = len(applyCalls(f.eng)) == 1
		cancel()
		return fakeConn(&fakeClient{}), nil
	}
	if err := f.a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !restored {
		t.Fatal("the engine was not restored before the first dial")
	}
}

func TestAWGHeartbeatMessageNamesTheEngine(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.a.setView(nil, fmt.Errorf("%w: no socket", engine.ErrUnavailable))
	if m := f.a.heartbeatRequest().GetEngineMessage(); m != "AmneziaWG engine unreachable: unavailable: no socket" {
		t.Fatalf("message %q", m)
	}
}
