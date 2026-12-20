package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/store"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

const (
	syncNode = "node-1" // newAWG's node
	snapA    = "33333333-3333-4333-8333-33333333333a"
	snapB    = "33333333-3333-4333-8333-33333333333b"
)

func syncPeer(id string, gen uint64, k byte) *agentv1.Peer {
	return &agentv1.Peer{PeerId: id, PublicKey: key(k), AllowedIps: []string{fmt.Sprintf("10.200.0.%d/32", k)}, Generation: gen, EngineId: engine.DefaultID}
}

func syncCmd(cmdID string, ps *agentv1.PeerSync) *agentv1.ConnectResponse {
	if ps.NodeId == "" {
		ps.NodeId = syncNode
	}
	return &agentv1.ConnectResponse{CommandId: cmdID, Command: &agentv1.ConnectResponse_PeerSync{PeerSync: ps}}
}

func delta(cmdID string, from, to uint64, ups []*agentv1.Peer, rms ...*agentv1.PeerRemove) *agentv1.ConnectResponse {
	return syncCmd(cmdID, &agentv1.PeerSync{Mode: agentv1.PeerSyncMode_PEER_SYNC_MODE_DELTA, FromRevision: from, ToRevision: to, Upsert: ups, Remove: rms})
}

func remove(id string, gen uint64) *agentv1.PeerRemove {
	return &agentv1.PeerRemove{PeerId: id, Generation: gen}
}

func begin(cmdID, snap string, to uint64, chunks uint32) *agentv1.ConnectResponse {
	return syncCmd(cmdID, &agentv1.PeerSync{Mode: agentv1.PeerSyncMode_PEER_SYNC_MODE_SNAPSHOT_BEGIN, SnapshotId: snap, ToRevision: to, ChunkCount: chunks})
}

func chunk(cmdID, snap string, i, chunks uint32, ups []*agentv1.Peer, rms ...*agentv1.PeerRemove) *agentv1.ConnectResponse {
	return syncCmd(cmdID, &agentv1.PeerSync{Mode: agentv1.PeerSyncMode_PEER_SYNC_MODE_SNAPSHOT_CHUNK, SnapshotId: snap, ChunkIndex: i, ChunkCount: chunks,
		Upsert: ups, Remove: rms})
}

func end(cmdID, snap string, to uint64, chunks uint32) *agentv1.ConnectResponse {
	return syncCmd(cmdID, &agentv1.PeerSync{Mode: agentv1.PeerSyncMode_PEER_SYNC_MODE_SNAPSHOT_END, SnapshotId: snap, ToRevision: to, ChunkCount: chunks})
}

func wantAck(t *testing.T, res *agentv1.CommandResult, st agentv1.CommandStatus, durable uint64) *agentv1.SyncAck {
	t.Helper()
	if res.GetStatus() != st {
		t.Fatalf("status = %v (%s), want %v", res.GetStatus(), res.GetMessage(), st)
	}
	ack := res.GetSyncAck()
	if ack == nil || ack.GetDurableRevision() != durable || ack.GetNodeId() != syncNode {
		t.Fatalf("ack = %v, want durable_revision %d", ack, durable)
	}
	return ack
}

// applyResults collects the PeerApplyResults sent on ch.
func applyResults(ch chan *agentv1.ConnectRequest) []*agentv1.PeerApplyResult {
	var out []*agentv1.PeerApplyResult
	for _, m := range drain(ch) {
		if pa := m.GetEvent().GetPeerApply(); pa != nil {
			out = append(out, pa.GetResults()...)
		}
	}
	return out
}

func result(rs []*agentv1.PeerApplyResult, id string) *agentv1.PeerApplyResult {
	for _, r := range rs {
		if r.GetPeerId() == id {
			return r
		}
	}
	return nil
}

// keyEngine models the engine as the awg adapter does: it holds keys and
// finds the key of a removed peer only through the Directory; an ensure
// holds the peer's key. stuck keys survive a removal (read-back fails).
type keyEngine struct {
	mu    sync.Mutex
	dir   *Directory
	held  map[string]string // key -> peer ID
	stuck map[string]bool
}

func newKeyEngine(f *awgFixture, st *store.Store) *keyEngine {
	k := &keyEngine{dir: NewDirectory(st), held: map[string]string{}, stuck: map[string]bool{}}
	f.eng.apply = k.apply
	return k
}

func (k *keyEngine) apply(ensure []engine.Peer, remove []string) (*engine.Outcome, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := &engine.Outcome{Applied: map[string]uint64{}, Failed: map[string]error{}}
	for _, id := range remove {
		p, ok, err := k.dir.Peer(id)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue // no key known: nothing to remove
		}
		ks := string(p.PublicKey)
		if _, held := k.held[ks]; !held {
			continue
		}
		if k.stuck[ks] {
			out.Failed[id] = fmt.Errorf("%w: the engine still holds the peer after removing it", engine.ErrUnavailable)
			continue
		}
		delete(k.held, ks)
		out.RemovedIDs = append(out.RemovedIDs, id)
	}
	for _, p := range ensure {
		k.held[string(p.PublicKey)] = p.ID
		out.Applied[p.ID] = p.Generation
	}
	return out, nil
}

func (k *keyEngine) holds(b byte) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	_, ok := k.held[string(key(b))]
	return ok
}

// --- capability and node binding -----------------------------------------------

func TestPeerSyncOnlyWithAWG(t *testing.T) {
	x := newTestAgent(t, agentOpts{sealing: testSealing(t)})
	if slices.Contains(x.capabilities(nil), CapPeerSync) || x.proc.sync != nil {
		t.Fatalf("3x-ui advertises %v", x.capabilities(nil))
	}
	if x.heartbeatRequest().GetSync() != nil {
		t.Fatal("3x-ui heartbeat carries a sync status")
	}
	eng := x.o.Engine.(*fakeEngine)
	res := x.proc.handle(context.Background(), delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)}))
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT || res.GetCommandId() != "c1" || res.GetSyncAck() != nil {
		t.Fatalf("3x-ui answered %v", res)
	}
	if eng.inspectCount() != 0 || len(applyCalls(eng)) != 0 {
		t.Fatal("3x-ui touched the engine for a PeerSync")
	}
	if c, _, _ := x.o.Store.SyncCursor("node-1"); c.DurableRevision != 0 {
		t.Fatal("3x-ui stored a PeerSync")
	}

	f := newAWG(t, nil, nil)
	if !slices.Contains(f.a.capabilities(nil), CapPeerSync) {
		t.Fatalf("awg capabilities %v", f.a.capabilities(nil))
	}
	hb := f.a.heartbeatRequest().GetSync()
	if hb == nil || hb.GetNodeId() != syncNode || len(hb.GetDesiredDigest()) != 32 {
		t.Fatalf("awg heartbeat sync %v", hb)
	}
}

func TestPeerSyncForAnotherNodeIsRefused(t *testing.T) {
	f := newAWG(t, nil, nil)
	cmd := delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)})
	cmd.GetPeerSync().NodeId = "node-2"
	res := f.handle(cmd)
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT {
		t.Fatalf("%v", res)
	}
	if f.desired(t, peerA) != nil {
		t.Fatal("applied a PeerSync for another node")
	}
}

// --- receipt ---------------------------------------------------------------------

func TestDeltaCursorAndReplay(t *testing.T) {
	f := newAWG(t, nil, nil)
	wantAck(t, f.handle(delta("c1", 0, 3, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 3)
	// from is not the cursor: FAILED_PRECONDITION with the real cursor.
	wantAck(t, f.handle(delta("c2", 5, 8, nil)), agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION, 3)
	// At or below the cursor: OK, nothing changes.
	wantAck(t, f.handle(delta("c3", 1, 3, []*agentv1.Peer{syncPeer(peerA, 7, 7)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 3)
	if d := f.desired(t, peerA); d == nil || d.Generation != 1 {
		t.Fatalf("replay changed the peer: %v", d)
	}
	// The same command_id: the cached result.
	again := f.handle(delta("c1", 0, 3, nil))
	if again.GetSyncAck().GetDurableRevision() != 3 || again.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("%v", again)
	}
	// A malformed peer ID rejects the message; an invalid key fails only
	// that peer.
	bad := syncPeer("not-a-uuid", 1, 2)
	wantAck(t, f.handle(delta("c4", 3, 4, []*agentv1.Peer{bad})), agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, 3)
	badKey := syncPeer(peerB, 1, 2)
	badKey.PublicKey = []byte{1, 2, 3}
	wantAck(t, f.handle(delta("c5", 3, 4, []*agentv1.Peer{badKey, syncPeer(peerC, 1, 3)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	ps, _ := f.st.SyncPeerState(peerB)
	if ps == nil || ps.Status != store.StatusFailed || ps.Retryable || f.desired(t, peerC) == nil {
		t.Fatalf("invalid peer: %+v", ps)
	}
}

// The SyncAck is sent after the store write and does not wait for the
// engine: a delta is acknowledged while an engine change is blocked.
func TestAckSentWhileTheEngineIsBlocked(t *testing.T) {
	f := newAWG(t, nil, nil)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	f.eng.apply = func(ensure []engine.Peer, _ []string) (*engine.Outcome, error) {
		entered <- struct{}{}
		<-release
		out := &engine.Outcome{Applied: map[string]uint64{}, Failed: map[string]error{}}
		for _, p := range ensure {
			out.Applied[p.ID] = p.Generation
		}
		return out, nil
	}
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.a.syncRound(context.Background())
	}()
	select {
	case <-entered:
	case <-time.After(waitFor):
		t.Fatal("the apply loop did not reach the engine")
	}
	got := make(chan *agentv1.CommandResult, 1)
	go func() { got <- f.handle(delta("c2", 1, 2, []*agentv1.Peer{syncPeer(peerB, 1, 2)}, remove(peerC, 1))) }()
	select {
	case res := <-got:
		wantAck(t, res, agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	case <-time.After(waitFor):
		t.Fatal("the ack waited for the engine")
	}
	close(release)
	<-done
	if c, _, _ := f.st.SyncCursor(syncNode); c.DurableRevision != 2 {
		t.Fatalf("cursor %d", c.DurableRevision)
	}
}

// --- apply -------------------------------------------------------------------------

func TestRemovesAreAppliedBeforeUpserts(t *testing.T) {
	f := newAWG(t, nil, nil)
	ch := f.a.openSend(64)
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f.a.syncRound(context.Background())
	f.eng.reset()
	drain(ch)
	wantAck(t, f.handle(delta("c2", 1, 2, []*agentv1.Peer{syncPeer(peerB, 1, 2), syncPeer(peerC, 1, 3)}, remove(peerA, 1))),
		agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	f.a.syncRound(context.Background())
	calls := applyCalls(f.eng)
	if len(calls) != 2 || !slices.Equal(calls[0].remove, []string{peerA}) || len(calls[0].ensure) != 0 ||
		!slices.Equal(peerIDs(calls[1].ensure), []string{peerB, peerC}) || len(calls[1].remove) != 0 {
		t.Fatalf("engine calls %+v", calls)
	}
	rs := applyResults(ch)
	if r := result(rs, peerA); r == nil || !r.GetOk() || r.GetOp() != agentv1.PeerApplyOp_PEER_APPLY_OP_REMOVE || r.GetGeneration() != 1 {
		t.Fatalf("remove result %v", r)
	}
	if r := result(rs, peerB); r == nil || !r.GetOk() || r.GetOp() != agentv1.PeerApplyOp_PEER_APPLY_OP_UPSERT {
		t.Fatalf("upsert result %v", r)
	}
	if applied, _, _ := f.st.PeerState(peerA); applied != nil {
		t.Fatal("removed peer still recorded as applied")
	}
	if applied, _, _ := f.st.PeerState(peerB); applied == nil || applied.Generation != 1 {
		t.Fatal("applied peer not recorded")
	}
}

func TestOlderRemoveIsIgnored(t *testing.T) {
	f := newAWG(t, nil, nil)
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 5, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f.a.syncRound(context.Background())
	f.eng.reset()
	wantAck(t, f.handle(delta("c2", 1, 2, nil, remove(peerA, 4))), agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	f.a.syncRound(context.Background())
	if len(applyCalls(f.eng)) != 0 || f.desired(t, peerA) == nil {
		t.Fatal("an older remove reached the engine")
	}
}

// A peer that fails is retried locally, with backoff, and each outcome is
// reported, without a new revision.
func TestFailedPeerIsRetriedWithoutANewRevision(t *testing.T) {
	f := newAWG(t, nil, nil)
	ch := f.a.openSend(64)
	fail := true
	f.eng.apply = func(ensure []engine.Peer, _ []string) (*engine.Outcome, error) {
		out := &engine.Outcome{Applied: map[string]uint64{}, Failed: map[string]error{}}
		for _, p := range ensure {
			if fail {
				out.Failed[p.ID] = fmt.Errorf("%w: engine down", engine.ErrUnavailable)
				continue
			}
			out.Applied[p.ID] = p.Generation
		}
		return out, nil
	}
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	wait := f.a.syncRound(context.Background())
	r := result(applyResults(ch), peerA)
	if r == nil || r.GetOk() || !r.GetRetryable() || r.GetReason() != reasonEngineUnavailable {
		t.Fatalf("failure result %v", r)
	}
	if wait <= 0 || wait > retryMin+time.Second {
		t.Fatalf("next round in %v", wait)
	}
	// Not due yet: nothing is tried.
	calls := len(applyCalls(f.eng))
	f.a.syncRound(context.Background())
	if len(applyCalls(f.eng)) != calls {
		t.Fatal("retried before its backoff")
	}
	fail = false
	f.clock.Advance(2 * retryMin)
	f.a.syncRound(context.Background())
	r = result(applyResults(ch), peerA)
	if r == nil || !r.GetOk() || r.GetGeneration() != 1 {
		t.Fatalf("retry result %v", r)
	}
	if c, _, _ := f.st.SyncCursor(syncNode); c.DurableRevision != 1 {
		t.Fatal("the retry moved the cursor")
	}
}

// BLOCKING (the Core's plan §23): the remove's desired record is gone
// when the PeerSync is stored, and the Agent restarts before the engine
// is touched; the key still leaves the engine, found through the pending
// state, and REMOVE is reported ok only once the engine no longer holds it.
func TestRemoveAfterRestartStillDropsTheKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	st1, err := store.Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f1 := newAWG(t, st1, nil)
	k := newKeyEngine(f1, st1)
	wantAck(t, f1.handle(delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1), syncPeer(peerB, 1, 2)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f1.a.syncRound(context.Background())
	if !k.holds(1) || !k.holds(2) {
		t.Fatal("peers not in the engine")
	}
	wantAck(t, f1.handle(delta("c2", 1, 2, nil, remove(peerA, 1))), agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	if f1.desired(t, peerA) != nil {
		t.Fatal("the desired record outlived the stored remove")
	}
	_ = st1.Close() // "restart" before the engine is touched

	st2 := func() *store.Store {
		s, err := store.Open(path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}()
	f2 := newAWG(t, st2, nil)
	f2.eng.apply = k.apply
	k.dir = NewDirectory(st2)
	if p, ok, err := k.dir.Peer(peerA); err != nil || !ok || !bytes.Equal(p.PublicKey, key(1)) {
		t.Fatalf("the directory lost the key: %v %v %v", p, ok, err)
	}
	if peers, _ := k.dir.Peers(); peers[peerA].ID != peerA {
		t.Fatal("the directory does not name the peer still in the engine")
	}
	ch := f2.a.openSend(64)
	k.stuck[string(key(1))] = true // the engine keeps it for now
	f2.a.syncRound(context.Background())
	if r := result(applyResults(ch), peerA); r == nil || r.GetOk() || !r.GetRetryable() {
		t.Fatalf("REMOVE reported %v while the engine holds the key", r)
	}
	delete(k.stuck, string(key(1)))
	f2.clock.Advance(retryMax)
	f2.a.syncRound(context.Background())
	if k.holds(1) {
		t.Fatal("the removed peer's key is still in the engine")
	}
	if !k.holds(2) {
		t.Fatal("another peer was removed")
	}
	r := result(applyResults(ch), peerA)
	if r == nil || !r.GetOk() || r.GetOp() != agentv1.PeerApplyOp_PEER_APPLY_OP_REMOVE || r.GetGeneration() != 1 {
		t.Fatalf("remove result %v", r)
	}
	if p, ok, _ := k.dir.Peer(peerA); ok {
		t.Fatalf("the directory still names %v after the removal", p)
	}
}

// A removed peer's kept key that a desired peer now uses belongs to that
// peer: the removal never takes it.
func TestKeptKeyOfADesiredPeerIsNotRemoved(t *testing.T) {
	f := newAWG(t, nil, nil)
	k := newKeyEngine(f, f.st)
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f.a.syncRound(context.Background())
	moved := syncPeer(peerB, 1, 1) // the same key, another peer
	moved.AllowedIps = []string{"10.200.0.9/32"}
	wantAck(t, f.handle(delta("c2", 1, 2, []*agentv1.Peer{moved}, remove(peerA, 1))), agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	if _, ok, _ := k.dir.Peer(peerA); ok {
		t.Fatal("the directory names another desired peer's key for a removal")
	}
	f.a.syncRound(context.Background())
	if !k.holds(1) {
		t.Fatal("the desired peer's key was removed")
	}
}

// Outcomes not delivered are sent again after a restart, and on a new
// stream.
func TestUnreportedOutcomesAreSentAfterARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	st1, err := store.Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f1 := newAWG(t, st1, nil)
	wantAck(t, f1.handle(delta("c1", 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)}, remove(peerB, 3))), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f1.a.syncRound(context.Background()) // no stream: nothing can be sent
	_ = st1.Close()

	st2, err := store.Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	f2 := newAWG(t, st2, nil)
	ch := f2.a.openSend(64)
	f2.a.syncRound(context.Background())
	rs := applyResults(ch)
	if r := result(rs, peerA); r == nil || !r.GetOk() {
		t.Fatalf("upsert not re-sent: %v", rs)
	}
	if r := result(rs, peerB); r == nil || !r.GetOk() || r.GetGeneration() != 3 {
		t.Fatalf("remove not re-sent: %v", rs)
	}
	f2.a.syncRound(context.Background())
	if rs := applyResults(ch); len(rs) != 0 {
		t.Fatalf("reported twice on one stream: %v", rs)
	}
	// A new stream: everything still kept is sent again.
	f2.a.resendSync()
	f2.a.syncRound(context.Background())
	if rs := applyResults(ch); len(rs) != 2 {
		t.Fatalf("new stream got %v", rs)
	}
}

// --- snapshots -----------------------------------------------------------------------

func TestSnapshotResumesAfterABreakAndIsDiscardedForANewID(t *testing.T) {
	f := newAWG(t, nil, nil)
	wantAck(t, f.handle(delta("c0", 0, 4, []*agentv1.Peer{syncPeer(peerD, 1, 4)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	ack := wantAck(t, f.handle(begin("c1", snapA, 10, 2)), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	if ack.GetChunksStored() != 0 || ack.GetSnapshotId() != snapA {
		t.Fatalf("begin ack %v", ack)
	}
	ack = wantAck(t, f.handle(chunk("c2", snapA, 0, 2, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	if ack.GetChunksStored() != 1 {
		t.Fatalf("chunk ack %v", ack)
	}
	// The stream breaks; the retry with the same ID resumes at chunk 1.
	ack = wantAck(t, f.handle(begin("c3", snapA, 10, 2)), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	if ack.GetChunksStored() != 1 {
		t.Fatalf("resume ack %v", ack)
	}
	// END too early: FAILED_PRECONDITION with what is stored.
	ack = wantAck(t, f.handle(end("c4", snapA, 10, 2)), agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION, 4)
	if ack.GetChunksStored() != 1 {
		t.Fatalf("early END %v", ack)
	}
	wantAck(t, f.handle(chunk("c5", snapA, 1, 2, []*agentv1.Peer{syncPeer(peerB, 1, 2)}, remove(peerC, 2))), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	res := f.handle(end("c6", snapA, 10, 2))
	ack = wantAck(t, res, agentv1.CommandStatus_COMMAND_STATUS_OK, 10)
	if ack.GetChunksStored() != 2 || ack.GetSnapshotId() != snapA {
		t.Fatalf("end ack %v", ack)
	}
	if f.desired(t, peerA) == nil || f.desired(t, peerB) == nil || f.desired(t, peerD) != nil {
		t.Fatal("the desired set is not the snapshot's")
	}
	// The status follows the commit.
	after := f.a.proc.sync.afterResult()
	if len(after) != 1 || after[0].GetEvent().GetSyncStatus().GetDurableRevision() != 10 ||
		after[0].GetEvent().GetSyncStatus().GetSnapshotRevision() != 10 {
		t.Fatalf("after END: %v", after)
	}

	// A new snapshot ID discards the staging of the old one.
	wantAck(t, f.handle(begin("c7", snapB, 20, 2)), agentv1.CommandStatus_COMMAND_STATUS_OK, 10)
	wantAck(t, f.handle(chunk("c8", snapB, 0, 2, nil)), agentv1.CommandStatus_COMMAND_STATUS_OK, 10)
	other := "33333333-3333-4333-8333-33333333333c"
	if ack := wantAck(t, f.handle(begin("c9", other, 21, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 10); ack.GetChunksStored() != 0 {
		t.Fatalf("%v", ack)
	}
	if ack := wantAck(t, f.handle(begin("c10", snapB, 20, 2)), agentv1.CommandStatus_COMMAND_STATUS_OK, 10); ack.GetChunksStored() != 0 {
		t.Fatalf("the old staging was kept: %v", ack)
	}
}

func TestInvalidSnapshotKeepsTheOldSetAndAsksForAnother(t *testing.T) {
	f := newAWG(t, nil, nil)
	wantAck(t, f.handle(delta("c0", 0, 4, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	wantAck(t, f.handle(begin("c1", snapA, 10, 2)), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	wantAck(t, f.handle(chunk("c2", snapA, 0, 2, []*agentv1.Peer{syncPeer(peerB, 1, 2)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	wantAck(t, f.handle(chunk("c3", snapA, 1, 2, []*agentv1.Peer{syncPeer(peerB, 2, 2)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	ack := wantAck(t, f.handle(end("c4", snapA, 10, 2)), agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, 4)
	if ack.GetChunksStored() != 0 {
		t.Fatalf("%v", ack)
	}
	after := f.a.proc.sync.afterResult()
	if len(after) != 1 || after[0].GetEvent().GetSyncRequest().GetReason() != agentv1.SyncRequestReason_SYNC_REQUEST_REASON_SNAPSHOT_INVALID {
		t.Fatalf("no SyncRequest: %v", after)
	}
	if f.desired(t, peerA) == nil || f.desired(t, peerB) != nil {
		t.Fatal("the old desired set was not kept")
	}
	if n, _ := f.st.StagedChunks(snapA); n != 0 {
		t.Fatal("the invalid snapshot was kept")
	}
}

// --- status and stream -----------------------------------------------------------------

// Event.sync_status carries the documented digest of the stored set.
func TestSyncStatusDigest(t *testing.T) {
	f := newAWG(t, nil, nil)
	st, err := f.a.proc.sync.statusMsg()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(st.GetDesiredDigest()) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" || st.GetDesiredCount() != 0 {
		t.Fatalf("empty status %v", st)
	}
	if st.GetStoreId() == "" || st.GetNodeId() != syncNode {
		t.Fatalf("identity %v", st)
	}
	wantAck(t, f.handle(delta("c1", 0, 6, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 6)
	st, _ = f.a.proc.sync.statusMsg()
	// SHA-256("00000000-0000-4000-8000-00000000000a 1\n"), computed independently.
	if hex.EncodeToString(st.GetDesiredDigest()) != "5dadf5d3eb4136a1502e067c4786f872b63b8c7fc212a611a22f4dfa60540475" ||
		st.GetDesiredCount() != 1 || st.GetDurableRevision() != 6 || st.GetPendingPeers() != 1 {
		t.Fatalf("status %v", st)
	}
}

// Expiry: a peer whose not_after passed in the Core's clock is removed
// locally and reported, also without the Core.
func TestNotAfterIsEnforcedWhenSet(t *testing.T) {
	f := newAWG(t, nil, nil)
	ch := f.a.openSend(64)
	p := syncPeer(peerA, 2, 1)
	p.NotAfter = timestamppb.New(t0.Add(time.Hour))
	wantAck(t, f.handle(delta("c1", 0, 1, []*agentv1.Peer{p, syncPeer(peerB, 1, 2)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f.a.syncRound(context.Background())
	if f.desired(t, peerA) == nil {
		t.Fatal("expired early")
	}
	drain(ch)
	f.a.mu.Lock()
	f.a.clockOffset = 2 * time.Hour // the Core's clock is ahead
	f.a.mu.Unlock()
	f.a.syncRound(context.Background())
	r := result(applyResults(ch), peerA)
	if r == nil || !r.GetOk() || r.GetOp() != agentv1.PeerApplyOp_PEER_APPLY_OP_REMOVE || r.GetGeneration() != 2 {
		t.Fatalf("expiry result %v", r)
	}
	if f.desired(t, peerB) == nil {
		t.Fatal("a peer without not_after expired")
	}
}

// On a new stream the sync status is the first message.
func TestSyncStatusIsTheFirstMessageOnAStream(t *testing.T) {
	ca := newCA(t)
	gw := startGateway(t, ca)
	id := &identity.Identity{}
	id.Set(ca.identityCert(t, "node-1", time.Now().Add(-time.Hour), time.Now().Add(72*time.Hour)))
	cfg := &config.Config{EngineBackend: config.BackendAWG, CoreAddr: gw.addr, CoreServerName: gatewayName, StateDir: t.TempDir(),
		HandshakeInterval: time.Hour, UsageInterval: time.Hour, DriftInterval: time.Hour}
	st := newStore(t)
	a := New(Options{Config: cfg, Node: &identity.Node{NodeID: syncNode}, Identity: id, Roots: ca.pool, Store: st,
		Engine: newFakeEngine(), Local: newFakeLocal(engine.DefaultID), Sealing: testSealing(t), Sampler: sysinfo.NewAt(t.TempDir()),
		Log: discardLog(), Version: "t"})
	a.sleep = (&fastSleep{}).sleep
	conn := gw.dial(t, id)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.streamLoop(ctx, conn)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	s := gw.nextSession(t)
	first := s.next(t).GetEvent().GetSyncStatus()
	if first == nil || first.GetNodeId() != syncNode || first.GetStoreId() == "" || len(first.GetDesiredDigest()) != 32 {
		t.Fatalf("first message %v", first)
	}
	s.send <- delta("c1", 0, 2, []*agentv1.Peer{syncPeer(peerA, 1, 1)})
	res := s.nextResult(t)
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || res.GetSyncAck().GetDurableRevision() != 2 {
		t.Fatalf("%v", res)
	}
}

// --- local anti-entropy ------------------------------------------------------------

// reconcile models engine.Reconcile on the key engine: the engine holds
// exactly the desired keys afterwards.
func (k *keyEngine) reconcile(desired []engine.Peer) (*engine.Outcome, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := &engine.Outcome{Applied: map[string]uint64{}, Failed: map[string]error{}}
	want := map[string]string{}
	for _, p := range desired {
		want[string(p.PublicKey)] = p.ID
		out.Applied[p.ID] = p.Generation
		if _, ok := k.held[string(p.PublicKey)]; !ok {
			out.Created++
		}
	}
	for ks, id := range k.held {
		if _, ok := want[ks]; !ok {
			delete(k.held, ks)
			out.Removed++
			if id != "" {
				out.RemovedIDs = append(out.RemovedIDs, id)
			}
		}
	}
	maps.Copy(k.held, want)
	return out, nil
}

func (k *keyEngine) hold(b byte, id string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.held[string(key(b))] = id
}

// syncedFixture is an awg Agent with a complete desired set from a
// snapshot (peerA, and peerB standing in for a probe peer; peerC removed
// at generation 2), applied to a key engine.
func syncedFixture(t *testing.T) (*awgFixture, *keyEngine) {
	t.Helper()
	f := newAWG(t, nil, nil)
	k := newKeyEngine(f, f.st)
	f.eng.reconcile = k.reconcile
	wantAck(t, f.handle(begin("s1", snapA, 5, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 0)
	wantAck(t, f.handle(chunk("s2", snapA, 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1), syncPeer(peerB, 1, 2)}, remove(peerC, 2))),
		agentv1.CommandStatus_COMMAND_STATUS_OK, 0)
	wantAck(t, f.handle(end("s3", snapA, 5, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 5)
	if !kicked(f) {
		t.Fatal("joining (a snapshot onto no cursor) did not ask for a local reconcile")
	}
	f.a.syncRound(context.Background())
	if !k.holds(1) || !k.holds(2) {
		t.Fatal("the snapshot's peers are not in the engine")
	}
	return f, k
}

// B1: the Core sends no periodic Reconcile to a sync node. A key in the
// engine that the store does not have (foreign, or a tombstoned peer's)
// is removed by the local reconcile within its interval; the desired
// peers, probe peers included, stay; a tombstoned peer is not re-added.
func TestLocalReconcileRemovesAKeyTheStoreDoesNotHave(t *testing.T) {
	f, k := syncedFixture(t)
	k.hold(9, "")    // a key no peer names
	k.hold(3, peerC) // the removed peer's key, still there
	// A stale desired record of the tombstoned peer must not bring it back.
	f.putDesired(t, syncPeer(peerC, 2, 3))

	f.a.localRound(context.Background())
	if !k.holds(9) || len(reconcileCalls(f.eng)) != 0 {
		t.Fatal("reconciled before the interval")
	}
	f.clock.Advance(localReconcileEvery + localReconcileJitter)
	f.a.localRound(context.Background())
	if k.holds(9) || k.holds(3) {
		t.Fatal("a key the store does not have is still in the engine")
	}
	if !k.holds(1) || !k.holds(2) {
		t.Fatal("a desired peer was removed")
	}
	calls := reconcileCalls(f.eng)
	if len(calls) != 1 || !slices.Equal(peerIDs(calls[0]), []string{peerA, peerB}) {
		t.Fatalf("reconciled with %v", calls)
	}
	if due := f.a.proc.sync.localDue; !due.After(f.clock.Now().Add(localReconcileEvery - localReconcileJitter - time.Second)) {
		t.Fatalf("next local reconcile at %v", due)
	}
	// Not again before the next interval.
	k.hold(9, "")
	f.a.localRound(context.Background())
	if !k.holds(9) {
		t.Fatal("reconciled again at once")
	}
}

// Without a sync cursor (or before a complete set) there is nothing to
// reconcile against.
func TestLocalReconcileNeedsACursor(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, syncPeer(peerA, 1, 1))
	f.clock.Advance(localReconcileEvery + localReconcileJitter)
	f.a.localRound(context.Background())
	if len(reconcileCalls(f.eng)) != 0 {
		t.Fatal("reconciled without a sync cursor")
	}
}

// Drift found by the existing check asks for a local reconcile at once
// (and is still reported as PeerDrift).
func TestDriftTriggersALocalReconcile(t *testing.T) {
	f, k := syncedFixture(t)
	k.hold(9, "")
	f.a.setView(awgView(f.loc), nil)
	f.eng.clients = func() (map[string]*engine.Current, error) {
		// peerB is applied but missing: drift.
		return map[string]*engine.Current{peerA: {Email: engine.Email(peerA), InboundIDs: []int{1}, Enable: true, Unlimited: true}}, nil
	}
	ch := f.a.openSend(64)
	f.a.reportDrift(context.Background())
	var drift *agentv1.PeerDrift
	for _, m := range drain(ch) {
		if d := m.GetEvent().GetPeerDrift(); d != nil {
			drift = d
		}
	}
	if drift == nil || !slices.Contains(drift.GetPeerIds(), peerB) {
		t.Fatalf("PeerDrift not sent: %v", drift)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.a.syncLoop(ctx, nil)
	}()
	defer func() {
		cancel()
		<-done
	}()
	deadline := time.Now().Add(waitFor)
	for len(reconcileCalls(f.eng)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("drift did not trigger a local reconcile")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if k.holds(9) {
		t.Fatal("the unknown key survived the local reconcile")
	}
}

// serveClients makes the fake engine's Clients read the key engine as the
// awg adapter does: a held key with a peer ID is a managed client on the
// default engine's inbound; a key no peer names has the owner "".
func (k *keyEngine) serveClients(f *awgFixture) {
	inbound := awgView(f.loc).Engines[engine.DefaultID].InboundID
	f.eng.clients = func() (map[string]*engine.Current, error) {
		k.mu.Lock()
		defer k.mu.Unlock()
		out := map[string]*engine.Current{}
		for ks, id := range k.held {
			if id != "" {
				out[id] = &engine.Current{Email: engine.Email(id), InboundIDs: []int{inbound}, PublicKey: engine.KeyString([]byte(ks)),
					Enable: true, Unlimited: true}
			}
		}
		return out, nil
	}
	f.eng.owners = func() map[string]string {
		k.mu.Lock()
		defer k.mu.Unlock()
		out := map[string]string{}
		for ks, id := range k.held {
			out[engine.KeyString([]byte(ks))] = ""
			if id != "" {
				out[engine.KeyString([]byte(ks))] = engine.Email(id)
			}
		}
		return out
	}
}

func (k *keyEngine) drop(b byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.held, string(key(b)))
}

// kicked reports (and takes) a pending drift kick of the apply loop.
func kicked(f *awgFixture) bool {
	select {
	case <-f.a.proc.sync.drift:
		return true
	default:
		return false
	}
}

// runSyncLoopUntil runs the apply loop until done holds (waitFor at most).
func runSyncLoopUntil(t *testing.T, f *awgFixture, done func() bool, what string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		f.a.syncLoop(ctx, nil)
	}()
	defer func() {
		cancel()
		<-stopped
	}()
	deadline := time.Now().Add(waitFor)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ADR-0048 decision 2: a public key no peer names, added to the engine by
// hand, is drift on a sync node. It has no peer ID, so no PeerDrift is
// sent for it, but the drift check asks for a local reconcile at once
// (not after localReconcileEvery), which removes it. The key is not
// logged.
func TestUnownedKeyTriggersALocalReconcile(t *testing.T) {
	f, k := syncedFixture(t)
	k.serveClients(f)
	f.a.setView(awgView(f.loc), nil)
	ch := f.a.openSend(64)
	if f.a.reportDrift(context.Background()); kicked(f) || len(drain(ch)) != 0 {
		t.Fatal("drift reported for an engine that matches the desired set")
	}

	k.hold(9, "") // added by hand
	f.a.reportDrift(context.Background())
	for _, m := range drain(ch) {
		if d := m.GetEvent().GetPeerDrift(); d != nil {
			t.Fatalf("PeerDrift sent for a key no peer names: %v", d)
		}
	}
	if !kicked(f) {
		t.Fatal("a key no peer names did not ask for a local reconcile")
	}
	logs := f.logs.String()
	if !strings.Contains(logs, "public keys no peer names") || strings.Contains(logs, engine.KeyString(key(9))) ||
		strings.Contains(logs, hex.EncodeToString(key(9))) {
		t.Fatalf("log: %s", logs)
	}

	f.a.proc.sync.kickReconcile() // taken above: hand it to the loop
	runSyncLoopUntil(t, f, func() bool { return len(reconcileCalls(f.eng)) > 0 }, "drift did not trigger a local reconcile")
	if k.holds(9) {
		t.Fatal("the key no peer names survived the local reconcile")
	}
	if !k.holds(1) || !k.holds(2) {
		t.Fatal("a desired peer was removed")
	}
	// Converged: the next drift check finds nothing.
	drain(ch) // the apply loop's own reports
	if f.a.reportDrift(context.Background()); kicked(f) || len(drain(ch)) != 0 {
		t.Fatal("drift reported after the local reconcile")
	}
}

// A desired peer removed from the engine by hand is drift: it is reported
// as PeerDrift (the Core ignores it on a sync node) and the local
// reconcile it triggers puts the peer back.
func TestMissingDesiredPeerIsRestoredByTheLocalReconcile(t *testing.T) {
	f, k := syncedFixture(t)
	k.serveClients(f)
	f.a.setView(awgView(f.loc), nil)
	ch := f.a.openSend(64)

	k.drop(1) // peerA removed by hand
	f.a.reportDrift(context.Background())
	var drift *agentv1.PeerDrift
	for _, m := range drain(ch) {
		if d := m.GetEvent().GetPeerDrift(); d != nil {
			drift = d
		}
	}
	if drift == nil || !slices.Equal(drift.GetPeerIds(), []string{peerA}) {
		t.Fatalf("PeerDrift = %v, want %s", drift, peerA)
	}
	if !kicked(f) {
		t.Fatal("a missing peer did not ask for a local reconcile")
	}

	f.a.proc.sync.kickReconcile()
	runSyncLoopUntil(t, f, func() bool { return len(reconcileCalls(f.eng)) > 0 }, "drift did not trigger a local reconcile")
	if !k.holds(1) || !k.holds(2) {
		t.Fatal("the missing desired peer was not restored")
	}
	drain(ch) // the apply loop's own reports
	if f.a.reportDrift(context.Background()); kicked(f) || len(drain(ch)) != 0 {
		t.Fatal("drift reported after the local reconcile")
	}
}

// A snapshot is never committed while a local reconcile runs: SNAPSHOT_END
// is answered UNAVAILABLE at once (not cached), deltas are still
// acknowledged, and the END is accepted once the reconcile is over.
func TestSnapshotCommitNeverOverlapsALocalReconcile(t *testing.T) {
	f, k := syncedFixture(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	f.eng.reconcile = func(desired []engine.Peer) (*engine.Outcome, error) {
		entered <- struct{}{}
		<-release
		return k.reconcile(desired)
	}
	wantAck(t, f.handle(begin("b1", snapB, 9, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 5)
	wantAck(t, f.handle(chunk("b2", snapB, 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 5)
	f.clock.Advance(localReconcileEvery + localReconcileJitter)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.a.localRound(context.Background())
	}()
	select {
	case <-entered:
	case <-time.After(waitFor):
		t.Fatal("the local reconcile did not reach the engine")
	}
	got := make(chan *agentv1.CommandResult, 1)
	go func() { got <- f.handle(end("b3", snapB, 9, 1)) }()
	select {
	case res := <-got:
		ack := wantAck(t, res, agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE, 5)
		if ack.GetChunksStored() != 1 {
			t.Fatalf("END refused with %v", ack)
		}
	case <-time.After(waitFor):
		t.Fatal("SNAPSHOT_END waited for the engine")
	}
	if f.desired(t, peerB) == nil {
		t.Fatal("the snapshot was committed during the local reconcile")
	}
	close(release)
	<-done
	wantAck(t, f.handle(end("b3", snapB, 9, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 9)
	if f.desired(t, peerB) != nil {
		t.Fatal("the snapshot was not committed afterwards")
	}
}

// --- outcome resend ---------------------------------------------------------------------

// M2c: REMOVE outcomes are sent again on every status tick until they are
// pruned, UPSERT outcomes on the ticks about 1, 3 and 7 minutes after their
// report; at most 1000 per event.
func TestOutcomesAreResentUntilPruned(t *testing.T) {
	f := newAWG(t, nil, nil)
	ch := f.a.openSend(256)
	const n = maxBatch + 1
	ups := make([]*agentv1.Peer, 0, n)
	rms := make([]*agentv1.PeerRemove, 0, n)
	for i := range n {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012x", 0x100+i)
		ups = append(ups, &agentv1.Peer{PeerId: id, PublicKey: bytes.Repeat([]byte{byte(i), byte(i >> 8), 7}, 11)[:32],
			AllowedIps: []string{fmt.Sprintf("10.201.%d.%d/32", i/250, i%250+1)}, Generation: 1, EngineId: engine.DefaultID})
		rms = append(rms, remove(id, 1))
	}
	wantAck(t, f.handle(delta("c1", 0, 1, append(ups, syncPeer(peerA, 1, 1)))), agentv1.CommandStatus_COMMAND_STATUS_OK, 1)
	f.a.syncRound(context.Background()) // syncRound peers a round
	f.a.syncRound(context.Background())
	wantAck(t, f.handle(delta("c2", 1, 2, nil, rms...)), agentv1.CommandStatus_COMMAND_STATUS_OK, 2)
	f.a.syncRound(context.Background())
	f.a.syncRound(context.Background())
	if rs := applyResults(ch); len(rs) != 2*n+1 {
		t.Fatalf("%d outcomes reported", len(rs))
	}

	for tick := range 2 {
		f.clock.Advance(syncStatusEvery)
		f.a.syncStatusTick(context.Background())
		var removes, upserts, events int
		for _, m := range drain(ch) {
			pa := m.GetEvent().GetPeerApply()
			if pa == nil {
				continue
			}
			events++
			if len(pa.GetResults()) > maxBatch || pa.GetNodeId() != syncNode {
				t.Fatalf("an event with %d results for %q", len(pa.GetResults()), pa.GetNodeId())
			}
			for _, r := range pa.GetResults() {
				switch {
				case !r.GetOk():
					t.Fatalf("resent %v", r)
				case r.GetOp() == agentv1.PeerApplyOp_PEER_APPLY_OP_REMOVE:
					removes++
				case r.GetPeerId() == peerA:
					upserts++
				default:
					t.Fatalf("resent %v", r)
				}
			}
		}
		wantUps := []int{1, 0}[tick] // reported at 0: resent at 1 min, not at 2
		if removes != n || upserts != wantUps || events != 2 {
			t.Fatalf("tick %d: %d removes and %d upserts in %d events", tick, removes, upserts, events)
		}
	}
	f.clock.Advance(syncReportGrace)
	f.a.syncStatusTick(context.Background())
	if rs := applyResults(ch); len(rs) != 0 {
		t.Fatalf("resent after pruning: %d", len(rs))
	}
}

// --- restore of a restored or reverted agent.db --------------------------------------------

// restartFixture is an awg Agent on a store with a sync cursor (peerA
// desired, revision 3) whose engine instance was recorded as recorded.
func restartFixture(t *testing.T, recorded string) *awgFixture {
	t.Helper()
	st := newStore(t)
	f := newAWG(t, st, nil)
	wantAck(t, f.handle(delta("c1", 0, 3, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 3)
	if recorded != "" {
		if err := st.SetMeta(metaInstance+engine.DefaultID, recorded); err != nil {
			t.Fatal(err)
		}
	}
	g := newAWG(t, st, f.seal) // the restarted Agent
	g.eng.clients = func() (map[string]*engine.Current, error) {
		return map[string]*engine.Current{peerA: {Email: engine.Email(peerA), InboundIDs: []int{1}}}, nil
	}
	return g
}

func engineTouched(f *awgFixture) bool {
	return len(applyCalls(f.eng))+len(reconcileCalls(f.eng))+len(f.loc.wipes()) > 0
}

// (a) The engine survived the Agent's restart (same instance, holding
// peers): agent.db is not restored into it at all, and no stored work is
// applied before the first sync contact.
func TestStartKeepsAnEngineThatSurvived(t *testing.T) {
	f := restartFixture(t, "pid-1")
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.a.watchEngines(context.Background())
	f.a.syncRound(context.Background())
	if engineTouched(f) {
		t.Fatalf("the surviving engine was restored: %+v %v", applyCalls(f.eng), reconcileCalls(f.eng))
	}
	if f.a.instances[engine.DefaultID] != "pid-1" {
		t.Fatalf("instances %v", f.a.instances)
	}
}

// The same instance without any peer in the engine is not a survivor.
func TestStartWithAnEmptyEngineWaits(t *testing.T) {
	f := restartFixture(t, "pid-1")
	f.eng.clients = nil // empty engine
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	if engineTouched(f) {
		t.Fatal("restored before the first sync contact")
	}
	f.clock.Advance(contactWait)
	f.a.watchEngines(context.Background())
	if len(applyCalls(f.eng)) == 0 {
		t.Fatal("not restored after the wait")
	}
}

// (b) The engine restarted too: the restore waits for the first sync
// contact, then runs from the (now current) store.
func TestStartRestoreWaitsForTheFirstSyncContact(t *testing.T) {
	f := restartFixture(t, "pid-0")
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.a.watchEngines(context.Background())
	f.a.syncRound(context.Background())
	if engineTouched(f) {
		t.Fatal("restored before the first sync contact")
	}
	// A delta that does not continue the cursor is no contact.
	wantAck(t, f.handle(delta("d0", 7, 8, nil)), agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION, 3)
	f.a.watchEngines(context.Background())
	if engineTouched(f) {
		t.Fatal("restored after a refused delta")
	}
	wantAck(t, f.handle(delta("d1", 3, 4, []*agentv1.Peer{syncPeer(peerB, 1, 2)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 4)
	f.a.watchEngines(context.Background())
	calls := applyCalls(f.eng)
	if len(calls) == 0 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA, peerB}) {
		t.Fatalf("restore after the contact %+v", calls)
	}
	if rec, _ := f.st.Meta(metaInstance + engine.DefaultID); rec != "pid-1" {
		t.Fatalf("instance recorded %q", rec)
	}
}

// (b) Without a contact the restore runs after contactWait (a Core
// outage stays survivable).
func TestStartRestoreRunsAfterTheContactWait(t *testing.T) {
	f := restartFixture(t, "")
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(contactWait - time.Second)
	f.a.watchEngines(context.Background())
	if engineTouched(f) {
		t.Fatal("restored before the wait ended")
	}
	f.clock.Advance(time.Second)
	f.a.watchEngines(context.Background())
	calls := applyCalls(f.eng)
	if len(calls) == 0 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA}) {
		t.Fatalf("restore after the wait %+v", calls)
	}
}

// Without a sync cursor the start restores at once, as before.
func TestStartWithoutACursorRestoresAtOnce(t *testing.T) {
	f := newAWG(t, nil, nil)
	f.putDesired(t, syncPeer(peerA, 1, 1))
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls := applyCalls(f.eng)
	if len(calls) != 1 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA}) {
		t.Fatalf("restore %+v", calls)
	}
	if f.a.restoreHeld() {
		t.Fatal("held without a cursor")
	}
	if rec, _ := f.st.Meta(metaInstance + engine.DefaultID); rec != "pid-1" {
		t.Fatalf("instance recorded %q", rec)
	}
}

// An engine that comes up only after the start waits for the contact too.
func TestLateEngineWaitsForTheFirstSyncContact(t *testing.T) {
	f := restartFixture(t, "pid-1")
	f.loc.set(engine.DefaultID, "", errors.New("down"))
	if err := f.a.startLocal(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.loc.set(engine.DefaultID, "pid-2", nil)
	f.a.watchEngines(context.Background())
	if engineTouched(f) {
		t.Fatal("a late engine was restored before the first sync contact")
	}
	wantAck(t, f.handle(delta("d1", 3, 3, nil)), agentv1.CommandStatus_COMMAND_STATUS_OK, 3) // a replay is contact too
	f.a.watchEngines(context.Background())
	if len(applyCalls(f.eng)) == 0 {
		t.Fatal("not restored after the contact")
	}
}

// --- leaving revision sync (mailbox fallback) ----------------------------------------

// serveMailbox makes the fake engine's Ensure and Remove (the single
// mailbox command path) act on the key engine, finding a removed peer's
// key through the Directory as the awg adapter does.
func (k *keyEngine) serveMailbox(f *awgFixture) {
	f.eng.ensure = func(p engine.Peer) (bool, error) {
		k.mu.Lock()
		defer k.mu.Unlock()
		_, had := k.held[string(p.PublicKey)]
		k.held[string(p.PublicKey)] = p.ID
		return !had, nil
	}
	f.eng.remove = func(id string) (bool, error) {
		p, ok, err := k.dir.Peer(id)
		if err != nil || !ok {
			return false, err
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		if _, held := k.held[string(p.PublicKey)]; !held {
			return false, nil
		}
		delete(k.held, string(p.PublicKey))
		return true, nil
	}
}

// newStoreID creates the store's identity (startLocal does on a real start).
func newStoreID(t *testing.T, f *awgFixture) string {
	t.Helper()
	id, err := f.st.EnsureStoreID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// storeID reads the store's identity without creating one.
func storeID(t *testing.T, f *awgFixture) string {
	t.Helper()
	id, err := f.st.Meta(store.MetaStoreID)
	if err != nil || id == "" {
		t.Fatalf("store_id %q, %v", id, err)
	}
	return id
}

// wantLeft checks that the node left revision sync: no cursor, store_id
// kept, the status after the command result shows it.
func wantLeft(t *testing.T, f *awgFixture, storeBefore string) {
	t.Helper()
	if c, _, err := f.st.SyncCursor(syncNode); err != nil || c.DurableRevision != 0 || c.NodeID != "" {
		t.Fatalf("cursor after a mailbox peer command: %+v, %v", c, err)
	}
	if id := storeID(t, f); id != storeBefore {
		t.Fatalf("store_id changed: %s -> %s", storeBefore, id)
	}
	var st *agentv1.SyncStatus
	for _, m := range f.a.proc.sync.afterResult() {
		if s := m.GetEvent().GetSyncStatus(); s != nil {
			st = s
		}
	}
	if st == nil || st.GetDurableRevision() != 0 || st.GetStoreId() != storeBefore || st.GetNodeId() != syncNode {
		t.Fatalf("status after leaving: %v", st)
	}
}

// The Core's protocol doc, "Mailbox fallback": a mailbox RevokePeer (here
// with an EnsurePeer, applied together) on a node that synced takes it off
// revision sync. Neither the local reconcile, periodic or kicked by drift,
// nor the drift check's own rules for sync nodes act on the older sync
// store afterwards; drift goes to the Core as PeerDrift, as on any
// mailbox node.
func TestMailboxRevokeAfterSyncIsNotUndone(t *testing.T) {
	f, k := syncedFixture(t)
	k.serveClients(f)
	before := newStoreID(t, f)
	f.a.setView(awgView(f.loc), nil)

	res := f.a.proc.handleBatch(context.Background(), []*agentv1.ConnectResponse{
		revokeCmd("m1", peerA, 2), ensureCmd("m2", syncPeer(peerC, 3, 3)),
	})
	for _, r := range res {
		if r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("mailbox result %v", r)
		}
	}
	if k.holds(1) || !k.holds(2) || !k.holds(3) {
		t.Fatal("the mailbox commands were not applied")
	}
	wantLeft(t, f, before)
	all, _, err := f.st.AllDesired()
	if err != nil || len(all) != 2 || all[peerB].Generation != 1 || all[peerC].Generation != 3 {
		t.Fatalf("desired set after the mailbox commands: %v, %v", all, err)
	}
	if complete, err := f.st.DesiredComplete(); err != nil || !complete {
		t.Fatalf("desired set completeness lost: %v, %v", complete, err)
	}

	// The periodic local reconcile no longer runs.
	if ran, err := f.a.reconcileLocal(context.Background()); ran || err != nil {
		t.Fatalf("reconcileLocal ran (%v, %v) after leaving revision sync", ran, err)
	}
	f.clock.Advance(localReconcileEvery + localReconcileJitter)
	f.a.localRound(context.Background())

	// Drift: a key no peer names and a desired peer missing. No local
	// reconcile is asked for; the peer is reported to the Core.
	k.hold(9, "")
	k.drop(2)
	ch := f.a.openSend(64)
	f.a.reportDrift(context.Background())
	if kicked(f) {
		t.Fatal("drift asked for a local reconcile on a node that left revision sync")
	}
	var drift *agentv1.PeerDrift
	for _, m := range drain(ch) {
		if d := m.GetEvent().GetPeerDrift(); d != nil {
			drift = d
		}
	}
	if drift == nil || !slices.Equal(drift.GetPeerIds(), []string{peerB}) {
		t.Fatalf("PeerDrift = %v, want %s", drift, peerB)
	}
	if strings.Contains(f.logs.String(), "public keys no peer names") {
		t.Fatal("a key no peer names was treated as sync drift after leaving")
	}
	f.a.proc.sync.kickReconcile() // even a kick changes nothing now
	f.a.localRound(context.Background())
	if n := len(reconcileCalls(f.eng)); n != 0 {
		t.Fatalf("%d local reconcile(s) after leaving revision sync", n)
	}
	if k.holds(1) {
		t.Fatal("the revoked peer came back")
	}
}

// Sync work left over from before (here a removal of peerB whose
// read-back failed, retried later) never runs over a mailbox command:
// a mailbox EnsurePeer of peerB at a new generation stays in the engine.
func TestMailboxEnsureIsNotUndoneByOldSyncWork(t *testing.T) {
	f, k := syncedFixture(t)
	k.serveMailbox(f)
	k.mu.Lock()
	k.stuck[string(key(2))] = true
	k.mu.Unlock()
	wantAck(t, f.handle(delta("d1", 5, 6, nil, remove(peerB, 2))), agentv1.CommandStatus_COMMAND_STATUS_OK, 6)
	f.a.syncRound(context.Background())
	if ps, err := f.st.SyncPeerState(peerB); err != nil || ps == nil || ps.Op != store.OpRemove || ps.Status != store.StatusFailed {
		t.Fatalf("peerB state %+v, %v; want a failed remove", ps, err)
	}
	k.mu.Lock()
	clear(k.stuck)
	k.mu.Unlock()

	if r := f.handle(ensureCmd("m1", syncPeer(peerB, 3, 4))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("EnsurePeer %v", r)
	}
	if !k.holds(4) {
		t.Fatal("EnsurePeer not applied")
	}
	if d := f.desired(t, peerB); d == nil || d.Generation != 3 || !bytes.Equal(d.PublicKey, key(4)) {
		t.Fatalf("desired peerB %+v", d)
	}
	if ps, err := f.st.SyncPeerState(peerB); err != nil || ps != nil {
		t.Fatalf("sync state of peerB kept after leaving: %+v, %v", ps, err)
	}
	applies := len(applyCalls(f.eng))
	f.clock.Advance(retryMax + localReconcileEvery + localReconcileJitter)
	f.a.syncRound(context.Background())
	f.a.localRound(context.Background())
	if !k.holds(4) {
		t.Fatal("the mailbox EnsurePeer was undone by old sync work")
	}
	if n := len(applyCalls(f.eng)); n != applies || len(reconcileCalls(f.eng)) != 0 {
		t.Fatalf("the engine was changed from the old sync store: %d apply calls, %d reconciles", n-applies, len(reconcileCalls(f.eng)))
	}
}

// After leaving revision sync the restart restore no longer waits for a
// sync contact (there is no cursor); and a mailbox peer command releases a
// wait that already started.
func TestRestoreAfterLeavingSyncDoesNotWait(t *testing.T) {
	t.Run("restart after leaving", func(t *testing.T) {
		st := newStore(t)
		f := newAWG(t, st, nil)
		wantAck(t, f.handle(delta("c1", 0, 3, []*agentv1.Peer{syncPeer(peerA, 1, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 3)
		if r := f.handle(ensureCmd("m1", syncPeer(peerB, 1, 2))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("EnsurePeer %v", r)
		}
		g := newAWG(t, st, f.seal) // the restarted Agent; its engine restarted too
		if err := g.a.startLocal(context.Background()); err != nil {
			t.Fatal(err)
		}
		if g.a.restoreHeld() {
			t.Fatal("the restore waits for a sync contact after leaving revision sync")
		}
		calls := applyCalls(g.eng)
		if len(calls) != 1 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA, peerB}) {
			t.Fatalf("restore %+v", calls)
		}
	})
	t.Run("mailbox command during the wait", func(t *testing.T) {
		f := restartFixture(t, "pid-0")
		if err := f.a.startLocal(context.Background()); err != nil {
			t.Fatal(err)
		}
		f.a.watchEngines(context.Background())
		if engineTouched(f) {
			t.Fatal("restored before the first sync contact")
		}
		if r := f.handle(ensureCmd("m1", syncPeer(peerB, 1, 2))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("EnsurePeer %v", r)
		}
		f.a.watchEngines(context.Background()) // well within contactWait
		calls := applyCalls(f.eng)
		if len(calls) == 0 || !slices.Equal(peerIDs(calls[0].ensure), []string{peerA, peerB}) {
			t.Fatalf("restore after leaving %+v", calls)
		}
		if !strings.Contains(f.logs.String(), "revision sync left") {
			t.Fatal("leaving not logged")
		}
	})
}

// The join race: a mailbox command sent before the node joined arrives
// just after the join's snapshot (syncedFixture). It drops the cursor; the
// Core's next DELTA fails its precondition (SyncAck with no cursor); one
// full snapshot follows and commits, the local reconcile runs at once (so
// the engines match it even for peers whose stored record it repeats),
// and deltas continue from it. The same holds for a node that left and
// joins again.
func TestMailboxCommandJustAfterAJoinCostsOneSnapshot(t *testing.T) {
	f, k := syncedFixture(t)
	k.serveMailbox(f)
	before := newStoreID(t, f)
	if r := f.handle(revokeCmd("m1", peerA, 2)); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("RevokePeer %v", r)
	}
	wantLeft(t, f, before)

	// The Core's next delta continues its own cursor: refused, with ours.
	wantAck(t, f.handle(delta("d1", 5, 6, []*agentv1.Peer{syncPeer(peerD, 1, 3)})), agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION, 0)
	k.drop(2) // peerB lost meanwhile; the snapshot repeats its record

	wantAck(t, f.handle(begin("s1", snapB, 6, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 0)
	wantAck(t, f.handle(chunk("s2", snapB, 0, 1, []*agentv1.Peer{syncPeer(peerB, 1, 2), syncPeer(peerD, 1, 3)}, remove(peerA, 2))),
		agentv1.CommandStatus_COMMAND_STATUS_OK, 0)
	wantAck(t, f.handle(end("s3", snapB, 6, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 6)
	if !f.a.proc.sync.synced() || storeID(t, f) != before {
		t.Fatal("not in revision sync again, or another store_id")
	}
	if !kicked(f) {
		t.Fatal("joining again did not ask for a local reconcile")
	}
	f.a.proc.sync.kickReconcile() // taken above: hand it to the loop
	runSyncLoopUntil(t, f, func() bool { return len(reconcileCalls(f.eng)) > 0 }, "no local reconcile after joining again")
	if k.holds(1) || !k.holds(2) || !k.holds(3) {
		t.Fatalf("engine after joining again: A %v B %v D %v", k.holds(1), k.holds(2), k.holds(3))
	}
	// One snapshot was all it took: deltas continue from it.
	wantAck(t, f.handle(delta("d2", 6, 7, []*agentv1.Peer{syncPeer(peerE, 1, 5)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 7)
}

// --- event limits -------------------------------------------------------------------

// The peer_apply bucket counts results: it starts empty (a restarted Agent
// cannot know what its last run used), fills at applyRate up to
// applyBurst, and take leaves at least keep in it or takes nothing.
func TestPacerCountsResults(t *testing.T) {
	var b pacer
	now := t0
	if ok, wait := b.take(now, 1000, 0); ok || wait < 1000*time.Second/applyRate {
		t.Fatalf("a new bucket gave 1000 results (or wait %v)", wait)
	}
	now = now.Add(time.Second)
	if ok, _ := b.take(now, applyRate, 0); !ok {
		t.Fatal("a second's refill not available")
	}
	now = now.Add(time.Hour)
	if ok, _ := b.take(now, applyBurst+1, 0); ok {
		t.Fatal("took more than the burst")
	}
	if ok, _ := b.take(now, applyBurst-resendReserve, resendReserve); !ok {
		t.Fatal("the resend could not use the bucket above its reserve")
	}
	if ok, _ := b.take(now, 1, resendReserve); ok {
		t.Fatal("the resend went into the reserve")
	}
	if ok, _ := b.take(now, resendReserve, 0); !ok {
		t.Fatal("a first report could not use the reserve")
	}
}

// The apply loop's reports go through the bucket without waiting: with it
// empty, nothing is sent and the round says when the next batch fits;
// then the outcomes go out.
func TestReportSyncIsPaced(t *testing.T) {
	f, _ := syncedFixture(t)
	f.a.proc.sync.pace = pacer{tokens: 0, last: f.clock.Now()}
	ch := f.a.openSend(64)
	f.a.resendSync()
	wait := f.a.syncRound(context.Background())
	if rs := applyResults(ch); len(rs) != 0 {
		t.Fatalf("sent with an empty bucket: %v", rs)
	}
	if wait <= 0 || wait > time.Second {
		t.Fatalf("round wait %v", wait)
	}
	f.clock.Advance(wait)
	f.a.syncRound(context.Background())
	if rs := applyResults(ch); len(rs) != 3 { // A, B and the remove of C
		t.Fatalf("results %v", rs)
	}
}

// Drift kicks never produce sync_status or sync_request events, and a
// local reconcile that changes no peer's outcome sends no peer_apply:
// repeated drift (a key no peer names, added again and again) costs only
// the local reconciles.
func TestDriftKicksSendNoSyncEvents(t *testing.T) {
	f, k := syncedFixture(t)
	k.serveClients(f)
	f.a.setView(awgView(f.loc), nil)
	ch := f.a.openSend(256)
	f.a.syncRound(context.Background())
	drain(ch)
	s := f.a.proc.sync
	s.afterResult() // the snapshot commit's status
	for i := range 50 {
		k.hold(9, "")
		f.a.reportDrift(context.Background())
		if !kicked(f) {
			t.Fatalf("round %d: no kick", i)
		}
		s.localDue = time.Time{} // as syncLoop does on a kick
		f.a.localRound(context.Background())
		f.a.syncRound(context.Background())
		f.clock.Advance(30 * time.Second) // the shortest DRIFT_INTERVAL
	}
	if n := len(reconcileCalls(f.eng)); n != 50 {
		t.Fatalf("%d local reconciles, want 50", n)
	}
	for _, m := range append(drain(ch), s.afterResult()...) {
		if e := m.GetEvent(); e.GetSyncStatus() != nil || e.GetSyncRequest() != nil || e.GetPeerApply() != nil {
			t.Fatalf("drift sent %v", m)
		}
	}
}

// If the sync state cannot be dropped, the mailbox command is refused
// UNAVAILABLE (the Core sends it again) and the engine is not touched.
func TestMailboxCommandRefusedWhenLeavingFails(t *testing.T) {
	f, _ := syncedFixture(t)
	applies := len(applyCalls(f.eng))
	if err := f.st.Close(); err != nil {
		t.Fatal(err)
	}
	r := f.handle(ensureCmd("m1", syncPeer(peerD, 1, 4)))
	if r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		t.Fatalf("result %v, want UNAVAILABLE", r)
	}
	res := f.a.proc.handleBatch(context.Background(), []*agentv1.ConnectResponse{
		ensureCmd("m2", syncPeer(peerD, 1, 4)), revokeCmd("m3", peerA, 2),
	})
	for _, r := range res {
		if r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
			t.Fatalf("batched result %v, want UNAVAILABLE", r)
		}
	}
	if len(f.eng.ensureCalls())+len(f.eng.removeCalls()) != 0 || len(applyCalls(f.eng)) != applies {
		t.Fatal("the engine was touched")
	}
}

// --- security re-review: S5a, S5b, L-c -------------------------------------------------

// S5a: a pending sync REMOVE whose engine apply failed keeps the only
// record of a key that must leave the engine. leaveSync applies it first:
// with the engine failing, the node does not leave and the mailbox command
// is refused (nothing applied); once the engine works, the key is removed
// and only then does the node leave and apply the command.
func TestLeavingSyncRemovesKeysPendingRemoval(t *testing.T) {
	f, k := syncedFixture(t)
	k.serveMailbox(f)
	k.mu.Lock()
	k.stuck[string(key(2))] = true
	k.mu.Unlock()
	wantAck(t, f.handle(delta("d1", 5, 6, nil, remove(peerB, 2))), agentv1.CommandStatus_COMMAND_STATUS_OK, 6)
	f.a.syncRound(context.Background())
	if ps, _ := f.st.SyncPeerState(peerB); ps == nil || ps.Op != store.OpRemove || ps.Status != store.StatusFailed || ps.Removing == nil {
		t.Fatalf("peerB state %+v; want a failed remove keeping its key", ps)
	}

	// The engine still cannot remove it: refused, nothing changes.
	if r := f.handle(ensureCmd("m1", syncPeer(peerD, 1, 4))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		t.Fatalf("EnsurePeer with a key pending removal: %v, want UNAVAILABLE", r)
	}
	if !f.a.proc.sync.synced() || k.holds(4) || !k.holds(2) {
		t.Fatal("left revision sync, or applied the command, while a key pending removal stayed")
	}
	// The engine down: refused as well.
	f.eng.setInspect(func() (*engine.View, error) { return nil, fmt.Errorf("%w: down", engine.ErrUnavailable) })
	if r := f.handle(ensureCmd("m2", syncPeer(peerD, 1, 4))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		t.Fatalf("EnsurePeer with the engine down: %v", r)
	}
	f.eng.setInspect(func() (*engine.View, error) { return awgView(f.loc), nil })

	// The engine works again: the Core's next try removes the key, leaves
	// and applies the command.
	k.mu.Lock()
	clear(k.stuck)
	k.mu.Unlock()
	if r := f.handle(ensureCmd("m3", syncPeer(peerD, 1, 4))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("EnsurePeer %v", r)
	}
	if k.holds(2) {
		t.Fatal("the key pending removal stayed in the engine after leaving revision sync")
	}
	if f.a.proc.sync.synced() || !k.holds(4) {
		t.Fatal("did not leave, or the command was not applied")
	}
}

// engineOrder records the order of the fake engine's reconciles and
// removals.
func engineOrder(f *awgFixture, k *keyEngine) *[]string {
	var mu sync.Mutex
	order := &[]string{}
	f.eng.reconcile = func(desired []engine.Peer) (*engine.Outcome, error) {
		mu.Lock()
		*order = append(*order, "reconcile")
		mu.Unlock()
		return k.reconcile(desired)
	}
	f.eng.apply = func(ensure []engine.Peer, remove []string) (*engine.Outcome, error) {
		mu.Lock()
		for _, id := range remove {
			*order = append(*order, "remove "+id)
		}
		mu.Unlock()
		return k.apply(ensure, remove)
	}
	return order
}

// S5b: a REMOVE whose key nobody knows is not reported ok while the engine
// holds a key no peer names (it may be that peer's): it stays unconfirmed
// and asks for the local reconcile, which removes such keys; then it is ok.
func TestRemoveOfAnUnknownKeyWaitsForTheLocalReconcile(t *testing.T) {
	f, k := syncedFixture(t)
	k.serveClients(f)
	k.hold(9, "") // a key no peer names
	ch := f.a.openSend(64)
	wantAck(t, f.handle(delta("d1", 5, 6, nil, remove(peerE, 1))), agentv1.CommandStatus_COMMAND_STATUS_OK, 6)
	f.a.syncRound(context.Background())
	r := result(applyResults(ch), peerE)
	if r == nil || r.GetOk() || !r.GetRetryable() || r.GetReason() != reasonEngineUnconfirmed {
		t.Fatalf("REMOVE of an unknown key with a foreign key present: %v", r)
	}
	if !kicked(f) {
		t.Fatal("no local reconcile asked for")
	}
	f.a.proc.sync.localDue = time.Time{}
	f.a.localRound(context.Background())
	if k.holds(9) {
		t.Fatal("the foreign key survived the local reconcile")
	}
	f.clock.Advance(retryMax)
	f.a.syncRound(context.Background())
	if r := result(applyResults(ch), peerE); r == nil || !r.GetOk() {
		t.Fatalf("REMOVE after the reconcile: %v", r)
	}
}

// S5b: after a join's snapshot commit both the apply loop's wake and the
// reconcile kick are pending; the local reconcile runs first whichever
// select takes, so the snapshot's REMOVE of a peer whose key nobody knows
// is confirmed only after the foreign key is gone.
func TestJoinReconcileRunsBeforeTheApplyRound(t *testing.T) {
	f := newAWG(t, nil, nil)
	k := newKeyEngine(f, f.st)
	order := engineOrder(f, k)
	k.serveClients(f)
	k.hold(9, "")
	ch := f.a.openSend(64)
	wantAck(t, f.handle(begin("s1", snapA, 5, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 0)
	wantAck(t, f.handle(chunk("s2", snapA, 0, 1, []*agentv1.Peer{syncPeer(peerA, 1, 1)}, remove(peerE, 1))),
		agentv1.CommandStatus_COMMAND_STATUS_OK, 0)
	wantAck(t, f.handle(end("s3", snapA, 5, 1)), agentv1.CommandStatus_COMMAND_STATUS_OK, 5)
	if len(f.a.proc.sync.wake) != 1 || len(f.a.proc.sync.drift) != 1 {
		t.Fatal("the commit did not signal both the apply loop and the reconcile")
	}
	runSyncLoopUntil(t, f, func() bool {
		ps, _ := f.st.SyncPeerState(peerE)
		return ps != nil && ps.Status == store.StatusApplied
	}, "the REMOVE was not confirmed")
	if o := *order; len(o) < 2 || o[0] != "reconcile" {
		t.Fatalf("engine calls %v: the reconcile did not run first", o)
	}
	for _, r := range applyResults(ch) {
		if r.GetPeerId() == peerE && !r.GetOk() {
			t.Fatalf("an unconfirmed REMOVE was reported: %v", r)
		}
	}
	if k.holds(9) || !k.holds(1) {
		t.Fatal("engine after the join")
	}
}

// L-c, final gateway limits: the gateway's peer_apply bucket counts
// results (80,000, then 2,000 per second) per node, kept across the
// node's reconnects. A node with 65,536 outcomes, from the Agent's start
// (its bucket empty) through the first report, a reconnect (everything
// sent again) and 10 minutes of status ticks, never overdraws a gateway
// bucket over the same clock that starts full and never resets; every
// outcome is reported at least once before the reconnect and once after
// it, and no event has more than 1000 results. The apply loop never waits
// on the bucket (reportSync returns a wait instead).
//
// Under the race detector (as in CI) everything that counts results is
// divided by raceScale: outcomes, both buckets and their rates. The
// dynamics are the same; 65,536 outcomes under -race take minutes.
func TestFullResendStaysWithinTheGatewayLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("65,536 outcomes")
	}
	f := newAWG(t, nil, nil)
	sc := float64(raceScale)
	f.a.proc.sync.pace = pacer{burst: applyBurst / sc, rate: applyRate / sc, reserve: resendReserve / sc} // empty, as after a start
	f.a.sleep = func(context.Context, time.Duration) bool {
		t.Fatal("the apply loop waited on the bucket")
		return false
	}
	n := store.MaxSyncPeers / raceScale
	gwBurst, gwRate := 80000/sc, 2000/sc
	ups := make([]store.SyncUpsert, n)
	outs := make([]store.SyncOutcome, n)
	for i := range n {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012x", 0x10000+i)
		ups[i] = store.SyncUpsert{ID: id, Generation: 1, Desired: &store.Desired{Generation: 1,
			PublicKey:  append(bytes.Repeat([]byte{7}, 28), byte(i>>24), byte(i>>16), byte(i>>8), byte(i)),
			AllowedIPs: []string{fmt.Sprintf("10.%d.%d.%d/32", 64+i>>16, (i>>8)&255, i&255)}, EngineID: engine.DefaultID}}
		outs[i] = store.SyncOutcome{ID: id, Generation: 1, Op: store.OpUpsert, OK: true, Engine: engine.DefaultID}
	}
	if _, err := f.st.StageBegin(syncNode, snapA, 5, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.StageChunk(syncNode, snapA, 0, store.Chunk{Upserts: ups}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.CommitSnapshot(syncNode, snapA, 5, 1, f.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.RecordSyncOutcomes(outs, f.clock.Now()); err != nil {
		t.Fatal(err)
	}

	gw, last := gwBurst, f.clock.Now()
	perPeer := map[string]int{}
	results := 0
	ch := f.a.openSend(4096)
	check := func() {
		now := f.clock.Now()
		gw = min(gwBurst, gw+now.Sub(last).Seconds()*gwRate)
		last = now
		for _, m := range drain(ch) {
			pa := m.GetEvent().GetPeerApply()
			if pa == nil {
				continue
			}
			k := len(pa.GetResults())
			if k > maxBatch {
				t.Fatalf("an event with %d results", k)
			}
			if gw < float64(k) {
				t.Fatalf("at %v an event of %d results overdraws the gateway bucket (%.0f left)", now.Sub(t0), k, gw)
			}
			gw -= float64(k)
			results += k
			for _, r := range pa.GetResults() {
				perPeer[r.GetPeerId()]++
			}
		}
	}
	// drainReports runs report rounds, advancing the clock by what each
	// asks for, until nothing is left.
	drainReports := func() {
		for range 10000 {
			wait := f.a.reportSync(context.Background())
			check()
			if wait == 0 {
				return
			}
			f.clock.Advance(wait)
		}
		t.Fatal("reports never drained")
	}
	everyOnce := func(when string, want int) {
		for _, u := range ups {
			if perPeer[u.ID] < want {
				t.Fatalf("%s: %s reported %d times, want %d", when, u.ID, perPeer[u.ID], want)
			}
		}
	}

	drainReports() // the first report: 64,000 at once is not possible from empty
	everyOnce("first report", 1)
	f.a.resendSync() // a reconnect: everything again
	drainReports()
	everyOnce("after the reconnect", 2)
	for range 10 {
		f.clock.Advance(syncStatusEvery)
		check()
		// The status tick's peer_apply part (its sync_status has its own
		// bucket, and digesting 65,536 peers ten times only slows the test).
		if _, err := f.st.PruneSyncStates(f.a.now(), syncReportGrace); err != nil {
			t.Fatal(err)
		}
		f.a.resendRecent(context.Background())
		check()
		drainReports()
	}
	if results < 2*n+n { // two full reports and at least one resend round
		t.Fatalf("%d results sent", results)
	}
}

// --- answers the Core treats as violations ------------------------------------------

// wantNoViolation checks an answer against the gateway's contract: a
// FAILED_PRECONDITION to a DELTA never reports the delta's from_revision
// (that would be no gap), an OK to a DELTA never reports a cursor below
// its to_revision, and a REMOVE_ONLY is never FAILED_PRECONDITION; every
// SyncAck names the node.
func wantNoViolation(t *testing.T, cmd *agentv1.ConnectResponse, res *agentv1.CommandResult) {
	t.Helper()
	ps, ack := cmd.GetPeerSync(), res.GetSyncAck()
	if ack != nil && ack.GetNodeId() != syncNode {
		t.Fatalf("ack for node %q", ack.GetNodeId())
	}
	switch ps.GetMode() {
	case agentv1.PeerSyncMode_PEER_SYNC_MODE_DELTA:
		switch res.GetStatus() {
		case agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION:
			if ack == nil || ack.GetDurableRevision() == ps.GetFromRevision() {
				t.Fatalf("DELTA %d->%d: FAILED_PRECONDITION with ack %v", ps.GetFromRevision(), ps.GetToRevision(), ack)
			}
		case agentv1.CommandStatus_COMMAND_STATUS_OK:
			if ack == nil || ack.GetDurableRevision() < ps.GetToRevision() {
				t.Fatalf("DELTA %d->%d: OK with ack %v", ps.GetFromRevision(), ps.GetToRevision(), ack)
			}
		default: // other answers carry no cursor claim
		}
	case agentv1.PeerSyncMode_PEER_SYNC_MODE_REMOVE_ONLY:
		if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
			t.Fatalf("REMOVE_ONLY answered %v", res)
		}
	default: // snapshots: not part of these rules
	}
}

func TestNoAnswerTheCoreTreatsAsAViolation(t *testing.T) {
	f := newAWG(t, nil, nil)
	send := func(cmd *agentv1.ConnectResponse) *agentv1.CommandResult {
		t.Helper()
		res := f.handle(cmd)
		wantNoViolation(t, cmd, res)
		return res
	}
	n := 0
	id := func() string { n++; return fmt.Sprintf("v%d", n) }
	// REMOVE_ONLY with no cursor at all.
	send(syncCmd(id(), &agentv1.PeerSync{Mode: agentv1.PeerSyncMode_PEER_SYNC_MODE_REMOVE_ONLY, Remove: []*agentv1.PeerRemove{remove(peerF, 1)}}))
	// Every DELTA from and to around the moving cursor, REMOVE_ONLY between.
	for round := range 3 {
		for from := uint64(0); from <= 8; from++ {
			for to := uint64(0); to <= 9; to++ {
				send(delta(id(), from, to, []*agentv1.Peer{syncPeer(peerA, uint64(round*100)+from*10+to+1, 1)}))
				send(syncCmd(id(), &agentv1.PeerSync{Mode: agentv1.PeerSyncMode_PEER_SYNC_MODE_REMOVE_ONLY,
					Remove: []*agentv1.PeerRemove{remove(peerE, uint64(round*100)+from*10+to+1)}}))
			}
		}
		switch round {
		case 0: // a snapshot in transfer
			send(begin(id(), snapA, 20, 2))
		case 1: // left revision sync (cursor dropped)
			if r := f.handle(ensureCmd(id(), syncPeer(peerD, 1, 4))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
				t.Fatalf("EnsurePeer %v", r)
			}
		}
	}
	// A replayed command_id gets its cached answer: still no violation.
	cmd := delta("v1-replay", 0, 1, nil)
	send(cmd)
	send(cmd)
}

// --- REMOVE_ONLY before the first sync contact ----------------------------------------

// The Core sends REMOVE_ONLY ahead of the snapshot for a cursor it cannot
// resume (a restored agent.db: cursor_regressed), possibly while the
// restore waits for the first sync contact. It is accepted at once, its
// removals and tombstones are applied at once (removals are always safe),
// and it is not the first contact: the restore still waits, then never
// brings the removed peer back.
func TestRemoveOnlyDuringTheRestoreHold(t *testing.T) {
	setup := func(t *testing.T, recorded string, held ...byte) (*awgFixture, *keyEngine) {
		t.Helper()
		st := newStore(t)
		f := newAWG(t, st, nil)
		wantAck(t, f.handle(delta("c1", 0, 3, []*agentv1.Peer{syncPeer(peerA, 1, 1), syncPeer(peerB, 1, 2)})),
			agentv1.CommandStatus_COMMAND_STATUS_OK, 3)
		if err := st.SetMeta(metaInstance+engine.DefaultID, recorded); err != nil {
			t.Fatal(err)
		}
		g := newAWG(t, st, f.seal) // the restarted Agent
		k := newKeyEngine(g, st)
		g.eng.reconcile = k.reconcile
		k.serveClients(g)
		ids := map[byte]string{1: peerA, 2: peerB}
		for _, b := range held {
			k.hold(b, ids[b])
		}
		if err := g.a.startLocal(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !g.a.restoreHeld() {
			t.Fatal("the restore does not wait for the first sync contact")
		}
		removeOnly := syncCmd("r1", &agentv1.PeerSync{Mode: agentv1.PeerSyncMode_PEER_SYNC_MODE_REMOVE_ONLY,
			Remove: []*agentv1.PeerRemove{remove(peerB, 2)}})
		res := g.handle(removeOnly)
		wantNoViolation(t, removeOnly, res)
		wantAck(t, res, agentv1.CommandStatus_COMMAND_STATUS_OK, 3)
		g.a.syncRound(context.Background())
		if contact, _ := g.a.proc.sync.contacted(); contact || !g.a.restoreHeld() {
			t.Fatal("REMOVE_ONLY counted as the first sync contact")
		}
		if tombs, err := st.Tombstones(); err != nil || tombs[peerB].Generation != 2 || g.desired(t, peerB) != nil {
			t.Fatalf("tombstone %v, desired %v", tombs[peerB], g.desired(t, peerB))
		}
		return g, k
	}

	t.Run("engine survived", func(t *testing.T) {
		g, k := setup(t, "pid-1", 1, 2)
		if k.holds(2) || !k.holds(1) {
			t.Fatalf("during the hold: A %v, B %v; want B removed at once", k.holds(1), k.holds(2))
		}
		if ps, _ := g.st.SyncPeerState(peerB); ps == nil || ps.Status != store.StatusApplied {
			t.Fatalf("REMOVE of B %+v, want applied", ps)
		}
	})
	t.Run("engine restarted", func(t *testing.T) {
		g, k := setup(t, "pid-0")
		if engineTouched := len(reconcileCalls(g.eng)) > 0 || k.holds(1); engineTouched {
			t.Fatal("restored before the first sync contact")
		}
		g.clock.Advance(contactWait)
		g.a.watchEngines(context.Background())
		if !k.holds(1) || k.holds(2) {
			t.Fatalf("restore after the wait: A %v, B %v; the removed peer must not come back", k.holds(1), k.holds(2))
		}
	})
}

// --- round 3: revocations while leaving revision sync is refused ------------------

// wantRevokedBySync checks that peerID is revoked at gen in the sync
// store: no desired record, the tombstone at gen, and a REMOVE at gen.
func wantRevokedBySync(t *testing.T, f *awgFixture, peerID string, gen uint64, status string) {
	t.Helper()
	if d := f.desired(t, peerID); d != nil {
		t.Fatalf("%s still desired: %+v", peerID, d)
	}
	tombs, err := f.st.Tombstones()
	if err != nil {
		t.Fatal(err)
	}
	if tb, ok := tombs[peerID]; !ok || tb.Generation != gen {
		t.Fatalf("%s tombstone %+v, want generation %d", peerID, tb, gen)
	}
	ps, err := f.st.SyncPeerState(peerID)
	if err != nil || ps == nil || ps.Op != store.OpRemove || ps.Generation != gen || ps.Status != status {
		t.Fatalf("%s state %+v (%v), want a %s remove at %d", peerID, ps, err, status, gen)
	}
}

// Two engines; the other one cannot drop peerB's key, so a pending sync
// removal stays unconfirmed and the node cannot leave revision sync. A
// mailbox RevokePeer, single or batched, of a peer on the healthy engine
// is still carried out: its key goes and the result is ok; the node stays
// synced; neither the local reconcile (with a stale desired record) nor
// an older sync upsert puts the peer back; EnsurePeer stays refused.
func TestMailboxRevokeIsAppliedWhenLeavingSyncIsRefused(t *testing.T) {
	ctx := context.Background()
	f, k := syncedFixture(t)
	k.serveMailbox(f)
	wantAck(t, f.handle(delta("d1", 5, 6, []*agentv1.Peer{syncPeer(peerD, 1, 4)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 6)
	f.a.syncRound(ctx)
	k.mu.Lock()
	k.stuck[string(key(2))] = true // peerB's key, on the other engine
	k.mu.Unlock()
	wantAck(t, f.handle(delta("d2", 6, 7, nil, remove(peerB, 2))), agentv1.CommandStatus_COMMAND_STATUS_OK, 7)
	f.a.syncRound(ctx)
	if ps, _ := f.st.SyncPeerState(peerB); ps == nil || ps.Op != store.OpRemove || ps.Status != store.StatusFailed {
		t.Fatalf("peerB state %+v; want a failed remove", ps)
	}
	if !k.holds(1) || !k.holds(4) {
		t.Fatal("setup: peerA and peerD are not on the healthy engine")
	}

	// A single RevokePeer.
	r := f.handle(revokeCmd("m1", peerA, 2))
	if r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || !r.GetRevokePeer().GetRemoved() {
		t.Fatalf("RevokePeer %v, want OK and removed", r)
	}
	if k.holds(1) {
		t.Fatal("the revoked peer's key is still on the healthy engine")
	}
	if !f.a.proc.sync.synced() {
		t.Fatal("the node left revision sync")
	}
	if !k.holds(2) {
		t.Fatal("setup: the stuck key went")
	}
	wantRevokedBySync(t, f, peerA, 2, store.StatusApplied)

	// EnsurePeer is still refused.
	if r := f.handle(ensureCmd("m2", syncPeer(peerE, 1, 5))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		t.Fatalf("EnsurePeer %v, want UNAVAILABLE", r)
	}
	// Batched: the EnsurePeer is refused, the RevokePeer applied.
	res := f.a.proc.handleBatch(ctx, []*agentv1.ConnectResponse{
		ensureCmd("m3", syncPeer(peerE, 1, 5)), revokeCmd("m4", peerD, 2),
	})
	if res[0].GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE || res[0].GetCommandId() != "m3" {
		t.Fatalf("batched EnsurePeer %v, want UNAVAILABLE", res[0])
	}
	if res[1].GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK || !res[1].GetRevokePeer().GetRemoved() || res[1].GetCommandId() != "m4" {
		t.Fatalf("batched RevokePeer %v, want OK and removed", res[1])
	}
	if k.holds(4) || k.holds(5) {
		t.Fatal("the batch left peerD's key, or applied the EnsurePeer")
	}
	if !f.a.proc.sync.synced() {
		t.Fatal("the node left revision sync")
	}
	wantRevokedBySync(t, f, peerD, 2, store.StatusApplied)

	// The outcomes are reported to the Core like any sync removal's.
	reps, err := f.st.UnreportedSync(10)
	if err != nil {
		t.Fatal(err)
	}
	var reported []string
	for _, rep := range reps {
		reported = append(reported, rep.ID)
	}
	if !slices.Contains(reported, peerA) || !slices.Contains(reported, peerD) {
		t.Fatalf("unreported outcomes %v; want peerA and peerD", reported)
	}

	// A sync upsert at the revoked generation is ignored.
	wantAck(t, f.handle(delta("d3", 7, 8, []*agentv1.Peer{syncPeer(peerA, 2, 1)})), agentv1.CommandStatus_COMMAND_STATUS_OK, 8)
	f.a.syncRound(ctx)
	if k.holds(1) || f.desired(t, peerA) != nil {
		t.Fatal("an upsert at the revoked generation put peerA back")
	}
	// A later local reconcile, even with a stale desired record of peerA,
	// does not put the peers back either.
	f.putDesired(t, syncPeer(peerA, 2, 1))
	if ran, err := f.a.reconcileLocal(ctx); !ran || err != nil {
		t.Fatalf("local reconcile ran %v: %v", ran, err)
	}
	calls := reconcileCalls(f.eng)
	if ids := peerIDs(calls[len(calls)-1]); slices.Contains(ids, peerA) || slices.Contains(ids, peerD) {
		t.Fatalf("the local reconcile wanted %v", ids)
	}
	if k.holds(1) || k.holds(4) {
		t.Fatal("the local reconcile put a revoked peer back")
	}
}

// The awg engine fails every removal while an engine cannot be read (the
// key could be there), though it still removes the keys the readable
// engines hold. A mailbox RevokePeer on a node that cannot leave revision
// sync then removes the key from the readable engine but is not confirmed
// (UNAVAILABLE); the revocation is kept (tombstone, no desired record, a
// pending sync removal), so the local reconcile does not put the peer
// back, and the apply loop confirms it once the engine can be read.
func TestMailboxRevokeWithAnUnreadableEngineIsKeptUntilConfirmed(t *testing.T) {
	ctx := context.Background()
	f, k := syncedFixture(t)
	k.serveMailbox(f)
	k.drop(2) // peerB's key is on engine b
	unreadable := true
	f.eng.apply = func(ensure []engine.Peer, remove []string) (*engine.Outcome, error) {
		out, err := k.apply(ensure, remove)
		if err != nil || !unreadable {
			return out, err
		}
		for _, id := range remove {
			out.Failed[id] = fmt.Errorf("%w: engine \"b\" could not be read, so the removal cannot be verified", engine.ErrUnavailable)
		}
		out.RemovedIDs = nil
		return out, nil
	}
	wantAck(t, f.handle(delta("d1", 5, 6, nil, remove(peerB, 2))), agentv1.CommandStatus_COMMAND_STATUS_OK, 6)
	f.a.syncRound(ctx)

	r := f.handle(revokeCmd("m1", peerA, 2))
	if r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		t.Fatalf("RevokePeer %v, want UNAVAILABLE (not confirmed)", r)
	}
	if k.holds(1) {
		t.Fatal("the key stayed on the readable engine")
	}
	if !f.a.proc.sync.synced() {
		t.Fatal("the node left revision sync")
	}
	wantRevokedBySync(t, f, peerA, 2, store.StatusFailed)
	if r := f.handle(ensureCmd("m2", syncPeer(peerE, 1, 5))); r.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		t.Fatalf("EnsurePeer %v, want UNAVAILABLE", r)
	}
	if ran, err := f.a.reconcileLocal(ctx); !ran || err != nil {
		t.Fatalf("local reconcile ran %v: %v", ran, err)
	}
	if k.holds(1) {
		t.Fatal("the local reconcile put the revoked peer back")
	}

	// Engine b can be read again: the apply loop confirms both removals.
	unreadable = false
	f.clock.Advance(time.Hour)
	f.a.syncRound(ctx)
	wantRevokedBySync(t, f, peerA, 2, store.StatusApplied)
	if ps, _ := f.st.SyncPeerState(peerB); ps == nil || ps.Status != store.StatusApplied {
		t.Fatalf("peerB state %+v; want an applied remove", ps)
	}
}
