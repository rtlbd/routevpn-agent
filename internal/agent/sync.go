package agent

// Revision sync ("peersync.v1", the Core's ADR-0048 and
// docs/grpc/agent-protocol.md#revision-sync-peersyncv1), only with
// ENGINE_BACKEND=awg. Two paths that never wait on each other:
//
//   - The receipt path (syncer.handle, on the stream's command goroutine):
//     a PeerSync is checked, stored in one fsynced bbolt transaction
//     (internal/store/sync.go) and answered with a SyncAck. It takes
//     neither the processor's lock nor the engine: a slow or stuck engine
//     never holds the cursor back.
//   - The apply path (syncLoop, one goroutine owned by Run, stopped by its
//     context): woken after each stored PeerSync, it applies the pending
//     peers under the processor's lock, removals first, then upserts, each
//     through Engine.Apply with read-back, records each outcome and sends
//     it as PeerApplyStatus. Failed peers are retried with full jitter,
//     1 s to 5 min, without a new revision.
//
// A remove keeps the removed peer's key in its pending state until the
// engine is read back without it; the Directory falls back to that key,
// so a remove whose desired record is already gone, also after a restart,
// still takes the key out of the engine. REMOVE is reported ok only then.
//
// The Core sends no periodic Reconcile to a sync node, so the apply loop
// also reconciles the engines with the complete stored desired set
// (reconcileLocal): every localReconcileEvery (with jitter) and when the
// drift check finds a difference, which on a sync node includes a public
// key in the engine that no peer names (events.go; it has no peer ID, so
// it is not in PeerDrift). It holds the processor's lock, like
// every apply round, and never overlaps a snapshot commit: SNAPSHOT_END is
// answered UNAVAILABLE while it runs (the Core sends it again).
//
// A snapshot committed onto no cursor (a join, or a join again) starts a
// local reconcile at once. Before the first sync contact (a restored
// agent.db) only stored removals are applied; a REMOVE_ONLY is accepted
// at any cursor and is not the first contact.
//
// Leaving (leaveSync): the Core sends mailbox EnsurePeer, RevokePeer and
// Reconcile only to a node that does not sync (never joined, or left: the
// gateway's NODE_SYNC_ENABLED off, a refused join). The first one the
// processor accepts drops the sync cursor, the peer states and the
// staging (store_id, the desired set and the tombstones stay), so nothing
// from the older sync store is applied over it: no local reconcile, no
// sync work, no local expiry, no restore wait. Pending removals are
// applied first, and the node does not leave while one with a known key
// is unconfirmed: EnsurePeer and Reconcile are refused meanwhile, and a
// RevokePeer is carried out as a sync removal (revokeSynced) with the
// node still synced. Joining again takes a snapshot.
//
// Every new stream sends all kept outcomes again; status ticks resend
// them best effort (REMOVEs every tick, UPSERTs about 1, 3 and 7 minutes
// after their report): a result queued on a stream that broke is lost,
// and the Core applies results idempotently. peer_apply results are paced
// by a token bucket of results (applyBurst, then applyRate per second)
// inside the gateway's per-node bucket, which survives reconnects; so
// does the Agent's.
//
// A restored or reverted agent.db holds an old desired set. With a sync
// cursor, nothing is restored or added from it before the first sync
// contact, contactWait at most (local.go); removals are applied at once.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/gateway"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// CapPeerSync is the revision sync capability, advertised only with
// ENGINE_BACKEND=awg (the Core's ADR-0048 decision 24).
const CapPeerSync = "peersync.v1"

const (
	// syncStatusEvery is how often Event.sync_status is sent on an open
	// stream (also first on every stream and after each snapshot commit).
	syncStatusEvery = 60 * time.Second
	// syncReportGrace is how long an applied, reported outcome is kept: a
	// stream that breaks within it sends it again on the next one.
	syncReportGrace = 10 * time.Minute
	// syncRound bounds the peers one apply round takes (removals first).
	syncRound = 1000
	// syncMaxWait bounds the apply loop's sleep (local expiry checks).
	syncMaxWait = 10 * time.Second
	// maxSyncEntries bounds the peers of one PeerSync.
	maxSyncEntries = store.MaxSnapshotEntries
	// localReconcileEvery is the period of the local engine reconcile of
	// a sync node, give or take localReconcileJitter.
	localReconcileEvery  = 15 * time.Minute
	localReconcileJitter = 90 * time.Second
	// localReconcileRetry is the wait after a local reconcile that failed.
	localReconcileRetry = time.Minute
	// contactWait bounds how long a restore from agent.db waits for the
	// first sync contact after a start with a sync cursor (local.go).
	contactWait = 30 * time.Second
	// applyBurst and applyRate pace the peer_apply RESULTS: applyBurst at
	// once, then applyRate per second, 80 % of the gateway's per-node
	// bucket (80,000, then 2,000 per second; it counts results, keeps its
	// state across the node's reconnects and drops events over it). The
	// Agent's bucket lives as long as the process and starts empty: a
	// restarted Agent cannot know what its last run used.
	applyBurst = 64000
	applyRate  = 1600
	// resendReserve is what the periodic resend leaves in the bucket for
	// first reports: it never waits and never goes below it.
	resendReserve = 16000
)

// Reason codes of a failed PeerApplyResult (never key material).
const (
	reasonEngineUnavailable = "engine_unavailable"
	reasonEnginePrecond     = "engine_precondition"
	reasonEngineInvalid     = "engine_invalid"
	reasonEngineUnconfirmed = "engine_unconfirmed"
	reasonEngineError       = "engine_error"
)

// syncer is the revision sync state of an awg Agent.
type syncer struct {
	st     *store.Store
	log    *slog.Logger
	nodeID string
	clock  func() time.Time // the node's clock

	// mu serialises PeerSync handling and guards cache, statusDue,
	// requests, contact and localRunning.
	mu        sync.Mutex
	cache     map[string]cached
	statusDue bool
	requests  []agentv1.SyncRequestReason
	// contact is set by the first PeerSync, since the Agent started, that
	// was answered OK and left the stored desired set at the Core's
	// revision (a DELTA, a replay included, or a SNAPSHOT_END).
	contact bool
	// localRunning is set while reconcileLocal reads or applies the
	// desired set; a snapshot commit is refused meanwhile.
	localRunning bool
	// left is set when a mailbox peer command took the node off revision
	// sync since the Agent started (leaveSync): a restore no longer waits
	// for a sync contact.
	left bool
	// wake and drift have capacity 1: a kick never blocks. drift asks for
	// a local reconcile now.
	wake  chan struct{}
	drift chan struct{}

	// due is when a failed peer is retried; only the apply loop uses it
	// (under the processor's lock). localDue is when the next local
	// reconcile runs (the apply loop's own).
	due      map[string]time.Time
	localDue time.Time
	// pace is the peer_apply token bucket and reportAfter the peer ID the
	// last report round stopped after (both the apply loop's own).
	pace        pacer
	reportAfter string

	smu    sync.Mutex
	status *store.SyncStatus // the last status read, by its TxID
}

func newSyncer(st *store.Store, log *slog.Logger, nodeID string, clock func() time.Time) *syncer {
	return &syncer{st: st, log: log, nodeID: nodeID, clock: clock, cache: map[string]cached{},
		wake: make(chan struct{}, 1), drift: make(chan struct{}, 1), due: map[string]time.Time{},
		localDue: clock().Add(localReconcileEvery)}
}

// pacer is a token bucket over the node's clock. burst, rate and reserve
// are applyBurst, applyRate and resendReserve when zero (a test scales
// them).
type pacer struct {
	tokens float64
	last   time.Time

	burst, rate, reserve float64
}

func (b *pacer) limits() (burst, rate, reserve float64) {
	if b.burst == 0 {
		return applyBurst, applyRate, resendReserve
	}
	return b.burst, b.rate, b.reserve
}

// refill brings the bucket up to now. The first use starts it, empty.
func (b *pacer) refill(now time.Time) {
	switch d := now.Sub(b.last); {
	case b.last.IsZero():
	case d > 0:
		burst, rate, _ := b.limits()
		b.tokens = min(burst, b.tokens+d.Seconds()*rate)
	default:
		return
	}
	b.last = now
}

// take takes n results' tokens if at least keep stay; otherwise it takes
// nothing and returns how long until they would fit.
func (b *pacer) take(now time.Time, n int, keep float64) (bool, time.Duration) {
	b.refill(now)
	if b.tokens-float64(n) >= keep {
		b.tokens -= float64(n)
		return true, 0
	}
	_, rate, _ := b.limits()
	return false, time.Duration((float64(n)+keep-b.tokens)/rate*float64(time.Second)) + time.Millisecond
}

// kick wakes the apply loop.
func (s *syncer) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// kickReconcile asks the apply loop for a local reconcile now (drift).
func (s *syncer) kickReconcile() {
	select {
	case s.drift <- struct{}{}:
	default:
	}
}

// contacted reports the first sync contact since the Agent started, and
// whether the node left revision sync since then.
func (s *syncer) contacted() (contact, left bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.contact, s.left
}

// synced reports whether the store has a sync cursor: only then does the
// Agent reconcile its engines locally (a node that never joined, or left,
// is reconciled by the Core's mailbox commands).
func (s *syncer) synced() bool {
	c, _, err := s.st.SyncCursor(s.nodeID)
	return err == nil && c.DurableRevision > 0
}

// leaveSync takes the node off revision sync when the processor accepts a
// mailbox EnsurePeer, RevokePeer or Reconcile: the Core sends those only
// to a node that does not sync (it never joined, or it left: the rollout
// switch off, a refused join, no sync_status in time), or, rarely, one
// sent before the node joined arrives after the first PeerSync. The
// stored sync cursor and the pending sync work are dropped (store_id and
// the desired set stay; the mailbox path keeps the desired set as it
// always did), so nothing from the older sync store is applied over the
// mailbox command: no local reconcile, no retried sync work, no local
// expiry, and a restore no longer waits for a sync contact. A node that
// joins again is sent a snapshot (its cursor is unknown or regressed);
// for a command that was in flight at the join that is the whole cost.
// Pending sync removals are applied first (removals only: revocation
// always wins, and nothing the older store wants added is applied): their
// peer states hold the only record of keys that must leave the engine. If
// one whose key is known cannot be confirmed gone (an engine down or
// failing), the node does not leave and the command is refused (a
// RevokePeer is carried out by revokeSynced instead); the sync loop keeps
// retrying the removal and the Core sends the command again.
// A removal whose key nobody knows holds no reference to lose.
// An error refuses the command (UNAVAILABLE: the Core sends it again).
// p.mu must be held.
func (p *processor) leaveSync(ctx context.Context) error {
	s := p.sync
	if s == nil {
		return nil
	}
	if err := p.removeBeforeLeaving(ctx); err != nil {
		return err
	}
	rev, left, err := p.st.LeaveSync()
	if err != nil {
		return fmt.Errorf("%w: revision sync state not dropped: %w", engine.ErrUnavailable, err)
	}
	if !left {
		return nil
	}
	clear(s.due)
	s.mu.Lock()
	s.left = true
	s.statusDue = true // the Core sees the dropped cursor at once
	clear(s.cache)
	s.mu.Unlock()
	p.log.Info("a mailbox peer command arrived: revision sync left; the sync cursor and pending sync work are dropped, the desired set is kept",
		slog.Uint64("revision", rev))
	return nil
}

// removeBeforeLeaving applies every pending sync removal, due or not, and
// fails unless each one whose key is known was confirmed gone. p.mu must
// be held.
func (p *processor) removeBeforeLeaving(ctx context.Context) error {
	removals, _, err := p.st.PendingSyncWork()
	if err != nil {
		return fmt.Errorf("%w: pending sync removals unreadable: %w", engine.ErrUnavailable, err)
	}
	if len(removals) == 0 {
		return nil
	}
	view, err := p.eng.Inspect(ctx)
	if err == nil && (view == nil || view.Fatal != "") {
		err = fmt.Errorf("%w: engine view not usable", engine.ErrUnavailable)
	}
	if err != nil {
		return fmt.Errorf("%w: %d pending sync removal(s) not applied, revision sync not left: %w", engine.ErrUnavailable, len(removals), err)
	}
	failed := 0
	for i := 0; i < len(removals); i += syncRound {
		items := make([]syncItem, 0, min(syncRound, len(removals)-i))
		for _, w := range removals[i:min(i+syncRound, len(removals))] {
			items = append(items, syncItem{w: w})
		}
		outs, unresolved := p.applyRemovals(ctx, view, items)
		p.recordSync(outs)
		for _, o := range outs {
			if !o.OK && !unresolved[o.ID] {
				failed++
			}
		}
	}
	if failed > 0 {
		p.log.Warn("pending sync removals not confirmed; revision sync not left (EnsurePeer and Reconcile are refused, RevokePeer is applied as a sync removal)", slog.Int("peers", failed))
		return fmt.Errorf("%w: %d key(s) pending removal could not be confirmed gone; revision sync not left", engine.ErrUnavailable, failed)
	}
	return nil
}

// revokeSynced carries out mailbox RevokePeers (ids[i] is the command ID
// of rs[i]) on a node that could not leave revision sync: leaveSync
// failed, typically because a pending sync removal on another engine
// could not be confirmed. Refusing them too would leave revoked keys on
// engines that can drop them. Each revocation becomes a sync removal at
// its generation (Store.ApplyRemoves): ignored below the desired
// generation, as revokeAWG is; otherwise the desired record goes, the
// tombstone rises to the generation and the peer state becomes a pending
// remove that keeps the key until the read-back confirms it gone. So
// neither reconcileLocal (it restores the desired set minus the
// tombstones) nor a later PeerSync at or below that generation can put the
// peer back, and the apply loop retries the removal if it is not confirmed
// now. The removal is then applied at once; the node stays synced, and
// its outcome is reported in peer_apply like any sync removal's. A result
// is ok only when the read-back holds the key nowhere; otherwise it is
// the failure revokeAWG would give (UNAVAILABLE for an engine that is
// down, failing or unreadable), and the Core sends the command again.
// EnsurePeer and Reconcile stay refused (docs/architecture.md). p.mu must
// be held.
func (p *processor) revokeSynced(ctx context.Context, ids []string, rs []*agentv1.RevokePeer, leaveErr error) []*agentv1.CommandResult {
	s := p.sync
	res := make([]*agentv1.CommandResult, len(rs))
	failAll := func(err error) []*agentv1.CommandResult {
		for i := range rs {
			if res[i] == nil {
				res[i] = failure(ids[i], err)
			}
		}
		return res
	}
	// One removal per peer, at the highest generation asked (a batch holds
	// at most one command per peer; this is only a guard).
	gens := map[string]uint64{}
	var order []string
	for _, r := range rs {
		id := r.GetPeerId()
		if !engine.ValidPeerID(id) || r.GetGeneration() == 0 {
			return failAll(fmt.Errorf("%w: RevokePeer without a canonical peer_id and a generation", engine.ErrInvalid))
		}
		if _, ok := gens[id]; !ok {
			order = append(order, id)
		}
		gens[id] = max(gens[id], r.GetGeneration())
	}
	p.log.Warn("revision sync not left; the revocation is applied as a sync removal and the node stays synced",
		slog.Int("peers", len(order)), slog.String("reason", leaveErr.Error()))
	rms := make([]store.SyncRemove, 0, len(order))
	for _, id := range order {
		rms = append(rms, store.SyncRemove{ID: id, Generation: gens[id]})
	}
	if _, err := p.st.ApplyRemoves(s.nodeID, rms, p.now()); err != nil {
		return failAll(fmt.Errorf("%w: revocation not recorded: %w", engine.ErrUnavailable, err))
	}
	// What each peer's result is: a removal applied now, or ignored (a
	// newer generation is desired, as revokeAWG ignores it).
	ignored := map[string]bool{}
	var items []syncItem
	for _, id := range order {
		ps, err := p.st.SyncPeerState(id)
		if err != nil {
			return failAll(fmt.Errorf("%w: peer state unreadable: %w", engine.ErrUnavailable, err))
		}
		if ps == nil || ps.Op != store.OpRemove || ps.Status == store.StatusApplied || ps.Generation < gens[id] {
			ignored[id] = true
			p.log.Info("RevokePeer below the desired generation ignored", slog.String("peer_id", id), slog.Uint64("generation", gens[id]))
			continue
		}
		items = append(items, syncItem{w: store.SyncWork{ID: id, State: *ps}})
	}
	var r removal
	if len(items) > 0 {
		view, err := p.eng.Inspect(ctx)
		if err == nil && (view == nil || view.Fatal != "") {
			err = fmt.Errorf("%w: engine view not usable", engine.ErrUnavailable)
		}
		if err != nil {
			outs := make([]store.SyncOutcome, 0, len(items))
			for _, it := range items {
				outs = append(outs, failOutcome(it.w, err))
			}
			p.recordSync(outs)
			s.kick()
			return failAll(err)
		}
		r = p.removeKeys(ctx, view, items)
		p.recordSync(r.outs)
		if len(r.unresolved) > 0 {
			s.kickReconcile()
		}
		s.kick() // the outcomes are reported, failures retried
	}
	ok := map[string]bool{}
	for _, o := range r.outs {
		ok[o.ID] = o.OK
	}
	for i, rv := range rs {
		id := rv.GetPeerId()
		switch {
		case ignored[id]:
			res[i] = revokeOK(ids[i], false)
		case ok[id]:
			res[i] = revokeOK(ids[i], r.removed[id])
			p.log.Info("peer revoked; revision sync kept", slog.String("peer_id", id), slog.Uint64("generation", gens[id]),
				slog.Bool("removed", r.removed[id]))
		default:
			err := r.errs[id]
			if err == nil {
				err = fmt.Errorf("%w: removal not confirmed", engine.ErrUnavailable)
			}
			res[i] = failure(ids[i], err)
		}
	}
	return res
}

// setLocalRunning marks a local reconcile running or done.
func (s *syncer) setLocalRunning(v bool) {
	s.mu.Lock()
	s.localRunning = v
	s.mu.Unlock()
}

func syncFailure(id string, st agentv1.CommandStatus, msg string, ack *agentv1.SyncAck) *agentv1.CommandResult {
	r := &agentv1.CommandResult{CommandId: id, Status: st, Message: truncate(msg, maxMessage)}
	if ack != nil {
		r.Result = &agentv1.CommandResult_SyncAck{SyncAck: ack}
	}
	return r
}

func syncOK(id string, ack *agentv1.SyncAck) *agentv1.CommandResult {
	return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
		Result: &agentv1.CommandResult_SyncAck{SyncAck: ack}}
}

// handle stores one PeerSync and returns its result; it never touches the
// engine. A repeated command_id gets the cached result.
func (s *syncer) handle(cmd *agentv1.ConnectResponse) *agentv1.CommandResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	for id, c := range s.cache {
		if now.Sub(c.at) > replayTTL {
			delete(s.cache, id)
		}
	}
	id := cmd.GetCommandId()
	if id == "" {
		return &agentv1.CommandResult{Status: agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, Message: "command without command_id"}
	}
	if c, ok := s.cache[id]; ok {
		s.log.Debug("command replayed; returning the cached result", slog.String("command_id", id))
		return c.res
	}
	ps := cmd.GetPeerSync()
	res, changed := s.apply(id, ps, now)
	res.CommandId = id
	ok := res.GetStatus() == agentv1.CommandStatus_COMMAND_STATUS_OK
	if !s.contact && ok && (ps.GetMode() == agentv1.PeerSyncMode_PEER_SYNC_MODE_DELTA || ps.GetMode() == agentv1.PeerSyncMode_PEER_SYNC_MODE_SNAPSHOT_END) {
		s.contact = true
		s.log.Info("first sync contact: the stored desired set is at the Core's revision", slog.Uint64("revision", res.GetSyncAck().GetDurableRevision()))
		changed = true // the apply loop may have waited for it
	}
	// UNAVAILABLE is transient (a local reconcile was running): not cached,
	// so the same command is tried again.
	if res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE {
		s.cache[id] = cached{res: res, at: now}
	}
	if changed {
		s.kick()
	}
	return res
}

// cursor returns the durable cursor for an answer (0 when unreadable).
func (s *syncer) cursor() store.Cursor {
	c, _, err := s.st.SyncCursor(s.nodeID)
	if err != nil {
		s.log.Warn("sync cursor unreadable", slog.String("error", err.Error()))
	}
	return c
}

// requestSnapshot queues a SyncRequest, sent after the current result.
// s.mu must be held.
func (s *syncer) requestSnapshot(r agentv1.SyncRequestReason) {
	for _, q := range s.requests {
		if q == r {
			return
		}
	}
	s.requests = append(s.requests, r)
}

// apply stores ps. s.mu must be held. changed tells whether the engine has
// new work.
func (s *syncer) apply(id string, ps *agentv1.PeerSync, now time.Time) (*agentv1.CommandResult, bool) {
	invalid := agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT
	if ps.GetNodeId() != s.nodeID {
		s.log.Warn("PeerSync for another node refused")
		return syncFailure(id, invalid, "PeerSync for another node", nil), false
	}
	if n := len(ps.GetUpsert()) + len(ps.GetRemove()); n > maxSyncEntries {
		return syncFailure(id, invalid, fmt.Sprintf("PeerSync with %d peers, more than %d", n, maxSyncEntries),
			&agentv1.SyncAck{NodeId: s.nodeID, DurableRevision: s.cursor().DurableRevision}), false
	}
	switch ps.GetMode() {
	case agentv1.PeerSyncMode_PEER_SYNC_MODE_DELTA:
		return s.delta(id, ps, now)
	case agentv1.PeerSyncMode_PEER_SYNC_MODE_SNAPSHOT_BEGIN:
		return s.snapshotBegin(id, ps), false
	case agentv1.PeerSyncMode_PEER_SYNC_MODE_SNAPSHOT_CHUNK:
		return s.snapshotChunk(id, ps, now), false
	case agentv1.PeerSyncMode_PEER_SYNC_MODE_SNAPSHOT_END:
		return s.snapshotEnd(id, ps, now)
	case agentv1.PeerSyncMode_PEER_SYNC_MODE_REMOVE_ONLY:
		return s.removeOnly(id, ps, now)
	case agentv1.PeerSyncMode_PEER_SYNC_MODE_UNSPECIFIED:
	}
	return syncFailure(id, invalid, "PeerSync without a known mode", nil), false
}

// parseSync converts a PeerSync's peers. A peer that fails engine.ParsePeer
// is kept as invalid (it fails, the message does not); a peer ID that is
// not a canonical UUID, a generation 0, or a peer listed twice is an
// error for the whole message.
func parseSync(ps *agentv1.PeerSync, now time.Time) ([]store.SyncUpsert, []store.SyncRemove, error) {
	seen := map[string]bool{}
	rms := make([]store.SyncRemove, 0, len(ps.GetRemove()))
	for _, r := range ps.GetRemove() {
		if !engine.ValidPeerID(r.GetPeerId()) || r.GetGeneration() == 0 || seen[r.GetPeerId()] {
			return nil, nil, fmt.Errorf("remove %q at generation %d: not a canonical UUID, generation 0 or listed twice", r.GetPeerId(), r.GetGeneration())
		}
		seen[r.GetPeerId()] = true
		rms = append(rms, store.SyncRemove{ID: r.GetPeerId(), Generation: r.GetGeneration()})
	}
	ups := make([]store.SyncUpsert, 0, len(ps.GetUpsert()))
	for _, pp := range ps.GetUpsert() {
		pid, gen := pp.GetPeerId(), pp.GetGeneration()
		if !engine.ValidPeerID(pid) || gen == 0 || seen[pid] {
			return nil, nil, fmt.Errorf("upsert %q at generation %d: not a canonical UUID, generation 0 or listed twice", pid, gen)
		}
		seen[pid] = true
		u := store.SyncUpsert{ID: pid, Generation: gen}
		peer, err := engine.ParsePeer(pid, pp.GetPublicKey(), pp.GetAllowedIps(), gen, pp.GetEngineId())
		if err == nil && pp.GetNotAfter() != nil && !pp.GetNotAfter().IsValid() {
			err = errors.New("not_after is not a valid time")
		}
		if err != nil {
			u.Invalid = store.ReasonInvalidPeer
		} else {
			rec := desiredRecord(peer, now)
			if pp.GetNotAfter() != nil {
				rec.NotAfter = pp.GetNotAfter().AsTime().UTC()
			}
			u.Desired = &rec
		}
		ups = append(ups, u)
	}
	return ups, rms, nil
}

func (s *syncer) delta(id string, ps *agentv1.PeerSync, now time.Time) (*agentv1.CommandResult, bool) {
	ack := func(rev uint64) *agentv1.SyncAck { return &agentv1.SyncAck{NodeId: s.nodeID, DurableRevision: rev} }
	cur := s.cursor()
	if ps.GetToRevision() <= cur.DurableRevision {
		return syncOK(id, ack(cur.DurableRevision)), false // a replay: nothing changes
	}
	if ps.GetFromRevision() != cur.DurableRevision {
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION,
			fmt.Sprintf("the delta continues revision %d, the Agent's cursor is %d", ps.GetFromRevision(), cur.DurableRevision), ack(cur.DurableRevision)), false
	}
	ups, rms, err := parseSync(ps, now)
	if err != nil {
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, err.Error(), ack(cur.DurableRevision)), false
	}
	ch, err := s.st.ApplyDelta(s.nodeID, ps.GetFromRevision(), ps.GetToRevision(), ups, rms, now)
	if errors.Is(err, store.ErrCursorMismatch) {
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION,
			"the delta does not continue the Agent's cursor", ack(ch.Durable)), false
	}
	if err != nil {
		s.log.Error("PeerSync not stored", slog.String("error", err.Error()))
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INTERNAL, "the delta could not be stored", nil), false
	}
	s.log.Info("PeerSync delta stored", slog.Uint64("from", ps.GetFromRevision()), slog.Uint64("to", ch.Durable),
		slog.Int("upserts", len(ups)), slog.Int("removes", len(rms)), slog.Int("renewed", ch.Renewed), slog.Int("ignored", ch.Ignored),
		slog.Uint64("priority", uint64(ps.GetPriority())))
	// A renewal needs no engine work, only its outcome reported: the loop
	// is woken for that too.
	return syncOK(id, ack(ch.Durable)), ch.Changed || ch.Renewed > 0
}

func (s *syncer) removeOnly(id string, ps *agentv1.PeerSync, now time.Time) (*agentv1.CommandResult, bool) {
	cur := s.cursor()
	ack := &agentv1.SyncAck{NodeId: s.nodeID, DurableRevision: cur.DurableRevision}
	if len(ps.GetUpsert()) > 0 {
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "REMOVE_ONLY with upserts", ack), false
	}
	_, rms, err := parseSync(ps, now)
	if err != nil {
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, err.Error(), ack), false
	}
	ch, err := s.st.ApplyRemoves(s.nodeID, rms, now)
	if err != nil {
		s.log.Error("PeerSync not stored", slog.String("error", err.Error()))
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INTERNAL, "the removes could not be stored", nil), false
	}
	s.log.Info("PeerSync removes stored", slog.Int("removes", len(rms)), slog.Int("ignored", ch.Ignored))
	return syncOK(id, ack), ch.Changed
}

func (s *syncer) snapshotAck(cur uint64, ps *agentv1.PeerSync, stored uint32) *agentv1.SyncAck {
	return &agentv1.SyncAck{NodeId: s.nodeID, DurableRevision: cur, SnapshotId: ps.GetSnapshotId(), ChunksStored: stored}
}

// snapshotInvalid discards the staging and asks for a new snapshot; the
// desired set stays. s.mu must be held.
func (s *syncer) snapshotInvalid(id string, ps *agentv1.PeerSync, cur uint64, why string) *agentv1.CommandResult {
	if err := s.st.DiscardStaging(); err != nil {
		s.log.Warn("snapshot staging not discarded", slog.String("error", err.Error()))
	}
	s.requestSnapshot(agentv1.SyncRequestReason_SYNC_REQUEST_REASON_SNAPSHOT_INVALID)
	s.log.Warn("snapshot invalid; discarded, the desired set is kept", slog.String("snapshot_id", ps.GetSnapshotId()), slog.String("reason", why))
	return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "snapshot invalid: "+why, s.snapshotAck(cur, ps, 0))
}

func (s *syncer) snapshotBegin(id string, ps *agentv1.PeerSync) *agentv1.CommandResult {
	cur := s.cursor().DurableRevision
	if !engine.ValidPeerID(ps.GetSnapshotId()) {
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, "snapshot_id is not a canonical UUID", s.snapshotAck(cur, ps, 0))
	}
	if len(ps.GetUpsert())+len(ps.GetRemove()) > 0 {
		return s.snapshotInvalid(id, ps, cur, "SNAPSHOT_BEGIN with peers")
	}
	stored, err := s.st.StageBegin(s.nodeID, ps.GetSnapshotId(), ps.GetToRevision(), ps.GetChunkCount())
	if errors.Is(err, store.ErrSnapshotInvalid) {
		return s.snapshotInvalid(id, ps, cur, err.Error())
	}
	if err != nil {
		s.log.Error("snapshot not staged", slog.String("error", err.Error()))
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INTERNAL, "the snapshot could not be staged", nil)
	}
	s.log.Info("snapshot begins", slog.String("snapshot_id", ps.GetSnapshotId()), slog.Uint64("revision", ps.GetToRevision()),
		slog.Uint64("chunks", uint64(ps.GetChunkCount())), slog.Uint64("stored", uint64(stored)))
	return syncOK(id, s.snapshotAck(cur, ps, stored))
}

func (s *syncer) snapshotChunk(id string, ps *agentv1.PeerSync, now time.Time) *agentv1.CommandResult {
	cur := s.cursor().DurableRevision
	ups, rms, err := parseSync(ps, now)
	if err != nil {
		return s.snapshotInvalid(id, ps, cur, err.Error())
	}
	stored, err := s.st.StageChunk(s.nodeID, ps.GetSnapshotId(), ps.GetChunkIndex(), store.Chunk{Upserts: ups, Removes: rms})
	switch {
	case errors.Is(err, store.ErrSnapshotCommitted):
		return syncOK(id, s.snapshotAck(cur, ps, ps.GetChunkCount()))
	case errors.Is(err, store.ErrNoSnapshot):
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION, "no SNAPSHOT_BEGIN for this snapshot", s.snapshotAck(cur, ps, 0))
	case errors.Is(err, store.ErrSnapshotInvalid):
		return s.snapshotInvalid(id, ps, cur, err.Error())
	case err != nil:
		s.log.Error("snapshot chunk not stored", slog.String("error", err.Error()))
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INTERNAL, "the chunk could not be stored", nil)
	}
	return syncOK(id, s.snapshotAck(cur, ps, stored))
}

func (s *syncer) snapshotEnd(id string, ps *agentv1.PeerSync, now time.Time) (*agentv1.CommandResult, bool) {
	cur := s.cursor().DurableRevision
	if len(ps.GetUpsert())+len(ps.GetRemove()) > 0 {
		return s.snapshotInvalid(id, ps, cur, "SNAPSHOT_END with peers"), false
	}
	if s.localRunning {
		// Never commit under a local reconcile that read the old set; the
		// staging stays, the Core sends SNAPSHOT_END again.
		stored, err := s.st.StagedChunks(ps.GetSnapshotId())
		if err != nil {
			stored = 0
		}
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE,
			"a local engine reconcile is running; send SNAPSHOT_END again", s.snapshotAck(cur, ps, stored)), false
	}
	ch, stored, err := s.st.CommitSnapshot(s.nodeID, ps.GetSnapshotId(), ps.GetToRevision(), ps.GetChunkCount(), now)
	switch {
	case errors.Is(err, store.ErrNoSnapshot):
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION, "no SNAPSHOT_BEGIN for this snapshot", s.snapshotAck(cur, ps, 0)), false
	case errors.Is(err, store.ErrSnapshotIncomplete):
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION, err.Error(), s.snapshotAck(cur, ps, stored)), false
	case errors.Is(err, store.ErrSnapshotInvalid):
		return s.snapshotInvalid(id, ps, cur, err.Error()), false
	case err != nil:
		s.log.Error("snapshot not committed", slog.String("error", err.Error()))
		return syncFailure(id, agentv1.CommandStatus_COMMAND_STATUS_INTERNAL, "the snapshot could not be committed", nil), false
	}
	s.statusDue = true
	s.log.Info("snapshot committed", slog.String("snapshot_id", ps.GetSnapshotId()), slog.Uint64("revision", ch.Durable),
		slog.Int("ignored", ch.Ignored))
	if cur == 0 && ch.Changed {
		// Joined (or joined again after leaving): the engines were driven
		// by mailbox commands, and a peer the snapshot names as stored
		// gets no sync work. The local reconcile makes them match now.
		s.kickReconcile()
	}
	return syncOK(id, s.snapshotAck(ch.Durable, ps, stored)), ch.Changed
}

// statusMsg reads the sync status (cached while the store is unchanged).
func (s *syncer) statusMsg() (*agentv1.SyncStatus, error) {
	st, err := s.readStatus()
	if err != nil {
		return nil, err
	}
	return &agentv1.SyncStatus{DurableRevision: st.DurableRevision, SnapshotRevision: st.SnapshotRevision,
		FailedPeers: st.FailedPeers, PendingPeers: st.PendingPeers, NodeId: s.nodeID, StoreId: st.StoreID,
		DesiredDigest: st.Digest[:], DesiredCount: st.DesiredCount}, nil
}

func (s *syncer) readStatus() (store.SyncStatus, error) {
	v, err := s.st.SyncVersion()
	if err != nil {
		return store.SyncStatus{}, err
	}
	s.smu.Lock()
	if c := s.status; c != nil && c.TxID == v {
		st := *c
		s.smu.Unlock()
		return st, nil
	}
	s.smu.Unlock()
	st, err := s.st.SyncStatus(s.nodeID)
	if err == nil && st.StoreID == "" {
		if _, err = s.st.EnsureStoreID(); err == nil {
			st, err = s.st.SyncStatus(s.nodeID)
		}
	}
	if err != nil {
		return store.SyncStatus{}, err
	}
	s.smu.Lock()
	s.status = &st
	s.smu.Unlock()
	return st, nil
}

func statusEvent(st *agentv1.SyncStatus) *agentv1.ConnectRequest {
	return &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
		Event: &agentv1.Event_SyncStatus{SyncStatus: st}}}}
}

func requestEvent(r agentv1.SyncRequestReason) *agentv1.ConnectRequest {
	return &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
		Event: &agentv1.Event_SyncRequest{SyncRequest: &agentv1.SyncRequest{Reason: r}}}}}
}

// openMessages are the first messages of a new stream: the sync status,
// then a request for a snapshot when the store is corrupt.
func (s *syncer) openMessages() []*agentv1.ConnectRequest {
	st, err := s.readStatus()
	if err != nil {
		// Unreadable sync state: report no cursor (the Core sends a
		// snapshot) and say why.
		s.log.Error("sync state unreadable; asking the Core for a snapshot", slog.String("error", err.Error()))
		return []*agentv1.ConnectRequest{
			statusEvent(&agentv1.SyncStatus{NodeId: s.nodeID, DesiredDigest: store.EmptyDigest()}),
			requestEvent(agentv1.SyncRequestReason_SYNC_REQUEST_REASON_STORE_CORRUPT),
		}
	}
	msg, _ := s.statusMsg() // read just above: served from the cache
	out := []*agentv1.ConnectRequest{statusEvent(msg)}
	s.mu.Lock()
	s.statusDue = false
	pending := s.requests
	s.requests = nil
	s.mu.Unlock()
	if st.Corrupt {
		s.log.Warn("sync records unreadable; asking the Core for a snapshot")
		pending = appendReason(pending, agentv1.SyncRequestReason_SYNC_REQUEST_REASON_STORE_CORRUPT)
	}
	for _, r := range pending {
		out = append(out, requestEvent(r))
	}
	return out
}

func appendReason(rs []agentv1.SyncRequestReason, r agentv1.SyncRequestReason) []agentv1.SyncRequestReason {
	for _, q := range rs {
		if q == r {
			return rs
		}
	}
	return append(rs, r)
}

// afterResult returns the events due after a command result: the status
// after a snapshot commit, and queued SyncRequests.
func (s *syncer) afterResult() []*agentv1.ConnectRequest {
	s.mu.Lock()
	due, reqs := s.statusDue, s.requests
	s.statusDue, s.requests = false, nil
	s.mu.Unlock()
	var out []*agentv1.ConnectRequest
	if due {
		if msg, err := s.statusMsg(); err == nil {
			out = append(out, statusEvent(msg))
		} else {
			s.log.Warn("sync status unreadable", slog.String("error", err.Error()))
		}
	}
	for _, r := range reqs {
		out = append(out, requestEvent(r))
	}
	return out
}

// --- the apply path -------------------------------------------------------------

// syncLoop applies the stored PeerSyncs to the engine, reports outcomes,
// reconciles the engines locally when due, and sends the status (and the
// recent REMOVE outcomes) every syncStatusEvery. It runs until ctx ends.
func (a *Agent) syncLoop(ctx context.Context, _ *gateway.Conn) {
	s := a.proc.sync
	status := time.NewTicker(syncStatusEvery)
	defer status.Stop()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-s.drift:
			s.localDue = time.Time{} // now
		case <-timer.C:
		case <-status.C:
			a.syncStatusTick(ctx)
		}
		select {
		case <-s.drift:
			// A pending kick (drift, a join) is served before the apply
			// round, whichever channel select took first.
			s.localDue = time.Time{}
		default:
		}
		a.localRound(ctx)
		wait := min(a.syncRound(ctx), max(s.localDue.Sub(a.now()), 0))
		timer.Reset(wait)
	}
}

// syncStatusTick sends the status, prunes old outcomes and sends the
// recent outcomes again.
func (a *Agent) syncStatusTick(ctx context.Context) {
	a.sendSyncStatus(ctx)
	if n, err := a.o.Store.PruneSyncStates(a.now(), syncReportGrace); err != nil {
		a.log.Warn("pruning sync states failed", slog.String("error", err.Error()))
	} else if n > 0 {
		a.log.Debug("reported sync outcomes pruned", slog.Int("count", n))
	}
	a.resendRecent(ctx)
}

// upsertResendAt are the ages (since the first report) at which an UPSERT
// outcome is sent again, each on the status tick within the minute after
// it: three resends in 10 minutes instead of ten. REMOVE outcomes are sent
// again on every tick (the Core confirms a revocation only from one).
var upsertResendAt = []time.Duration{time.Minute, 3 * time.Minute, 7 * time.Minute}

// resendDue tells whether a reported outcome is sent again now.
func resendDue(r store.SyncReport, now time.Time) bool {
	if r.State.Op == store.OpRemove {
		return true
	}
	age := now.Sub(r.State.ReportedAt)
	for _, at := range upsertResendAt {
		if age >= at && age < at+syncStatusEvery {
			return true
		}
	}
	return false
}

// resendRecent sends the outcomes reported within syncReportGrace (not yet
// pruned) again, REMOVEs first, at most maxBatch per event: a result
// queued on a stream that broke without the Agent noticing is lost
// otherwise (the Core applies results idempotently). It is best effort on
// top of the first report and the full resend on every new stream: it
// never waits, takes tokens only above resendReserve, and what does not
// fit waits for a later tick. Unreported outcomes go out with the apply
// round.
func (a *Agent) resendRecent(ctx context.Context) {
	reps, err := a.o.Store.RecentOutcomes(a.now(), syncReportGrace, store.MaxSnapshotEntries)
	if err != nil {
		a.log.Warn("sync outcomes unreadable", slog.String("error", err.Error()))
		return
	}
	now := a.now()
	due := make([]store.SyncReport, 0, len(reps))
	for _, op := range []string{store.OpRemove, store.OpUpsert} {
		for _, r := range reps {
			if r.State.Op == op && resendDue(r, now) {
				due = append(due, r)
			}
		}
	}
	for i := 0; i < len(due); i += maxBatch {
		batch := due[i:min(i+maxBatch, len(due))]
		pace := &a.proc.sync.pace
		_, _, reserve := pace.limits()
		if ok, _ := pace.take(a.proc.clock(), len(batch), reserve); !ok {
			a.log.Debug("sync outcome resend deferred (event budget)", slog.Int("outcomes", len(due)-i))
			return
		}
		if !a.trySend(ctx, applyEvent(a.proc.sync.nodeID, batch)) {
			return // no stream: the next stream sends them all
		}
	}
}

// localRound runs reconcileLocal when it is due and schedules the next.
func (a *Agent) localRound(ctx context.Context) {
	s := a.proc.sync
	now := a.now()
	if now.Before(s.localDue) {
		return
	}
	switch ran, err := a.reconcileLocal(ctx); {
	case err != nil:
		a.log.Warn("local engine reconcile failed; trying again", slog.String("error", err.Error()))
		s.localDue = now.Add(localReconcileRetry)
	case !ran:
		// Not now (no cursor yet, a refusal, or before the first
		// contact): checked again a little later.
		s.localDue = now.Add(localReconcileRetry)
	default:
		s.localDue = now.Add(localReconcileEvery - localReconcileJitter + a.proc.jitter(2*localReconcileJitter))
	}
}

// reconcileLocal makes the engines hold exactly the complete stored
// desired set (probe peers included; tombstoned and unreadable records
// left out): every other key goes, also one no peer names, and missing or
// changed desired peers are put back. It runs only on a node with a sync
// cursor and a complete desired set, never before the first sync contact
// (local.go) or on a refused node. It holds the processor's lock and
// blocks snapshot commits while it runs. ran is false when it did not run.
func (a *Agent) reconcileLocal(ctx context.Context) (ran bool, err error) {
	p, s := a.proc, a.proc.sync
	if a.refusedNow() || a.restoreHeld() {
		return false, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s.setLocalRunning(true)
	defer s.setLocalRunning(false)
	c, _, err := p.st.SyncCursor(s.nodeID)
	if err != nil {
		return false, err
	}
	complete, err := p.st.DesiredComplete()
	if err != nil {
		return false, err
	}
	if c.DurableRevision == 0 || !complete {
		return false, nil
	}
	desired, err := p.storedDesired()
	if err != nil {
		return false, err
	}
	view, err := p.eng.Inspect(ctx)
	if err == nil && (view == nil || view.Fatal != "") {
		err = fmt.Errorf("%w: engine view not usable", engine.ErrUnavailable)
	}
	if err != nil {
		return false, err
	}
	p.flushUsage(ctx) // a changed peer may be re-created
	out, err := p.eng.Reconcile(ctx, view, desired)
	if err != nil {
		return false, err
	}
	p.recordRestore(out, desired, desired, true)
	if out.Created+out.Updated+out.Removed > 0 || len(out.Failed) > 0 {
		a.log.Info("engines reconciled with the stored desired set", slog.Uint64("revision", c.DurableRevision),
			slog.Int("desired", len(desired)), slog.Int("created", out.Created), slog.Int("updated", out.Updated),
			slog.Int("removed", out.Removed), slog.Int("failed", len(out.Failed)))
	}
	return true, nil
}

// storedDesired returns the desired peers that are not tombstoned at
// their generation, in ID order; unreadable records are left out (treated
// as removed, L5). p.mu must be held.
func (p *processor) storedDesired() ([]engine.Peer, error) {
	all, _, err := p.st.AllDesired()
	if err != nil {
		return nil, err
	}
	tombs, err := p.st.Tombstones()
	if err != nil {
		return nil, err
	}
	out := make([]engine.Peer, 0, len(all))
	for _, id := range sortedKeys(all) {
		peer, err := desiredPeer(id, all[id])
		if err != nil {
			continue
		}
		if t, ok := tombs[id]; ok && peer.Generation <= t.Generation {
			continue
		}
		out = append(out, peer)
	}
	return out, nil
}

// sendSyncStatus sends Event.sync_status on the open stream, if any.
func (a *Agent) sendSyncStatus(ctx context.Context) {
	msg, err := a.proc.sync.statusMsg()
	if err != nil {
		a.log.Warn("sync status unreadable", slog.String("error", err.Error()))
		return
	}
	a.trySend(ctx, statusEvent(msg))
}

// syncHeartbeat is HeartbeatRequest.sync (display and metrics only).
func (a *Agent) syncHeartbeat() *agentv1.SyncStatus {
	if a.proc.sync == nil {
		return nil
	}
	msg, err := a.proc.sync.statusMsg()
	if err != nil {
		return nil
	}
	return msg
}

// syncRound runs one apply round: local expiry, then the due peers, then
// the reports. It returns how long the loop may sleep.
func (a *Agent) syncRound(ctx context.Context) time.Duration {
	if a.refusedNow() {
		return syncMaxWait // L2: a refused node serves nobody
	}
	if a.restoreHeld() {
		// Before the first sync contact the stored set may be old (a
		// restored agent.db): nothing is added from it yet. Removals are
		// always safe (revocation wins) and go at once: a REMOVE_ONLY,
		// which the Core sends before the snapshot for a regressed
		// cursor, takes its keys out before any restore.
		wait := min(a.proc.applySync(ctx, true), retryMin)
		if w := a.reportSync(ctx); w > 0 {
			wait = min(wait, w)
		}
		return wait
	}
	s := a.proc.sync
	if ids, err := a.o.Store.ExpireDesired(s.nodeID, a.coreNow(), a.now()); err != nil {
		a.log.Warn("local expiry failed", slog.String("error", err.Error()))
	} else if len(ids) > 0 {
		a.log.Info("peers expired locally (not_after passed in the Core's clock)", slog.Int("peers", len(ids)))
	}
	wait := a.proc.applySync(ctx, false)
	if w := a.reportSync(ctx); w > 0 {
		wait = min(wait, w)
	}
	return wait
}

// syncItem is one peer of an apply round.
type syncItem struct {
	w    store.SyncWork
	peer engine.Peer // upserts
	bad  bool        // the stored record no longer parses
}

// applySync applies the due peers: removals, then (unless removalsOnly)
// upserts, each through Engine.Apply with read-back. It returns the time
// until the next retry.
func (p *processor) applySync(ctx context.Context, removalsOnly bool) time.Duration {
	s := p.sync
	p.mu.Lock()
	defer p.mu.Unlock()
	removals, upserts, err := p.st.PendingSyncWork()
	if err != nil {
		p.log.Warn("sync work unreadable", slog.String("error", err.Error()))
		return syncMaxWait
	}
	if removalsOnly {
		upserts = nil
	}
	now := p.clock()
	next := syncMaxWait
	isDue := func(id string) bool {
		d, ok := s.due[id]
		if !ok || !now.Before(d) {
			return true
		}
		next = min(next, d.Sub(now))
		return false
	}
	var rem, ups []syncItem
	for _, w := range removals {
		if len(rem) < syncRound && isDue(w.ID) {
			rem = append(rem, syncItem{w: w})
		}
	}
	for _, w := range upserts {
		if len(rem)+len(ups) >= syncRound || !isDue(w.ID) {
			continue
		}
		it := syncItem{w: w}
		peer, err := desiredPeer(w.ID, *w.Desired)
		if err != nil {
			it.bad = true
		}
		it.peer = peer
		ups = append(ups, it)
	}
	if len(rem)+len(ups) == 0 {
		return next
	}
	if len(rem)+len(ups) >= syncRound {
		next = 0 // more work waits
	}
	var outs []store.SyncOutcome
	view, err := p.eng.Inspect(ctx)
	if err == nil && (view == nil || view.Fatal != "") {
		err = fmt.Errorf("%w: engine view not usable", engine.ErrUnavailable)
	}
	if err != nil {
		for _, it := range append(rem, ups...) {
			outs = append(outs, failOutcome(it.w, err))
		}
		p.recordSync(outs)
		return min(next, retryMin)
	}
	if len(rem) > 0 {
		routs, unresolved := p.applyRemovals(ctx, view, rem)
		outs = append(outs, routs...)
		if len(unresolved) > 0 {
			// A key no peer names may be one of them: the local reconcile
			// removes every such key, then the removals are confirmed.
			s.kickReconcile()
		}
	}
	if len(ups) > 0 {
		outs = append(outs, p.applyUpserts(ctx, view, ups)...)
	}
	p.recordSync(outs)
	for _, d := range s.due {
		if d.After(now) {
			next = min(next, d.Sub(now))
		}
	}
	return max(next, 0)
}

func outcomeOf(w store.SyncWork) store.SyncOutcome {
	o := store.SyncOutcome{ID: w.ID, Generation: w.State.Generation, Op: w.State.Op}
	// An upsert in the removal phase only drops an old key.
	o.Cleanup = w.State.Op == store.OpUpsert && w.Desired == nil
	return o
}

func failOutcome(w store.SyncWork, err error) store.SyncOutcome {
	o := outcomeOf(w)
	o.Retryable, o.Reason = true, reasonOf(err)
	return o
}

// reasonOf maps an engine error to a short code.
func reasonOf(err error) string {
	switch {
	case errors.Is(err, engine.ErrUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return reasonEngineUnavailable
	case errors.Is(err, engine.ErrPrecondition):
		return reasonEnginePrecond
	case errors.Is(err, engine.ErrInvalid):
		return reasonEngineInvalid
	}
	return reasonEngineError
}

// applyRemovals takes the keys of rem out of every engine. A removal is
// ok only when the read-back holds the key nowhere (Engine.Apply reports a
// failure otherwise). A removal whose key nobody knows (neither the
// Directory nor the engine's memory names it) is ok only when the engines,
// as just read, hold no key that no peer names: otherwise that key may be
// this peer's, so it is not confirmed (retryable, engine_unconfirmed) and
// is in unresolved. p.mu must be held.
func (p *processor) applyRemovals(ctx context.Context, view *engine.View, rem []syncItem) (outs []store.SyncOutcome, unresolved map[string]bool) {
	r := p.removeKeys(ctx, view, rem)
	return r.outs, r.unresolved
}

// removal is what removeKeys did: the outcomes (in the order asked), the
// removals not confirmed because their key is unknown while the engines
// hold a key no peer names, the peers whose key the read-back saw go, and
// why each removal that is not ok failed.
type removal struct {
	outs       []store.SyncOutcome
	unresolved map[string]bool
	removed    map[string]bool
	errs       map[string]error
}

// removeKeys is applyRemovals with the details a mailbox RevokePeer
// answers with. p.mu must be held.
func (p *processor) removeKeys(ctx context.Context, view *engine.View, rem []syncItem) removal {
	p.flushUsage(ctx) // the removed peers' last counters
	ids := make([]string, len(rem))
	for i, it := range rem {
		ids[i] = it.w.ID
	}
	r := removal{removed: map[string]bool{}, errs: map[string]error{}}
	out, err := p.eng.Apply(ctx, view, nil, ids)
	if err == nil {
		r.unresolved = p.unresolvedRemovals(ctx, rem, out)
		for _, id := range out.RemovedIDs {
			r.removed[id] = true
		}
	}
	r.outs = make([]store.SyncOutcome, 0, len(rem))
	for _, it := range rem {
		o := outcomeOf(it.w)
		switch {
		case err != nil:
			o, r.errs[it.w.ID] = failOutcome(it.w, err), err
		case out.Failed[it.w.ID] != nil:
			o, r.errs[it.w.ID] = failOutcome(it.w, out.Failed[it.w.ID]), out.Failed[it.w.ID]
		case r.unresolved[it.w.ID]:
			o.Retryable, o.Reason = true, reasonEngineUnconfirmed
			r.errs[it.w.ID] = fmt.Errorf("%w: the peer's key is unknown and the engines hold a key no peer names; the removal is confirmed after the local reconcile", engine.ErrUnavailable)
		default:
			o.OK = true
		}
		if !o.OK {
			p.log.Warn("peer removal not confirmed; retrying", slog.String("peer_id", it.w.ID), slog.Uint64("generation", it.w.State.Generation),
				slog.String("reason", o.Reason))
		}
		r.outs = append(r.outs, o)
	}
	return r
}

// unresolvedRemovals returns the removals of rem that removed nothing and
// whose key the Directory does not know, when the engines hold a key no
// peer names (Clients reads the state Apply just read back). p.mu must be
// held.
func (p *processor) unresolvedRemovals(ctx context.Context, rem []syncItem, out *engine.Outcome) map[string]bool {
	dir := NewDirectory(p.st)
	var unknown []string
	for _, it := range rem {
		if out.Failed[it.w.ID] != nil || slices.Contains(out.RemovedIDs, it.w.ID) {
			continue
		}
		if _, ok, err := dir.Peer(it.w.ID); err == nil && ok {
			continue // the key is known and was not held
		}
		unknown = append(unknown, it.w.ID)
	}
	if len(unknown) == 0 {
		return nil
	}
	_, owners, err := p.eng.Clients(ctx)
	foreign := err != nil
	for _, owner := range owners {
		foreign = foreign || owner == ""
	}
	if !foreign {
		return nil
	}
	m := make(map[string]bool, len(unknown))
	for _, id := range unknown {
		m[id] = true
	}
	return m
}

// applyUpserts puts ups into the engine; each is ok only when the
// read-back holds it exactly at its generation. p.mu must be held.
func (p *processor) applyUpserts(ctx context.Context, view *engine.View, ups []syncItem) []store.SyncOutcome {
	var peers []engine.Peer
	outs := make([]store.SyncOutcome, 0, len(ups))
	flush := false
	for _, it := range ups {
		if it.bad {
			o := outcomeOf(it.w)
			o.Reason = store.ReasonInvalidPeer
			outs = append(outs, o)
			continue
		}
		if applied, _, err := p.st.PeerState(it.w.ID); err == nil && applied != nil {
			flush = true // a changed peer may be re-created
		}
		peers = append(peers, it.peer)
	}
	if len(peers) == 0 {
		return outs
	}
	if flush {
		p.flushUsage(ctx)
	}
	out, err := p.eng.Apply(ctx, view, peers, nil)
	if err == nil {
		if e := p.st.NewUsageEpoch(out.Recreated...); e != nil {
			p.log.Warn("usage epochs not recorded", slog.String("error", e.Error()))
		}
	}
	for _, it := range ups {
		if it.bad {
			continue
		}
		o := outcomeOf(it.w)
		switch gen, ok := out.Applied[it.w.ID]; {
		case err != nil:
			o = failOutcome(it.w, err)
		case ok && gen == it.peer.Generation:
			o.OK, o.Engine = true, it.peer.Engine
		case out.Failed[it.w.ID] != nil:
			o = failOutcome(it.w, out.Failed[it.w.ID])
		default:
			o.Retryable, o.Reason = true, reasonEngineUnconfirmed
		}
		if !o.OK {
			p.log.Warn("peer not applied; retrying", slog.String("peer_id", it.w.ID), slog.Uint64("generation", it.w.State.Generation),
				slog.String("reason", o.Reason))
		}
		outs = append(outs, o)
	}
	return outs
}

// recordSync records outcomes and schedules the retries. p.mu must be held.
func (p *processor) recordSync(outs []store.SyncOutcome) {
	if len(outs) == 0 {
		return
	}
	s := p.sync
	recorded, err := p.st.RecordSyncOutcomes(outs, p.now())
	if err != nil {
		p.log.Error("sync outcomes not recorded; retrying", slog.String("error", err.Error()))
		for _, o := range outs {
			s.due[o.ID] = p.clock().Add(retryMin)
		}
		return
	}
	done := map[string]bool{}
	for _, id := range recorded {
		done[id] = true
	}
	for _, o := range outs {
		switch {
		case o.OK:
			delete(s.due, o.ID)
			if !o.Cleanup {
				p.retryDone(o.ID)
			}
		case o.Retryable:
			attempts := 1
			if ps, err := p.st.SyncPeerState(o.ID); err == nil && ps != nil {
				attempts = max(ps.Attempts, 1)
			}
			s.due[o.ID] = p.clock().Add(retryDelay(attempts, p.jitter))
		default:
			delete(s.due, o.ID)
		}
		if !done[o.ID] && !o.Cleanup {
			delete(s.due, o.ID) // replaced by a newer PeerSync meanwhile
		}
	}
}

// reportSync sends the unreported outcomes as PeerApplyStatus events, as
// many as the bucket allows now; it returns how long until the next one
// fits (0: nothing left, or no stream). It never waits itself, so the
// apply loop stays responsive while a large backlog drains.
func (a *Agent) reportSync(ctx context.Context) time.Duration {
	s := a.proc.sync
	// Resume where the last round stopped for the bucket, and read from the
	// start once more after reaching the end (an outcome recorded meanwhile
	// may sort before the resume point).
	wrapped := s.reportAfter == ""
	for {
		reps, err := a.o.Store.UnreportedSyncAfter(s.reportAfter, maxBatch)
		if err != nil {
			a.log.Warn("sync outcomes unreadable", slog.String("error", err.Error()))
			return 0
		}
		if len(reps) > 0 {
			if ok, wait := s.pace.take(a.proc.clock(), len(reps), 0); !ok {
				return wait
			}
			if !a.trySend(ctx, applyEvent(s.nodeID, reps)) {
				s.reportAfter = ""
				return 0 // no stream: sent again when one opens
			}
			if err := a.o.Store.MarkSyncReported(reps, a.now()); err != nil {
				a.log.Warn("sync outcomes not marked reported", slog.String("error", err.Error()))
				s.reportAfter = ""
				return 0
			}
		}
		if len(reps) == maxBatch {
			s.reportAfter = reps[len(reps)-1].ID
			continue
		}
		s.reportAfter = ""
		if wrapped {
			return 0
		}
		wrapped = true
	}
}

// applyEvent is one PeerApplyStatus event with the outcomes reps (at most
// maxBatch).
func applyEvent(nodeID string, reps []store.SyncReport) *agentv1.ConnectRequest {
	msg := &agentv1.PeerApplyStatus{NodeId: nodeID, Results: make([]*agentv1.PeerApplyResult, 0, len(reps))}
	for _, r := range reps {
		res := &agentv1.PeerApplyResult{PeerId: r.ID, Generation: r.State.Generation, Op: agentv1.PeerApplyOp_PEER_APPLY_OP_UPSERT,
			Ok: r.State.Status == store.StatusApplied}
		if r.State.Op == store.OpRemove {
			res.Op = agentv1.PeerApplyOp_PEER_APPLY_OP_REMOVE
		}
		if !res.Ok {
			res.Retryable, res.Reason = r.State.Retryable, truncate(r.State.LastError, 64)
		}
		msg.Results = append(msg.Results, res)
	}
	return &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
		Event: &agentv1.Event_PeerApply{PeerApply: msg}}}}
}

// resendSync marks every outcome unreported and wakes the apply loop, so
// a new stream gets them all (results the old one queued may be lost).
func (a *Agent) resendSync() {
	if err := a.o.Store.UnreportAllSync(); err != nil {
		a.log.Warn("sync bookkeeping failed", slog.String("error", err.Error()))
	}
	a.proc.sync.kick()
}

// syncRestored records the outcome of a local restore or retry for peers
// on the sync path: an upsert read back at its generation is applied;
// a desired peer that failed becomes a failed upsert (reported, retried
// by the apply loop). Nothing changes on a node that never synced.
// p.mu must be held.
func (p *processor) syncRestored(out *engine.Outcome, scope []engine.Peer) {
	s := p.sync
	if s == nil || out == nil {
		return
	}
	c, _, err := p.st.SyncCursor(s.nodeID)
	if err != nil || c.NodeID != s.nodeID {
		return
	}
	applied := map[string]uint64{}
	failed := map[string]store.SyncOutcome{}
	for _, d := range scope {
		if gen, ok := out.Applied[d.ID]; ok && gen == d.Generation {
			applied[d.ID] = gen
			continue
		}
		reason := reasonEngineUnconfirmed
		if ferr := out.Failed[d.ID]; ferr != nil {
			reason = reasonOf(ferr)
		}
		failed[d.ID] = store.SyncOutcome{ID: d.ID, Generation: d.Generation, Op: store.OpUpsert, Retryable: true, Reason: reason}
	}
	if err := p.st.RecordRestored(applied, failed, p.now()); err != nil {
		p.log.Warn("restored peers not recorded for sync", slog.String("error", err.Error()))
		return
	}
	if len(applied)+len(failed) > 0 {
		s.kick()
	}
}
