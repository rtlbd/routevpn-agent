package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// Engine is what the Agent needs from an engine adapter (engine.XUI).
type Engine interface {
	Inspect(ctx context.Context) (*engine.View, error)
	Ensure(ctx context.Context, v *engine.View, p engine.Peer) (created bool, err error)
	Remove(ctx context.Context, peerID string) (removed bool, err error)
	Reconcile(ctx context.Context, v *engine.View, desired []engine.Peer) (*engine.Outcome, error)
	Apply(ctx context.Context, v *engine.View, ensure []engine.Peer, remove []string) (*engine.Outcome, error)
	Clients(ctx context.Context) (map[string]*engine.Current, map[string]string, error)
	Handshakes(ctx context.Context, v *engine.View) ([]engine.Handshake, map[int]engine.DeviceEvent, error)
	// SetEngine and PrivateKey serve the Core-managed engine settings
	// (engines.go).
	SetEngine(ctx context.Context, e *engine.Info, private []byte, params map[string]string) error
	PrivateKey(ctx context.Context, e *engine.Info) ([]byte, error)
}

// replayTTL is how long a result is kept for a repeated command_id.
const replayTTL = 10 * time.Minute

// maxMessage bounds CommandResult.message (the Core stores 500 characters).
const maxMessage = 500

type cached struct {
	res *agentv1.CommandResult
	at  time.Time
}

// processor applies commands one at a time, in the order received.
type processor struct {
	eng Engine
	st  *store.Store
	log *slog.Logger
	now func() time.Time

	// mu serialises commands and usage readings: a reading taken before a
	// client is re-created must not be recorded in the new usage epoch.
	mu    sync.Mutex
	cache map[string]cached
	// flush reports current usage; it runs (with mu held) before a command
	// that can remove or re-create clients, whose counters would be lost.
	flush func(context.Context)

	// seal and nodeID open and seal engine server keys (engines.go); nil
	// and "" leave the engine commands refused.
	seal   *sealing.Key
	nodeID string
	// onEngineChange runs (with mu held) after an engine's settings
	// changed, so the next heartbeat reports them.
	onEngineChange func(context.Context)
	// restoreFailed is when restoring an engine last failed.
	restoreFailed map[string]time.Time

	// awg is set with ENGINE_BACKEND=awg: peer commands keep the desired
	// peers in the store (awgcommands.go), and local is the engine's
	// restore interface (local.go).
	awg   bool
	local LocalEngine
	// retry holds the peers whose engine change failed (awg), by peer ID.
	retry map[string]*retryState
	// clock is the node's own clock (retry scheduling); now is the Core's.
	clock func() time.Time
	// sync is the revision sync state (sync.go), set with
	// ENGINE_BACKEND=awg only.
	sync *syncer
	// jitter returns a uniform duration in [0, d] (tests replace it).
	jitter func(d time.Duration) time.Duration
}

func (p *processor) flushUsage(ctx context.Context) {
	if p.flush != nil {
		p.flush(ctx)
	}
}

func newProcessor(eng Engine, st *store.Store, log *slog.Logger, now func() time.Time) *processor {
	return &processor{eng: eng, st: st, log: log, now: now, cache: map[string]cached{}}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func statusOf(err error) agentv1.CommandStatus {
	switch {
	case err == nil:
		return agentv1.CommandStatus_COMMAND_STATUS_OK
	case errors.Is(err, engine.ErrInvalid):
		return agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT
	case errors.Is(err, engine.ErrPrecondition):
		return agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION
	case errors.Is(err, engine.ErrUnavailable), errors.Is(err, context.DeadlineExceeded):
		return agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE
	}
	return agentv1.CommandStatus_COMMAND_STATUS_INTERNAL
}

func failure(id string, err error) *agentv1.CommandResult {
	return &agentv1.CommandResult{CommandId: id, Status: statusOf(err), Message: truncate(err.Error(), maxMessage)}
}

// handle applies one command and returns its result. It never panics on
// bad input: every malformed command gets INVALID_ARGUMENT. A PeerSync
// goes to the revision sync (sync.go) before anything else: it has no
// deadline, needs no engine and never waits for the processor's lock.
func (p *processor) handle(ctx context.Context, cmd *agentv1.ConnectResponse) *agentv1.CommandResult {
	if cmd.GetPeerSync() != nil && p.sync != nil {
		return p.sync.handle(cmd)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	p.pruneCache(now)
	id := cmd.GetCommandId()
	if id == "" {
		return &agentv1.CommandResult{Status: agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, Message: "command without command_id"}
	}
	if c, ok := p.cache[id]; ok {
		p.log.Debug("command replayed; returning the cached result", slog.String("command_id", id))
		return c.res
	}
	var res *agentv1.CommandResult
	if cmd.GetPeerSync() != nil {
		// Without peersync.v1 (3x-ui): refused, nothing applied.
		res = &agentv1.CommandResult{Status: agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT,
			Message: "PeerSync needs the capability " + CapPeerSync + " (ENGINE_BACKEND=awg)"}
	} else {
		res = p.apply(ctx, cmd, now)
	}
	res.CommandId = id
	p.cache[id] = cached{res: res, at: now}
	return res
}

// pruneCache drops results older than replayTTL. p.mu must be held.
func (p *processor) pruneCache(now time.Time) {
	for id, c := range p.cache {
		if now.Sub(c.at) > replayTTL {
			delete(p.cache, id)
		}
	}
}

func (p *processor) apply(ctx context.Context, cmd *agentv1.ConnectResponse, now time.Time) *agentv1.CommandResult {
	id := cmd.GetCommandId()
	// The Core stops waiting at the deadline and retries with a new
	// command. Applying a stale command late (a reconciliation snapshot
	// in particular) could undo newer state, so it is refused.
	if d := cmd.GetDeadline(); d != nil && now.After(d.AsTime()) {
		return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE,
			Message: "the command's deadline passed before the Agent could apply it"}
	}
	// A malformed command is a permanent failure whatever the panel's
	// state, so it is checked before the panel is read.
	if err := precheck(cmd); err != nil {
		return failure(id, err)
	}
	if peerCommand(cmd) {
		// A mailbox peer command: the older sync store must not undo it.
		if err := p.leaveSync(ctx); err != nil {
			// Still synced: a revocation is carried out as a sync removal;
			// EnsurePeer and Reconcile are refused.
			if r := cmd.GetRevokePeer(); r != nil {
				return p.revokeSynced(ctx, []string{id}, []*agentv1.RevokePeer{r}, err)[0]
			}
			return failure(id, err)
		}
	}
	view, err := p.eng.Inspect(ctx)
	if err != nil {
		return failure(id, err)
	}
	if view == nil {
		return failure(id, fmt.Errorf("%w: no panel view", engine.ErrUnavailable))
	}
	if view.Fatal != "" {
		return failure(id, fmt.Errorf("%w: %s", engine.ErrPrecondition, view.Fatal))
	}
	switch c := cmd.GetCommand().(type) {
	case *agentv1.ConnectResponse_EnsurePeer:
		if p.awg {
			return p.ensureAWG(ctx, id, view, c.EnsurePeer.GetPeer(), now)
		}
		return p.ensure(ctx, id, view, c.EnsurePeer.GetPeer(), now)
	case *agentv1.ConnectResponse_RevokePeer:
		if p.awg {
			return p.revokeAWG(ctx, id, c.RevokePeer, now)
		}
		return p.revoke(ctx, id, c.RevokePeer, now)
	case *agentv1.ConnectResponse_Reconcile:
		if p.awg {
			return p.reconcileAWG(ctx, id, view, c.Reconcile)
		}
		return p.reconcile(ctx, id, view, c.Reconcile)
	case *agentv1.ConnectResponse_EnsureEngine:
		return p.ensureEngine(ctx, id, view, c.EnsureEngine, now)
	case *agentv1.ConnectResponse_ExportEngineKey:
		return p.exportEngineKey(ctx, id, view, c.ExportEngineKey)
	}
	return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, Message: "unknown command"}
}

// peerCommand tells a mailbox peer command (EnsurePeer, RevokePeer,
// Reconcile) from the others.
func peerCommand(cmd *agentv1.ConnectResponse) bool {
	switch cmd.GetCommand().(type) {
	case *agentv1.ConnectResponse_EnsurePeer, *agentv1.ConnectResponse_RevokePeer, *agentv1.ConnectResponse_Reconcile:
		return true
	}
	return false
}

// precheck validates what a command says without reading the panel.
func precheck(cmd *agentv1.ConnectResponse) error {
	switch c := cmd.GetCommand().(type) {
	case *agentv1.ConnectResponse_EnsurePeer:
		pp := c.EnsurePeer.GetPeer()
		if pp == nil {
			return fmt.Errorf("%w: EnsurePeer without a peer", engine.ErrInvalid)
		}
		_, err := engine.ParsePeer(pp.GetPeerId(), pp.GetPublicKey(), pp.GetAllowedIps(), pp.GetGeneration(), pp.GetEngineId())
		return err
	case *agentv1.ConnectResponse_RevokePeer:
		if !engine.ValidPeerID(c.RevokePeer.GetPeerId()) {
			return fmt.Errorf("%w: peer_id %q is not a canonical UUID", engine.ErrInvalid, c.RevokePeer.GetPeerId())
		}
		if c.RevokePeer.GetGeneration() == 0 {
			return fmt.Errorf("%w: generation must be at least 1", engine.ErrInvalid)
		}
	case *agentv1.ConnectResponse_EnsureEngine, *agentv1.ConnectResponse_ExportEngineKey:
		return precheckEngine(cmd)
	}
	return nil
}

func (p *processor) ensure(ctx context.Context, id string, view *engine.View, pp *agentv1.Peer, now time.Time) *agentv1.CommandResult {
	if pp == nil {
		return failure(id, fmt.Errorf("%w: EnsurePeer without a peer", engine.ErrInvalid))
	}
	peer, err := engine.ParsePeer(pp.GetPeerId(), pp.GetPublicKey(), pp.GetAllowedIps(), pp.GetGeneration(), pp.GetEngineId())
	if err != nil {
		return failure(id, err)
	}
	applied, tomb, err := p.st.PeerState(peer.ID)
	if err != nil {
		return failure(id, err)
	}
	current := uint64(0)
	if applied != nil {
		current = applied.Generation
	}
	ok := func(gen uint64) *agentv1.CommandResult {
		return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
			Result: &agentv1.CommandResult_EnsurePeer{EnsurePeer: &agentv1.EnsurePeerResult{AppliedGeneration: gen}}}
	}
	// A revoked peer never comes back with a generation not above its
	// tombstone; an older generation never replaces a newer one. Both are
	// answered with the current state.
	if tomb != nil && peer.Generation <= tomb.Generation {
		p.log.Info("EnsurePeer below the tombstone ignored", slog.String("peer_id", peer.ID),
			slog.Uint64("generation", peer.Generation), slog.Uint64("tombstone", tomb.Generation))
		return ok(current)
	}
	if peer.Generation < current {
		return ok(current)
	}
	if applied != nil {
		p.flushUsage(ctx) // a changed peer may be moved: delete and re-create
	}
	created, err := p.eng.Ensure(ctx, view, peer)
	if created {
		// The client's traffic counters restart from zero.
		if e := p.st.NewUsageEpoch(peer.ID); e != nil {
			p.log.Warn("usage epoch not recorded", slog.String("peer_id", peer.ID), slog.String("error", e.Error()))
		}
	}
	if err != nil {
		p.log.Warn("EnsurePeer failed", slog.String("peer_id", peer.ID), slog.String("error", err.Error()))
		return failure(id, err)
	}
	if err := p.st.SetApplied(peer.ID, store.Applied{Generation: peer.Generation, Engine: peer.Engine, At: now}); err != nil {
		return failure(id, err)
	}
	p.log.Info("peer applied", slog.String("peer_id", peer.ID), slog.String("engine", peer.Engine),
		slog.Uint64("generation", peer.Generation), slog.Bool("created", created))
	return ok(peer.Generation)
}

func (p *processor) revoke(ctx context.Context, id string, r *agentv1.RevokePeer, now time.Time) *agentv1.CommandResult {
	peerID := r.GetPeerId()
	if !engine.ValidPeerID(peerID) {
		return failure(id, fmt.Errorf("%w: peer_id %q is not a canonical UUID", engine.ErrInvalid, peerID))
	}
	if r.GetGeneration() == 0 {
		return failure(id, fmt.Errorf("%w: generation must be at least 1", engine.ErrInvalid))
	}
	p.flushUsage(ctx)
	removed, err := p.eng.Remove(ctx, peerID)
	if err != nil {
		p.log.Warn("RevokePeer failed", slog.String("peer_id", peerID), slog.String("error", err.Error()))
		return failure(id, err)
	}
	if err := p.st.Revoke(peerID, r.GetGeneration(), now); err != nil {
		return failure(id, err)
	}
	p.log.Info("peer revoked", slog.String("peer_id", peerID), slog.Uint64("generation", r.GetGeneration()), slog.Bool("removed", removed))
	return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
		Result: &agentv1.CommandResult_RevokePeer{RevokePeer: &agentv1.RevokePeerResult{Removed: removed}}}
}

func (p *processor) reconcile(ctx context.Context, id string, view *engine.View, r *agentv1.Reconcile) *agentv1.CommandResult {
	tombs, err := p.st.Tombstones()
	if err != nil {
		return failure(id, err)
	}
	var desired []engine.Peer
	var notes []string
	skipped := 0
	for _, pp := range r.GetDesired() {
		peer, err := engine.ParsePeer(pp.GetPeerId(), pp.GetPublicKey(), pp.GetAllowedIps(), pp.GetGeneration(), pp.GetEngineId())
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: %v", pp.GetPeerId(), err))
			continue
		}
		if t, ok := tombs[peer.ID]; ok && peer.Generation <= t.Generation {
			skipped++
			continue
		}
		desired = append(desired, peer)
	}
	p.flushUsage(ctx)
	out, err := p.eng.Reconcile(ctx, view, desired)
	if err != nil {
		p.log.Warn("Reconcile failed", slog.String("snapshot_id", r.GetSnapshotId()), slog.String("error", err.Error()))
		return failure(id, err)
	}
	applied := map[string]store.Applied{}
	byID := map[string]engine.Peer{}
	for _, d := range desired {
		byID[d.ID] = d
	}
	now := p.now()
	res := &agentv1.ReconcileResult{Created: uint32(out.Created), Updated: uint32(out.Updated), Removed: uint32(out.Removed)} //nolint:gosec // bounded by the desired set
	ids := make([]string, 0, len(out.Applied))
	for pid := range out.Applied {
		ids = append(ids, pid)
	}
	sort.Strings(ids)
	for _, pid := range ids {
		gen := out.Applied[pid]
		applied[pid] = store.Applied{Generation: gen, Engine: byID[pid].Engine, At: now}
		res.Applied = append(res.Applied, &agentv1.AppliedPeer{PeerId: pid, Generation: gen})
	}
	if err := p.st.SetAppliedMany(applied); err != nil {
		return failure(id, err)
	}
	// The engine now holds no client for a peer outside the desired set:
	// forget those it removed and also those already gone (removed by hand,
	// or a revocation whose record was lost), which would otherwise be
	// reported as drifted, and reconciled again, forever.
	recorded, err := p.st.AllApplied()
	if err != nil {
		return failure(id, err)
	}
	forget := append([]string(nil), out.RemovedIDs...)
	for pid := range recorded {
		if _, ok := byID[pid]; !ok {
			forget = append(forget, pid)
		}
	}
	if err := p.st.Forget(forget); err != nil {
		return failure(id, err)
	}
	if err := p.st.NewUsageEpoch(out.Recreated...); err != nil {
		return failure(id, err)
	}
	failedIDs := make([]string, 0, len(out.Failed))
	for pid := range out.Failed {
		failedIDs = append(failedIDs, pid)
	}
	sort.Strings(failedIDs)
	for _, pid := range failedIDs {
		notes = append(notes, fmt.Sprintf("%s: %v", pid, out.Failed[pid]))
	}
	p.log.Info("reconciled", slog.String("snapshot_id", r.GetSnapshotId()), slog.Int("desired", len(r.GetDesired())),
		slog.Int("created", out.Created), slog.Int("updated", out.Updated), slog.Int("removed", out.Removed),
		slog.Int("applied", len(res.Applied)), slog.Int("not_applied", len(notes)), slog.Int("tombstoned", skipped))
	result := &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
		Result: &agentv1.CommandResult_Reconcile{Reconcile: res}}
	if len(notes) > 0 {
		for _, n := range notes {
			p.log.Warn("peer not applied by reconciliation", slog.String("detail", n))
		}
		result.Message = truncate(fmt.Sprintf("%d peer(s) not applied: %s", len(notes), strings.Join(notes, "; ")), maxMessage)
	}
	return result
}
