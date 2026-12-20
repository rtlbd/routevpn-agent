package agent

// Peer commands on the direct AmneziaWG engine (ENGINE_BACKEND=awg). The
// engine keeps no peer across its own restart, so the Core's desired peers
// are written to the store (fsynced) before the engine is touched, and the
// engine is restored from them (local.go). The 3x-ui path (commands.go,
// batch.go) is unchanged.
//
// Write order (phase 1 contract, section C):
//   - EnsurePeer: fence, PutDesired, Engine.Ensure, SetApplied, OK. A
//     failed engine change keeps the desired record, and the peer goes to
//     the retry loop.
//   - RevokePeer: fence, Engine.Remove, RevokeDesired (desired and applied
//     deleted, tombstone raised, one transaction).
//   - Reconcile: PutDesiredSet (the whole set, marked complete), then
//     Engine.Reconcile.
//
// Fencing: an EnsurePeer not above the tombstone, or below the applied or
// desired generation, changes nothing; so does a RevokePeer below the
// desired generation (an older revocation never deletes a newer peer).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// desiredOf reads a peer's desired record; a corrupt one counts as absent.
func (p *processor) desiredOf(peerID string) (*store.Desired, error) {
	d, err := p.st.Desired(peerID)
	if errors.Is(err, store.ErrCorrupt) {
		p.log.Warn("desired record unreadable; treated as removed", slog.String("peer_id", peerID))
		return nil, nil
	}
	return d, err
}

func revokeOK(id string, removed bool) *agentv1.CommandResult {
	return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
		Result: &agentv1.CommandResult_RevokePeer{RevokePeer: &agentv1.RevokePeerResult{Removed: removed}}}
}

// ensureFence tells whether an EnsurePeer of peer must change nothing, and
// the generation to answer with.
func (p *processor) ensureFence(peer engine.Peer, applied *store.Applied, tomb *store.Tombstone, desired *store.Desired) (bool, uint64) {
	current := uint64(0)
	if applied != nil {
		current = applied.Generation
	}
	if tomb != nil && peer.Generation <= tomb.Generation {
		p.log.Info("EnsurePeer below the tombstone ignored", slog.String("peer_id", peer.ID),
			slog.Uint64("generation", peer.Generation), slog.Uint64("tombstone", tomb.Generation))
		return true, current
	}
	if peer.Generation < current || (desired != nil && peer.Generation < desired.Generation) {
		return true, current
	}
	return false, current
}

// keyChanged: the engine may hold the peer under its old key, which only
// the old desired record names. It is removed first, while the directory
// still maps it to the peer.
func keyChanged(desired *store.Desired, peer engine.Peer) bool {
	return desired != nil && !bytes.Equal(desired.PublicKey, peer.PublicKey)
}

func (p *processor) ensureAWG(ctx context.Context, id string, view *engine.View, pp *agentv1.Peer, now time.Time) *agentv1.CommandResult {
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
	desired, err := p.desiredOf(peer.ID)
	if err != nil {
		return failure(id, err)
	}
	if fenced, current := p.ensureFence(peer, applied, tomb, desired); fenced {
		return ensureOK(id, current)
	}
	if applied != nil || keyChanged(desired, peer) {
		p.flushUsage(ctx)
	}
	if keyChanged(desired, peer) {
		if _, err := p.eng.Remove(ctx, peer.ID); err != nil {
			p.log.Warn("EnsurePeer failed: the old key could not be removed", slog.String("peer_id", peer.ID), slog.String("error", err.Error()))
			return failure(id, err)
		}
	}
	if err := p.st.PutDesired(peer.ID, desiredRecord(peer, now)); err != nil {
		return failure(id, err)
	}
	created, err := p.eng.Ensure(ctx, view, peer)
	if created {
		if e := p.st.NewUsageEpoch(peer.ID); e != nil {
			p.log.Warn("usage epoch not recorded", slog.String("peer_id", peer.ID), slog.String("error", e.Error()))
		}
	}
	if err != nil {
		p.log.Warn("EnsurePeer failed; retrying locally", slog.String("peer_id", peer.ID), slog.String("error", err.Error()))
		p.scheduleRetry(peer.ID)
		return failure(id, err)
	}
	if err := p.st.SetApplied(peer.ID, store.Applied{Generation: peer.Generation, Engine: peer.Engine, At: now}); err != nil {
		return failure(id, err)
	}
	p.retryDone(peer.ID)
	p.log.Info("peer applied", slog.String("peer_id", peer.ID), slog.String("engine", peer.Engine),
		slog.Uint64("generation", peer.Generation), slog.Bool("created", created))
	return ensureOK(id, peer.Generation)
}

func (p *processor) revokeAWG(ctx context.Context, id string, r *agentv1.RevokePeer, now time.Time) *agentv1.CommandResult {
	peerID := r.GetPeerId()
	if !engine.ValidPeerID(peerID) {
		return failure(id, fmt.Errorf("%w: peer_id %q is not a canonical UUID", engine.ErrInvalid, peerID))
	}
	if r.GetGeneration() == 0 {
		return failure(id, fmt.Errorf("%w: generation must be at least 1", engine.ErrInvalid))
	}
	desired, err := p.desiredOf(peerID)
	if err != nil {
		return failure(id, err)
	}
	if desired != nil && r.GetGeneration() < desired.Generation {
		p.log.Info("RevokePeer below the desired generation ignored", slog.String("peer_id", peerID),
			slog.Uint64("generation", r.GetGeneration()), slog.Uint64("desired", desired.Generation))
		return revokeOK(id, false)
	}
	p.flushUsage(ctx)
	removed, err := p.eng.Remove(ctx, peerID)
	if err != nil {
		p.log.Warn("RevokePeer failed", slog.String("peer_id", peerID), slog.String("error", err.Error()))
		return failure(id, err)
	}
	if err := p.st.RevokeDesired(peerID, r.GetGeneration(), now); err != nil {
		return failure(id, err)
	}
	p.retryDone(peerID)
	p.log.Info("peer revoked", slog.String("peer_id", peerID), slog.Uint64("generation", r.GetGeneration()), slog.Bool("removed", removed))
	return revokeOK(id, removed)
}

func (p *processor) reconcileAWG(ctx context.Context, id string, view *engine.View, r *agentv1.Reconcile) *agentv1.CommandResult {
	tombs, err := p.st.Tombstones()
	if err != nil {
		return failure(id, err)
	}
	now := p.now()
	var desired []engine.Peer
	var notes []string
	skipped := 0
	set := map[string]store.Desired{}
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
		if _, dup := set[peer.ID]; dup {
			notes = append(notes, fmt.Sprintf("%s: listed twice", peer.ID))
			continue
		}
		desired = append(desired, peer)
		set[peer.ID] = desiredRecord(peer, now)
	}
	// The whole set, before the engine: from now on a restore makes the
	// engine equal to it.
	if err := p.st.PutDesiredSet(set, true); err != nil {
		return failure(id, err)
	}
	p.flushUsage(ctx)
	out, err := p.eng.Reconcile(ctx, view, desired)
	if err != nil {
		p.log.Warn("Reconcile failed; retrying the peers locally", slog.String("snapshot_id", r.GetSnapshotId()), slog.String("error", err.Error()))
		p.retryOnly(desired, nil)
		return failure(id, err)
	}
	byID := map[string]engine.Peer{}
	for _, d := range desired {
		byID[d.ID] = d
	}
	res := &agentv1.ReconcileResult{Created: uint32(out.Created), Updated: uint32(out.Updated), Removed: uint32(out.Removed)} //nolint:gosec // bounded by the desired set
	applied := map[string]store.Applied{}
	for _, pid := range sortedKeys(out.Applied) {
		gen := out.Applied[pid]
		applied[pid] = store.Applied{Generation: gen, Engine: byID[pid].Engine, At: now}
		res.Applied = append(res.Applied, &agentv1.AppliedPeer{PeerId: pid, Generation: gen})
	}
	if err := p.st.SetAppliedMany(applied); err != nil {
		return failure(id, err)
	}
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
	p.retryOnly(desired, out.Applied)
	failedIDs := sortedKeys(out.Failed)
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

// retryOnly makes the retry set the desired peers that are not applied at
// their generation: everything else leaves it.
func (p *processor) retryOnly(desired []engine.Peer, applied map[string]uint64) {
	want := map[string]bool{}
	for _, d := range desired {
		if gen, ok := applied[d.ID]; !ok || gen != d.Generation {
			want[d.ID] = true
		}
	}
	for id := range p.retry {
		if !want[id] {
			delete(p.retry, id)
		}
	}
	for _, id := range sortedKeys(want) {
		if _, ok := p.retry[id]; !ok {
			p.scheduleRetry(id)
		}
	}
}

// applyBatchAWG is applyBatch for the direct engine: the same per-command
// results, with the desired records written before the engine change.
func (p *processor) applyBatchAWG(ctx context.Context, cmds []*agentv1.ConnectResponse, todo []int, res []*agentv1.CommandResult, view *engine.View, now time.Time) {
	type ensureItem struct {
		i    int
		peer engine.Peer
	}
	type revokeItem struct {
		i   int
		id  string
		gen uint64
	}
	var ensures []ensureItem
	var revokes []revokeItem
	var rekeyed []string
	flush := false
	for _, i := range todo {
		id := cmds[i].GetCommandId()
		switch c := cmds[i].GetCommand().(type) {
		case *agentv1.ConnectResponse_EnsurePeer:
			pp := c.EnsurePeer.GetPeer()
			peer, err := engine.ParsePeer(pp.GetPeerId(), pp.GetPublicKey(), pp.GetAllowedIps(), pp.GetGeneration(), pp.GetEngineId())
			if err != nil {
				res[i] = failure(id, err)
				continue
			}
			applied, tomb, err := p.st.PeerState(peer.ID)
			if err != nil {
				res[i] = failure(id, err)
				continue
			}
			desired, err := p.desiredOf(peer.ID)
			if err != nil {
				res[i] = failure(id, err)
				continue
			}
			if fenced, current := p.ensureFence(peer, applied, tomb, desired); fenced {
				res[i] = ensureOK(id, current)
				continue
			}
			if applied != nil {
				flush = true
			}
			if keyChanged(desired, peer) {
				rekeyed = append(rekeyed, peer.ID)
				flush = true
			}
			ensures = append(ensures, ensureItem{i, peer})
		case *agentv1.ConnectResponse_RevokePeer:
			desired, err := p.desiredOf(c.RevokePeer.GetPeerId())
			if err != nil {
				res[i] = failure(id, err)
				continue
			}
			if desired != nil && c.RevokePeer.GetGeneration() < desired.Generation {
				p.log.Info("RevokePeer below the desired generation ignored", slog.String("peer_id", c.RevokePeer.GetPeerId()),
					slog.Uint64("generation", c.RevokePeer.GetGeneration()), slog.Uint64("desired", desired.Generation))
				res[i] = revokeOK(id, false)
				continue
			}
			revokes = append(revokes, revokeItem{i, c.RevokePeer.GetPeerId(), c.RevokePeer.GetGeneration()})
			flush = true
		}
	}
	if len(ensures) == 0 && len(revokes) == 0 {
		return
	}
	if flush {
		p.flushUsage(ctx)
	}
	if len(rekeyed) > 0 {
		// Old keys first, while the directory still names them.
		out, err := p.eng.Apply(ctx, view, nil, rekeyed)
		if err == nil {
			for _, pid := range rekeyed {
				if ferr := out.Failed[pid]; ferr != nil && err == nil {
					err = ferr
				}
			}
		}
		if err != nil {
			p.log.Warn("EnsurePeer failed: old keys could not be removed", slog.Int("peers", len(rekeyed)), slog.String("error", err.Error()))
			kept := ensures[:0]
			for _, e := range ensures {
				if slices.Contains(rekeyed, e.peer.ID) {
					res[e.i] = failure(cmds[e.i].GetCommandId(), err)
					continue
				}
				kept = append(kept, e)
			}
			ensures = kept
		}
	}
	records := map[string]store.Desired{}
	for _, e := range ensures {
		records[e.peer.ID] = desiredRecord(e.peer, now)
	}
	if err := p.st.PutDesiredMany(records); err != nil {
		for _, e := range ensures {
			res[e.i] = failure(cmds[e.i].GetCommandId(), err)
		}
		ensures = nil
	}
	if len(ensures) == 0 && len(revokes) == 0 {
		return
	}
	peers := make([]engine.Peer, len(ensures))
	for k, e := range ensures {
		peers[k] = e.peer
	}
	ids := make([]string, len(revokes))
	for k, r := range revokes {
		ids[k] = r.id
	}
	out, err := p.eng.Apply(ctx, view, peers, ids)
	if err != nil {
		p.log.Warn("peer commands failed", slog.Int("ensure", len(ensures)), slog.Int("revoke", len(revokes)), slog.String("error", err.Error()))
		for _, e := range ensures {
			p.scheduleRetry(e.peer.ID)
			res[e.i] = failure(cmds[e.i].GetCommandId(), err)
		}
		for _, r := range revokes {
			res[r.i] = failure(cmds[r.i].GetCommandId(), err)
		}
		return
	}
	for _, e := range ensures {
		id := cmds[e.i].GetCommandId()
		recreated := slices.Contains(out.Recreated, e.peer.ID)
		if recreated {
			if err := p.st.NewUsageEpoch(e.peer.ID); err != nil {
				p.log.Warn("usage epoch not recorded", slog.String("peer_id", e.peer.ID), slog.String("error", err.Error()))
			}
		}
		if ferr := out.Failed[e.peer.ID]; ferr != nil {
			p.log.Warn("EnsurePeer failed; retrying locally", slog.String("peer_id", e.peer.ID), slog.String("error", ferr.Error()))
			p.scheduleRetry(e.peer.ID)
			res[e.i] = failure(id, ferr)
			continue
		}
		gen, ok := out.Applied[e.peer.ID]
		if !ok {
			p.scheduleRetry(e.peer.ID)
			res[e.i] = failure(id, fmt.Errorf("%w: the engine does not hold the peer as sent", engine.ErrPrecondition))
			continue
		}
		if err := p.st.SetApplied(e.peer.ID, store.Applied{Generation: gen, Engine: e.peer.Engine, At: now}); err != nil {
			res[e.i] = failure(id, err)
			continue
		}
		p.retryDone(e.peer.ID)
		p.log.Info("peer applied", slog.String("peer_id", e.peer.ID), slog.String("engine", e.peer.Engine),
			slog.Uint64("generation", gen), slog.Bool("created", recreated))
		res[e.i] = ensureOK(id, gen)
	}
	for _, r := range revokes {
		id := cmds[r.i].GetCommandId()
		if ferr := out.Failed[r.id]; ferr != nil {
			p.log.Warn("RevokePeer failed", slog.String("peer_id", r.id), slog.String("error", ferr.Error()))
			res[r.i] = failure(id, ferr)
			continue
		}
		removed := slices.Contains(out.RemovedIDs, r.id)
		if err := p.st.RevokeDesired(r.id, r.gen, now); err != nil {
			res[r.i] = failure(id, err)
			continue
		}
		p.retryDone(r.id)
		p.log.Info("peer revoked", slog.String("peer_id", r.id), slog.Uint64("generation", r.gen), slog.Bool("removed", removed))
		res[r.i] = revokeOK(id, removed)
	}
	p.log.Info("peer commands applied together", slog.Int("ensure", len(ensures)), slog.Int("revoke", len(revokes)),
		slog.Int("created", out.Created), slog.Int("updated", out.Updated), slog.Int("removed", out.Removed))
}
