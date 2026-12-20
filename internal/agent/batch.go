package agent

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// maxBatchCommands bounds the peer commands applied together.
const maxBatchCommands = 500

// batchable tells whether a command can be applied together with others:
// EnsurePeer and RevokePeer, with the peer they are about.
func batchable(cmd *agentv1.ConnectResponse) (peerID string, ok bool) {
	switch c := cmd.GetCommand().(type) {
	case *agentv1.ConnectResponse_EnsurePeer:
		return c.EnsurePeer.GetPeer().GetPeerId(), true
	case *agentv1.ConnectResponse_RevokePeer:
		return c.RevokePeer.GetPeerId(), true
	}
	return "", false
}

// handleBatch applies several EnsurePeer and RevokePeer commands, at most
// one per peer, in one engine change (Engine.Apply). Every change of a
// 3x-ui inbound's clients resets the sessions of all of them, about 15 s
// each time (docs/3x-ui.md), so commands that arrive together cost one
// reset instead of one each. Each command gets the result handle would
// give it alone; results are in the order of cmds.
func (p *processor) handleBatch(ctx context.Context, cmds []*agentv1.ConnectResponse) []*agentv1.CommandResult {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	p.pruneCache(now)
	res := make([]*agentv1.CommandResult, len(cmds))
	var todo []int // commands that need the engine
	for i, cmd := range cmds {
		id := cmd.GetCommandId()
		switch c, ok := p.cache[id]; {
		case id == "":
			res[i] = &agentv1.CommandResult{Status: agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT, Message: "command without command_id"}
			continue
		case ok:
			p.log.Debug("command replayed; returning the cached result", slog.String("command_id", id))
			res[i] = c.res
			continue
		}
		if d := cmd.GetDeadline(); d != nil && now.After(d.AsTime()) {
			res[i] = &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE,
				Message: "the command's deadline passed before the Agent could apply it"}
		} else if err := precheck(cmd); err != nil {
			res[i] = failure(id, err)
		} else {
			todo = append(todo, i)
		}
	}
	if len(todo) > 0 {
		// Mailbox peer commands: the older sync store must not undo them.
		if err := p.leaveSync(ctx); err != nil {
			// Still synced: the revocations are carried out as sync
			// removals; the EnsurePeers are refused.
			var revs []int
			for _, i := range todo {
				if cmds[i].GetRevokePeer() != nil {
					revs = append(revs, i)
				} else {
					res[i] = failure(cmds[i].GetCommandId(), err)
				}
			}
			if len(revs) > 0 {
				ids := make([]string, len(revs))
				rs := make([]*agentv1.RevokePeer, len(revs))
				for k, i := range revs {
					ids[k], rs[k] = cmds[i].GetCommandId(), cmds[i].GetRevokePeer()
				}
				for k, r := range p.revokeSynced(ctx, ids, rs, err) {
					res[revs[k]] = r
				}
			}
		} else {
			p.applyBatch(ctx, cmds, todo, res, now)
		}
	}
	for i, cmd := range cmds {
		if id := cmd.GetCommandId(); id != "" {
			res[i].CommandId = id
			if _, ok := p.cache[id]; !ok {
				p.cache[id] = cached{res: res[i], at: now}
			}
		}
	}
	return res
}

// applyBatch fills res for the commands at todo (prechecked EnsurePeer and
// RevokePeer commands, one per peer).
func (p *processor) applyBatch(ctx context.Context, cmds []*agentv1.ConnectResponse, todo []int, res []*agentv1.CommandResult, now time.Time) {
	failAll := func(err error) {
		for _, i := range todo {
			res[i] = failure(cmds[i].GetCommandId(), err)
		}
	}
	view, err := p.eng.Inspect(ctx)
	switch {
	case err != nil:
		failAll(err)
		return
	case view == nil:
		failAll(fmt.Errorf("%w: no panel view", engine.ErrUnavailable))
		return
	case view.Fatal != "":
		failAll(fmt.Errorf("%w: %s", engine.ErrPrecondition, view.Fatal))
		return
	}
	if p.awg {
		p.applyBatchAWG(ctx, cmds, todo, res, view, now)
		return
	}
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
			current := uint64(0)
			if applied != nil {
				current = applied.Generation
			}
			// As in ensure: a revoked peer never comes back with a generation
			// not above its tombstone, and an older generation never replaces
			// a newer one.
			if (tomb != nil && peer.Generation <= tomb.Generation) || peer.Generation < current {
				if tomb != nil && peer.Generation <= tomb.Generation {
					p.log.Info("EnsurePeer below the tombstone ignored", slog.String("peer_id", peer.ID),
						slog.Uint64("generation", peer.Generation), slog.Uint64("tombstone", tomb.Generation))
				}
				res[i] = ensureOK(id, current)
				continue
			}
			if applied != nil {
				flush = true // a changed peer may be moved: delete and re-create
			}
			ensures = append(ensures, ensureItem{i, peer})
		case *agentv1.ConnectResponse_RevokePeer:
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
			p.log.Warn("EnsurePeer failed", slog.String("peer_id", e.peer.ID), slog.String("error", ferr.Error()))
			res[e.i] = failure(id, ferr)
			continue
		}
		gen, ok := out.Applied[e.peer.ID]
		if !ok {
			res[e.i] = failure(id, fmt.Errorf("%w: 3x-ui did not store the client as sent", engine.ErrPrecondition))
			continue
		}
		if err := p.st.SetApplied(e.peer.ID, store.Applied{Generation: gen, Engine: e.peer.Engine, At: now}); err != nil {
			res[e.i] = failure(id, err)
			continue
		}
		p.log.Info("peer applied", slog.String("peer_id", e.peer.ID), slog.String("engine", e.peer.Engine),
			slog.Uint64("generation", gen), slog.Bool("created", recreated))
		res[e.i] = ensureOK(id, gen)
	}
	for _, r := range revokes {
		id := cmds[r.i].GetCommandId()
		removed := slices.Contains(out.RemovedIDs, r.id)
		if err := p.st.Revoke(r.id, r.gen, now); err != nil {
			res[r.i] = failure(id, err)
			continue
		}
		p.log.Info("peer revoked", slog.String("peer_id", r.id), slog.Uint64("generation", r.gen), slog.Bool("removed", removed))
		res[r.i] = &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
			Result: &agentv1.CommandResult_RevokePeer{RevokePeer: &agentv1.RevokePeerResult{Removed: removed}}}
	}
	p.log.Info("peer commands applied together", slog.Int("ensure", len(ensures)), slog.Int("revoke", len(revokes)),
		slog.Int("created", out.Created), slog.Int("updated", out.Updated), slog.Int("removed", out.Removed))
}

func ensureOK(id string, gen uint64) *agentv1.CommandResult {
	return &agentv1.CommandResult{CommandId: id, Status: agentv1.CommandStatus_COMMAND_STATUS_OK,
		Result: &agentv1.CommandResult_EnsurePeer{EnsurePeer: &agentv1.EnsurePeerResult{AppliedGeneration: gen}}}
}
