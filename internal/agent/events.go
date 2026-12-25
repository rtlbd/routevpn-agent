package agent

import (
	"context"
	"log/slog"
	"sort"
	"time"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/gateway"
)

// maxBatch is the most items one event carries (the Core's limit).
const maxBatch = 1000

func usable(v *engine.View, err error) bool { return err == nil && v != nil && v.Fatal == "" }

// handshakeLoop reports peers whose latest handshake advanced, with the
// address each connects from when the engine knows it. A new address alone is
// not reported: the peer's next handshake (about every two minutes) has it.
// The address goes nowhere but into the message to the Core (ADR-0058).
func (a *Agent) handshakeLoop(ctx context.Context, _ *gateway.Conn) {
	last := map[string]int64{}
	for a.sleep(ctx, a.o.Config.HandshakeInterval) {
		v, err := a.currentView()
		if !usable(v, err) {
			continue
		}
		hs, devices, err := a.o.Engine.Handshakes(ctx, v)
		if err != nil {
			a.log.Debug("reading handshakes failed", slog.String("error", err.Error()))
			continue
		}
		a.observeDevices(devices)
		a.mu.Lock()
		epoch := a.counterEpoch
		a.mu.Unlock()
		var online uint32
		var batch []*agentv1.PeerHandshake
		seen := map[string]bool{}
		for _, h := range hs {
			seen[h.PeerID] = true
			if h.Online {
				online++
			}
			if h.UnixMilli <= 0 || h.UnixMilli <= last[h.PeerID] {
				continue
			}
			batch = append(batch, &agentv1.PeerHandshake{PeerId: h.PeerID, LatestHandshake: ts(time.UnixMilli(h.UnixMilli)),
				RxBytes: h.Rx, TxBytes: h.Tx, CounterEpoch: epoch, EndpointIp: h.EndpointIP.Reveal()})
		}
		a.mu.Lock()
		a.activePeers = online
		a.mu.Unlock()
		for id := range last {
			if !seen[id] {
				delete(last, id) // removed peers
			}
		}
		for i := 0; i < len(batch); i += maxBatch {
			chunk := batch[i:min(i+maxBatch, len(batch))]
			if !a.trySend(ctx, &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
				Event: &agentv1.Event_PeerHandshakes{PeerHandshakes: &agentv1.PeerHandshakes{Handshakes: chunk}}}}}) {
				break // not sent: these are sent next round
			}
			for _, h := range chunk {
				last[h.GetPeerId()] = h.GetLatestHandshake().AsTime().UnixMilli()
			}
		}
	}
}

// usageLoop reports cumulative traffic counters (3x-ui's persistent
// per-client totals) of peers whose counters changed.
func (a *Agent) usageLoop(ctx context.Context, _ *gateway.Conn) {
	for a.sleep(ctx, a.o.Config.UsageInterval) {
		a.proc.mu.Lock()
		a.reportUsageLocked(ctx)
		a.proc.mu.Unlock()
	}
}

// reportUsageLocked reads the counters of the applied peers and sends those
// that changed. The processor's lock must be held, so no command re-creates
// a client between the reading and its recording.
func (a *Agent) reportUsageLocked(ctx context.Context) {
	v, err := a.currentView()
	if !usable(v, err) {
		return
	}
	managed, _, err := a.o.Engine.Clients(ctx)
	if err != nil {
		a.log.Debug("reading usage failed", slog.String("error", err.Error()))
		return
	}
	applied, err := a.o.Store.AllApplied()
	if err != nil {
		a.log.Warn("reading state failed", slog.String("error", err.Error()))
		return
	}
	readings := map[string][2]uint64{}
	for id, c := range managed {
		if _, ok := applied[id]; ok { // only peers the Core gave this node
			readings[id] = [2]uint64{c.Rx, c.Tx}
		}
	}
	samples, err := a.o.Store.ObserveUsage(readings)
	if err != nil {
		a.log.Warn("recording usage failed", slog.String("error", err.Error()))
		return
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i].PeerID < samples[j].PeerID })
	now := ts(a.now())
	for i := 0; i < len(samples); i += maxBatch {
		chunk := samples[i:min(i+maxBatch, len(samples))]
		msg := &agentv1.PeerUsage{}
		for _, s := range chunk {
			msg.Samples = append(msg.Samples, &agentv1.PeerUsageSample{PeerId: s.PeerID, RxBytes: s.Rx, TxBytes: s.Tx,
				Epoch: s.Epoch, Sequence: s.Seq, ObservedAt: now})
		}
		if !a.trySend(ctx, &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
			Event: &agentv1.Event_PeerUsage{PeerUsage: msg}}}}) {
			var ids []string
			for _, s := range samples[i:] {
				ids = append(ids, s.PeerID)
			}
			if err := a.o.Store.UnreportUsage(ids); err != nil {
				a.log.Warn("usage bookkeeping failed", slog.String("error", err.Error()))
			}
			return
		}
	}
}

// driftLoop compares what the Agent applied with what the panel holds and
// asks the Core to reconcile the peers that differ.
func (a *Agent) driftLoop(ctx context.Context, _ *gateway.Conn) {
	for a.sleep(ctx, a.o.Config.DriftInterval) {
		a.reportDrift(ctx)
	}
}

// reportDrift asks the Core to reconcile the peers that drifted, if any.
// A node with a sync cursor reconciles itself instead (sync.go): there, a
// public key in the engine that no peer names is drift too (the Core's
// ADR-0048 decision 2). Such a key has no peer ID, so it is never in
// PeerDrift, and it is never logged.
func (a *Agent) reportDrift(ctx context.Context) {
	ids, unowned, err := a.drift(ctx)
	if err != nil {
		return
	}
	s := a.proc.sync
	if s != nil && !s.synced() {
		s = nil // never joined, or left: the Core reconciles it (mailbox)
	}
	if s == nil {
		unowned = 0 // the Core's Reconcile removes it
	}
	if unowned > 0 {
		a.log.Info("the engine holds public keys no peer names; reconciling with the stored desired set",
			slog.Int("keys", unowned))
	}
	if len(ids) > 0 {
		a.log.Info("peers drifted from the applied state; asking the Core to reconcile", slog.Int("peers", len(ids)))
	}
	if s != nil && len(ids)+unowned > 0 {
		// A sync node is not reconciled by the Core: it reconciles its
		// engines with the stored desired set itself (sync.go). PeerDrift
		// is still sent (the Core ignores it there).
		s.kickReconcile()
	}
	if len(ids) == 0 {
		return
	}
	if len(ids) > maxBatch {
		ids = ids[:maxBatch]
	}
	a.trySend(ctx, &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
		Event: &agentv1.Event_PeerDrift{PeerDrift: &agentv1.PeerDrift{PeerIds: ids}}}}})
}

// Drift returns the peers whose panel state differs from what was applied:
// applied but missing, on another engine, or disabled or limited by hand;
// and managed clients the Agent never applied.
func (a *Agent) Drift(ctx context.Context) ([]string, error) {
	ids, _, err := a.drift(ctx)
	return ids, err
}

// drift is Drift, and also counts the public keys in the engine that no
// peer names (Clients' owner ""; only the awg engine has such keys).
func (a *Agent) drift(ctx context.Context) (ids []string, unowned int, err error) {
	v, err := a.currentView()
	if !usable(v, err) {
		return nil, 0, err
	}
	managed, owners, err := a.o.Engine.Clients(ctx)
	if err != nil {
		return nil, 0, err
	}
	applied, err := a.o.Store.AllApplied()
	if err != nil {
		return nil, 0, err
	}
	for _, owner := range owners {
		if owner == "" {
			unowned++
		}
	}
	inboundEngine := map[int]string{}
	for _, e := range v.Engines {
		inboundEngine[e.InboundID] = e.ID
	}
	for id, ap := range applied {
		c := managed[id]
		if _, known := v.Engines[ap.Engine]; !known {
			continue // its engine is left out: nothing to compare against
		}
		if c == nil || len(c.InboundIDs) != 1 || inboundEngine[c.InboundIDs[0]] != ap.Engine || !c.Enable || !c.Unlimited || c.Extras {
			ids = append(ids, id)
		}
	}
	for id := range managed {
		if _, ok := applied[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, unowned, nil
}
