package agent

// The direct AmneziaWG engine (ENGINE_BACKEND=awg) loses every peer and
// its key when its process restarts, and serves whatever it holds while
// the Core is unreachable. This file restores it from the store without
// the Core, and limits what a stale or refused node keeps serving:
//
//   - Startup (before the first dial) and every engine restart (a new
//     InstanceID, polled every second): the engine settings are put back
//     (a key generated once for an engine that never had one, decision 2),
//     then the peers: with a complete desired set the engine is reconciled
//     to it, otherwise the desired peers are applied and nothing else is
//     removed until the first Core Reconcile.
//   - L5: a new or empty store, or an unreadable desired record, never
//     adopts the peers an engine holds: the engine is wiped first.
//   - L1/L2: a refusal of the node's certificate counts only when seen
//     twice, on fresh connections at least 30 s apart; then it is
//     persisted and every engine is wiped. Nothing is restored while it
//     stands; only an authenticated, successful heartbeat clears it.
//   - L4: the highest Core time seen and the clock offset are persisted;
//     tombstones are pruned by the later of the node's clock plus the
//     offset and that floor plus the time since it was seen.
//   - Failed peers are retried with exponential backoff and full jitter,
//     1 s to 5 min.
//   - Revision sync (a sync cursor in the store; sync.go): agent.db may
//     have been restored from a backup or reverted, and an old desired
//     set must not overwrite what the engines hold. An engine that
//     survived the Agent's restart (the instance ID recorded when it was
//     last restored, and it holds peers) is not restored at all. Any
//     other restore waits for the first sync contact, contactWait at
//     most, and then runs as above, so a Core outage stays survivable.
//     Without a sync cursor nothing changes; a mailbox peer command drops
//     the cursor (leaveSync, sync.go) and releases a hold at once.

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	crand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/gateway"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// LocalEngine is what the Agent needs, besides Engine, from an engine
// whose peers live only in its process (awg.Engine). It is optional: nil
// with the 3x-ui engine.
type LocalEngine interface {
	// InstanceID identifies the running engine process; it changes when
	// the engine restarts. An error means the engine is not reachable.
	InstanceID(ctx context.Context, engineID string) (string, error)
	// Configured returns every configured engine (no key or parameters).
	Configured() []*engine.Info
	// Wipe removes every peer of one engine and verifies that none is left.
	Wipe(ctx context.Context, engineID string) error
}

const (
	// engineWaitRounds bounds the wait for engine sockets at startup (one
	// round a second).
	engineWaitRounds = 30
	// refusalConfirm is how long after a first refusal a second one, on a
	// fresh connection, confirms it (L1).
	refusalConfirm = 30 * time.Second
	// refusedPoll is how often the stream loop checks whether a persisted
	// refusal was cleared.
	refusedPoll = 5 * time.Second
	// retryMin and retryMax bound the local retry of failed peers.
	retryMin = time.Second
	retryMax = 5 * time.Minute
	// retryRound bounds the peers retried together.
	retryRound = 1000
)

// retryState is one failed peer's backoff.
type retryState struct {
	attempts int
	due      time.Time
}

// retryDelay is full jitter: uniform in [retryMin, min(retryMax, retryMin*2^(attempts-1))].
func retryDelay(attempts int, jitter func(time.Duration) time.Duration) time.Duration {
	ceiling := retryMax
	if attempts < 20 {
		ceiling = min(retryMax, retryMin<<max(attempts-1, 0))
	}
	return retryMin + jitter(ceiling-retryMin)
}

func randomJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return rand.N(d + 1) //nolint:gosec // jitter, not security
}

// scheduleRetry puts a peer (back) into the retry set. p.mu must be held.
func (p *processor) scheduleRetry(peerID string) {
	if !p.awg {
		return
	}
	if p.retry == nil {
		p.retry = map[string]*retryState{}
	}
	r := p.retry[peerID]
	if r == nil {
		r = &retryState{}
		p.retry[peerID] = r
	}
	r.attempts++
	r.due = p.clock().Add(retryDelay(r.attempts, p.jitter))
}

// retryDone takes a peer out of the retry set. p.mu must be held.
func (p *processor) retryDone(peerID string) { delete(p.retry, peerID) }

// startLocal runs before the first dial: it loads the persisted refusal and
// clock state and restores every engine that comes up within the bounded
// wait. The others are restored by the watch loop when they appear.
func (a *Agent) startLocal(ctx context.Context) error {
	if a.o.Local == nil {
		return errors.New("ENGINE_BACKEND=awg: the AmneziaWG engine is not configured")
	}
	if a.proc.seal == nil || a.proc.nodeID == "" {
		return errors.New("ENGINE_BACKEND=awg: the sealing key and node ID are required")
	}
	if err := a.loadClock(); err != nil {
		return err
	}
	if a.proc.sync != nil {
		// The store's identity for revision sync (created with the store).
		if _, err := a.o.Store.EnsureStoreID(); err != nil {
			return err
		}
	}
	refusedAt, err := a.o.Store.RefusedAt()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.refusedPersisted = !refusedAt.IsZero()
	a.mu.Unlock()
	if !refusedAt.IsZero() {
		a.log.Error("the Core refused this node's certificate; its engines stay empty until the Core accepts it again",
			slog.Time("refused_at", refusedAt))
	}
	a.instances = map[string]string{}
	a.engineRetry = map[string]*retryState{}
	pending := map[string]bool{}
	for _, e := range a.o.Local.Configured() {
		pending[e.ID] = true
	}
	for round := 0; len(pending) > 0; round++ {
		for _, id := range sortedKeys(pending) {
			if inst, err := a.o.Local.InstanceID(ctx, id); err == nil {
				a.instances[id] = inst
				delete(pending, id)
			}
		}
		if len(pending) == 0 || round+1 >= engineWaitRounds || !a.sleep(ctx, time.Second) {
			break
		}
	}
	for _, id := range sortedKeys(pending) {
		a.log.Warn("engine not reachable at start; restored when it comes up", slog.String("engine", id))
	}
	ready := sortedKeys(a.instances)
	if a.holdForContact(ctx, ready) {
		return nil // restored by the watch loop after the first contact
	}
	if len(ready) > 0 {
		failed := a.restoreLocal(ctx, ready)
		for _, id := range failed {
			delete(a.instances, id) // tried again by the watch loop
			a.engineFailed(id)
		}
		a.rememberInstances(ready, failed)
	}
	return nil
}

// metaInstance prefixes the meta key of an engine's instance ID, recorded
// after each restore of it.
const metaInstance = "engine_instance/"

// rememberInstances records the instance IDs of the engines ids that were
// restored (those in failed were not).
func (a *Agent) rememberInstances(ids, failed []string) {
	for _, id := range ids {
		if slices.Contains(failed, id) || a.instances[id] == "" {
			continue
		}
		if err := a.o.Store.SetMeta(metaInstance+id, a.instances[id]); err != nil {
			a.log.Warn("engine instance not recorded", slog.String("engine", id), slog.String("error", err.Error()))
		}
	}
}

// holdForContact decides a start's restore with a sync cursor. Engines
// that survived the Agent's restart (same recorded instance, usable, and
// holding peers) are left as they are. The others are not restored now:
// a.holdUntil makes the watch loop wait for the first sync contact,
// contactWait at most. It returns false, changing nothing, without a sync
// cursor or on a refused node (restoreLocal then runs as before).
func (a *Agent) holdForContact(ctx context.Context, ready []string) bool {
	if a.proc.sync == nil || a.refusedNow() {
		return false
	}
	c, _, err := a.o.Store.SyncCursor(a.proc.sync.nodeID)
	if err != nil || c.DurableRevision == 0 {
		return false
	}
	survived := a.survivors(ctx, ready)
	for _, id := range ready {
		if survived[id] {
			a.log.Info("engine survived the Agent's restart; its peers are kept, not restored from agent.db", slog.String("engine", id))
			continue
		}
		delete(a.instances, id) // restored by the watch loop when released
	}
	a.mu.Lock()
	a.holdUntil = a.now().Add(contactWait)
	a.mu.Unlock()
	if len(survived) < len(ready) {
		a.log.Info("engine restore waits for the first sync contact", slog.Duration("at_most", contactWait))
	}
	return true
}

// survivors returns the engines of ready that survived the Agent's
// restart: the instance ID recorded at their last restore is the current
// one, the engine is usable (it runs its key) and the engines hold at
// least one peer. A key no peer names cannot be placed on an engine; it
// counts for every surviving engine.
func (a *Agent) survivors(ctx context.Context, ready []string) map[string]bool {
	same := map[string]bool{}
	for _, id := range ready {
		rec, err := a.o.Store.Meta(metaInstance + id)
		if err == nil && rec != "" && rec == a.instances[id] {
			same[id] = true
		}
	}
	if len(same) == 0 {
		return nil
	}
	view, err := a.o.Engine.Inspect(ctx)
	if err != nil || view == nil || view.Fatal != "" {
		return nil
	}
	managed, owners, err := a.o.Engine.Clients(ctx)
	if err != nil {
		return nil
	}
	held := map[int]bool{} // inbound IDs with a named peer
	for _, c := range managed {
		for _, in := range c.InboundIDs {
			held[in] = true
		}
	}
	unnamed := false
	for _, email := range owners {
		unnamed = unnamed || email == ""
	}
	out := map[string]bool{}
	for id := range same {
		if info := view.Engines[id]; info != nil && (held[info.InboundID] || unnamed) {
			out[id] = true
		}
	}
	return out
}

// restoreHeld reports whether restores and sync work still wait for the
// first sync contact; the first call after the contact, after leaving
// revision sync (leaveSync), or after contactWait, releases the hold.
func (a *Agent) restoreHeld() bool {
	a.mu.Lock()
	until := a.holdUntil
	a.mu.Unlock()
	if until.IsZero() {
		return false
	}
	contact, left := false, false
	if a.proc.sync != nil {
		contact, left = a.proc.sync.contacted()
	}
	if !contact && !left && a.now().Before(until) {
		return true
	}
	a.mu.Lock()
	release := a.holdUntil.Equal(until)
	if release {
		a.holdUntil = time.Time{}
	}
	a.mu.Unlock()
	switch {
	case !release:
	case left:
		a.log.Info("revision sync left (a mailbox peer command); restoring the engines that need it from agent.db")
	case contact:
		a.log.Info("first sync contact; restoring the engines that need it from agent.db")
	default:
		a.log.Warn("no sync contact within the wait; restoring the engines from agent.db as it is", slog.Duration("waited", contactWait))
	}
	return false
}

// engineFailed schedules the next restore of an engine.
func (a *Agent) engineFailed(id string) {
	r := a.engineRetry[id]
	if r == nil {
		r = &retryState{}
		a.engineRetry[id] = r
	}
	r.attempts++
	r.due = a.now().Add(retryDelay(r.attempts, a.proc.jitter))
}

// engineWatchLoop polls every engine's InstanceID each second and restores
// an engine that restarted (or came up).
func (a *Agent) engineWatchLoop(ctx context.Context, _ *gateway.Conn) {
	for a.sleep(ctx, time.Second) {
		a.watchEngines(ctx)
	}
}

func (a *Agent) watchEngines(ctx context.Context) {
	now := a.now()
	var changed []string
	insts := map[string]string{}
	for _, e := range a.o.Local.Configured() {
		inst, err := a.o.Local.InstanceID(ctx, e.ID)
		if err != nil {
			if a.instances[e.ID] != "" {
				a.log.Warn("engine not reachable", slog.String("engine", e.ID), slog.String("error", err.Error()))
			}
			delete(a.instances, e.ID)
			continue
		}
		if inst == a.instances[e.ID] {
			continue
		}
		if r := a.engineRetry[e.ID]; r != nil && now.Before(r.due) {
			continue
		}
		changed = append(changed, e.ID)
		insts[e.ID] = inst
	}
	if len(changed) == 0 || a.restoreHeld() {
		return
	}
	a.log.Info("engine (re)started; restoring its settings and peers", slog.Any("engines", changed))
	failed := a.restoreLocal(ctx, changed)
	for _, id := range changed {
		if slices.Contains(failed, id) {
			a.engineFailed(id)
			continue
		}
		delete(a.engineRetry, id)
		a.instances[id] = insts[id]
	}
	a.rememberInstances(changed, failed)
	a.refreshView(ctx)
}

// restoreLocal restores the engines ids: settings first, then peers. It
// returns the engines whose restore failed as a whole (tried again later);
// peers that fail go to the retry loop.
func (a *Agent) restoreLocal(ctx context.Context, ids []string) (failed []string) {
	p := a.proc
	p.mu.Lock()
	defer p.mu.Unlock()
	configured := map[string]*engine.Info{}
	for _, e := range a.o.Local.Configured() {
		configured[e.ID] = e
	}
	if a.refusedNow() {
		// L2: a refused node serves nobody; a restarted engine is empty
		// anyway, and an engine that kept running is wiped again.
		for _, id := range ids {
			if err := a.o.Local.Wipe(ctx, id); err != nil {
				a.log.Warn("engine could not be wiped", slog.String("engine", id), slog.String("error", err.Error()))
				failed = append(failed, id)
			}
		}
		return failed
	}
	var ready []string
	settingsChanged := false
	for _, id := range ids {
		info := configured[id]
		if info == nil {
			continue
		}
		changed, err := p.ensureSettings(ctx, info)
		if err != nil {
			a.log.Warn("engine settings could not be restored", slog.String("engine", id), slog.String("error", err.Error()))
			failed = append(failed, id)
			continue
		}
		settingsChanged = settingsChanged || changed
		ready = append(ready, id)
	}
	if settingsChanged {
		p.engineChanged(ctx)
	}
	if len(ready) == 0 {
		return failed
	}
	all, corrupt, err := p.st.AllDesired()
	if err != nil {
		a.log.Warn("desired peers unreadable", slog.String("error", err.Error()))
		return append(failed, ready...)
	}
	complete, err := p.st.DesiredComplete()
	if err != nil {
		return append(failed, ready...)
	}
	tombs, err := p.st.Tombstones()
	if err != nil {
		return append(failed, ready...)
	}
	var desired []engine.Peer
	for _, id := range sortedKeys(all) {
		peer, err := desiredPeer(id, all[id])
		if err != nil {
			corrupt = append(corrupt, id)
			continue
		}
		if t, ok := tombs[id]; ok && peer.Generation <= t.Generation {
			continue
		}
		desired = append(desired, peer)
	}
	// L5: never adopt what an engine holds without the store's word for
	// it. A new or empty store, or an unreadable record (treated as
	// removed), wipes the engine first.
	if len(corrupt) > 0 {
		a.log.Warn("unreadable desired records dropped; the engines are wiped before the restore", slog.Int("records", len(corrupt)))
		if err := p.st.DeleteDesired(corrupt); err != nil {
			a.log.Warn("unreadable desired records could not be dropped", slog.String("error", err.Error()))
		}
	}
	if len(corrupt) > 0 || (len(all) == 0 && !complete) {
		var wiped []string
		for _, id := range ready {
			if err := a.o.Local.Wipe(ctx, id); err != nil {
				a.log.Warn("engine could not be wiped", slog.String("engine", id), slog.String("error", err.Error()))
				failed = append(failed, id)
				continue
			}
			wiped = append(wiped, id)
		}
		ready = wiped
		if len(ready) == 0 {
			return failed
		}
	}
	scope := map[string]bool{}
	for _, id := range ready {
		scope[id] = true
	}
	var mine []engine.Peer
	for _, d := range desired {
		if scope[d.Engine] {
			mine = append(mine, d)
		}
	}
	view, err := p.eng.Inspect(ctx)
	if err == nil && (view == nil || view.Fatal != "") {
		err = fmt.Errorf("%w: engine view not usable", engine.ErrUnavailable)
	}
	if err != nil {
		a.log.Warn("engine unreadable after the settings restore", slog.String("error", err.Error()))
		return append(failed, ready...)
	}
	var out *engine.Outcome
	if complete {
		// The desired set is the Core's whole truth: everything else goes.
		out, err = p.eng.Reconcile(ctx, view, desired)
	} else {
		// Not yet: add what is desired, remove nothing else until the
		// first Core Reconcile.
		out, err = p.eng.Apply(ctx, view, mine, nil)
	}
	if err != nil {
		a.log.Warn("engine peers could not be restored", slog.String("error", err.Error()))
		for _, d := range mine {
			p.scheduleRetry(d.ID)
		}
		return append(failed, ready...)
	}
	p.recordRestore(out, desired, mine, complete)
	a.log.Info("engine peers restored", slog.Any("engines", ready), slog.Int("desired", len(mine)),
		slog.Int("applied", len(out.Applied)), slog.Int("created", out.Created), slog.Int("removed", out.Removed),
		slog.Int("failed", len(out.Failed)), slog.Bool("complete", complete))
	return failed
}

// recordRestore records a restore's outcome. p.mu must be held.
func (p *processor) recordRestore(out *engine.Outcome, desired, mine []engine.Peer, complete bool) {
	now := p.now()
	byID := map[string]engine.Peer{}
	for _, d := range desired {
		byID[d.ID] = d
	}
	applied := map[string]store.Applied{}
	for pid, gen := range out.Applied {
		if d, ok := byID[pid]; ok {
			applied[pid] = store.Applied{Generation: gen, Engine: d.Engine, At: now}
		}
	}
	if err := p.st.SetAppliedMany(applied); err != nil {
		p.log.Warn("applied peers not recorded", slog.String("error", err.Error()))
	}
	if err := p.st.NewUsageEpoch(out.Recreated...); err != nil {
		p.log.Warn("usage epochs not recorded", slog.String("error", err.Error()))
	}
	if complete {
		if err := p.st.Forget(out.RemovedIDs); err != nil {
			p.log.Warn("removed peers not forgotten", slog.String("error", err.Error()))
		}
	}
	scope := mine
	if complete {
		scope = desired
	}
	p.syncRestored(out, scope)
	for _, d := range scope {
		if gen, ok := out.Applied[d.ID]; ok && gen == d.Generation {
			p.retryDone(d.ID)
			continue
		}
		p.scheduleRetry(d.ID)
	}
}

// ensureSettings gives an engine its key and parameters back. A stored
// record is applied unless the engine runs it already. Without one, an
// engine that runs a key keeps it (it is sealed to this Agent and recorded
// at generation 0); an engine without a key gets one generated once
// (decision 2), recorded before it is applied. The Core may replace either
// through EnsureEngine. p.mu must be held.
func (p *processor) ensureSettings(ctx context.Context, info *engine.Info) (bool, error) {
	rec, err := p.st.EngineSettings(info.ID)
	if err != nil {
		p.log.Warn("engine settings record unreadable; treated as missing", slog.String("engine", info.ID), slog.String("error", err.Error()))
		rec = nil
	}
	// Only a successful read may conclude that the engine has no key.
	v, err := p.eng.Inspect(ctx)
	if err == nil && (v == nil || v.Fatal != "") {
		err = fmt.Errorf("%w: engine view not usable", engine.ErrUnavailable)
	}
	if err != nil {
		return false, err
	}
	running := v.Engines[info.ID]
	var private []byte
	var params map[string]string
	if rec != nil {
		private, err = p.seal.Open(rec.SealedKey, p.nodeID, info.ID)
		if err == nil {
			if params, err = engine.CheckParams(rec.Params); err != nil {
				clear(private)
				private = nil
			}
		}
		if err != nil {
			p.log.Warn("stored engine settings cannot be used", slog.String("engine", info.ID), slog.String("error", err.Error()))
			if running != nil {
				return false, nil // the engine runs a key: keep it until the Core sends its settings
			}
		}
	}
	if private == nil {
		if running != nil {
			// The engine runs a key: its peers are served either way.
			if err := p.adoptSettings(ctx, running); err != nil {
				p.log.Warn("the running engine's key could not be recorded", slog.String("engine", info.ID), slog.String("error", err.Error()))
			}
			return false, nil
		}
		if private, params, err = p.newSettings(info.ID); err != nil {
			return false, err
		}
	}
	defer clear(private)
	public, err := engine.PublicKey(private)
	if err != nil {
		return false, err
	}
	if running != nil && engine.Runs(running, public, params) {
		return false, nil
	}
	target := info
	if running != nil {
		target = running
	}
	if err := p.eng.SetEngine(ctx, target, private, params); err != nil {
		return false, err
	}
	p.log.Info("engine settings restored", slog.String("engine", info.ID))
	return true, nil
}

// adoptSettings records the key and parameters a running engine has, when
// the store has none (agent.db was lost while the engine kept running).
func (p *processor) adoptSettings(ctx context.Context, running *engine.Info) error {
	private, err := p.eng.PrivateKey(ctx, running)
	if err != nil {
		return err
	}
	defer clear(private)
	sealed, err := sealToSelf(p.seal, p.nodeID, running.ID, private)
	if err != nil {
		return err
	}
	if err := p.st.SetEngineSettings(running.ID, store.EngineSettings{SealedKey: sealed, Params: running.Params, At: p.now()}); err != nil {
		return err
	}
	p.log.Info("engine settings recorded from the running engine", slog.String("engine", running.ID))
	return nil
}

// newSettings generates an engine's first key and parameters, seals the
// key to this Agent and records them at generation 0. The caller clears
// the key.
func (p *processor) newSettings(engineID string) ([]byte, map[string]string, error) {
	private := make([]byte, 32)
	if _, err := crand.Read(private); err != nil {
		return nil, nil, fmt.Errorf("engine key: %w", err)
	}
	// X25519 clamping, as wg genkey does.
	private[0] &= 248
	private[31] = (private[31] & 127) | 64
	o, err := engine.RandomObfuscation(crand.Reader)
	if err != nil {
		clear(private)
		return nil, nil, err
	}
	params, err := engine.CheckParams(o.Params())
	if err != nil {
		clear(private)
		return nil, nil, err
	}
	sealed, err := sealToSelf(p.seal, p.nodeID, engineID, private)
	if err != nil {
		clear(private)
		return nil, nil, err
	}
	if err := p.st.SetEngineSettings(engineID, store.EngineSettings{Generation: 0, SealedKey: sealed, Params: params, At: p.now()}); err != nil {
		clear(private)
		return nil, nil, err
	}
	p.log.Info("engine key generated (the Core may replace it)", slog.String("engine", engineID))
	return private, params, nil
}

// sealToSelf seals an engine key to the Agent's own sealing key, exactly
// as the Core seals one for EnsureEngine (internal/sealing: HPKE with the
// core-to-agent info), and checks that it opens.
func sealToSelf(k *sealing.Key, nodeID, engineID string, private []byte) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(k.Public())
	if err != nil {
		return nil, err
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, err
	}
	info := []byte("routevpn engine key v1 core-to-agent\x00" + nodeID + "\x00" + engineID)
	sealed, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, private)
	if err != nil {
		return nil, err
	}
	back, err := k.Open(sealed, nodeID, engineID)
	if err != nil {
		return nil, fmt.Errorf("sealing the engine key to this Agent: %w", err)
	}
	clear(back)
	return sealed, nil
}

// retryLoop applies the failed peers that are due.
func (a *Agent) retryLoop(ctx context.Context, _ *gateway.Conn) {
	for a.sleep(ctx, time.Second) {
		a.retryDue(ctx)
	}
}

func (a *Agent) retryDue(ctx context.Context) {
	if a.refusedNow() {
		return
	}
	p := a.proc
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.clock()
	var due []string
	for _, id := range sortedKeys(p.retry) {
		if !now.Before(p.retry[id].due) {
			due = append(due, id)
		}
	}
	if len(due) > retryRound {
		due = due[:retryRound]
	}
	if len(due) == 0 {
		return
	}
	var peers []engine.Peer
	flush := false
	for _, id := range due {
		rec, err := p.desiredOf(id)
		if err != nil {
			p.scheduleRetry(id)
			continue
		}
		if rec == nil {
			p.retryDone(id) // revoked or replaced meanwhile
			continue
		}
		peer, err := desiredPeer(id, *rec)
		if err != nil {
			p.retryDone(id)
			continue
		}
		applied, tomb, err := p.st.PeerState(id)
		if err != nil {
			p.scheduleRetry(id)
			continue
		}
		if tomb != nil && peer.Generation <= tomb.Generation {
			p.retryDone(id)
			continue
		}
		if applied != nil {
			flush = true
		}
		peers = append(peers, peer)
	}
	if len(peers) == 0 {
		return
	}
	if flush {
		p.flushUsage(ctx)
	}
	fail := func(err error) {
		a.log.Debug("peer retry failed", slog.Int("peers", len(peers)), slog.String("error", err.Error()))
		for _, d := range peers {
			p.scheduleRetry(d.ID)
		}
	}
	view, err := p.eng.Inspect(ctx)
	if err == nil && (view == nil || view.Fatal != "") {
		err = fmt.Errorf("%w: engine view not usable", engine.ErrUnavailable)
	}
	if err != nil {
		fail(err)
		return
	}
	out, err := p.eng.Apply(ctx, view, peers, nil)
	if err != nil {
		fail(err)
		return
	}
	p.recordRestore(out, peers, peers, false)
	a.log.Info("failed peers retried", slog.Int("peers", len(peers)), slog.Int("applied", len(out.Applied)), slog.Int("failed", len(out.Failed)))
}

// refusedNow reports a persisted refusal (L2).
func (a *Agent) refusedNow() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.refusedPersisted
}

// connGeneration identifies the gateway connection a call is about to use.
func (a *Agent) connGeneration() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.connGen
}

// refusal decides whether err, from Heartbeat or Connect on the connection
// of generation gen, means that the Core refused this node, and how long
// the loop waits before its next call.
func (a *Agent) refusal(ctx context.Context, conn *gateway.Conn, err error, gen uint64) (bool, time.Duration) {
	if !a.awg {
		if a.refused(err) {
			return true, 5 * time.Minute
		}
		return false, 0
	}
	// A status the client did not make up: gRPC reports a failed TLS
	// handshake (an unverified Core) as Unavailable, so Unauthenticated
	// came from the Core over a session verified against CORE_CA_FILE.
	if _, ok := status.FromError(err); !ok || status.Code(err) != codes.Unauthenticated {
		return false, 0
	}
	now := a.now()
	a.mu.Lock()
	switch {
	case a.refusedPersisted:
		a.mu.Unlock()
		return true, 5 * time.Minute
	case a.suspectAt.IsZero():
		// L1: the first refusal only arms the check; the next call goes
		// over a fresh connection, at least refusalConfirm later.
		a.suspectAt, a.suspectGen = now, gen
		a.connGen++
		a.mu.Unlock()
		a.log.Warn("the Core refused this node's certificate; checking again on a fresh connection", slog.String("error", err.Error()))
		if rerr := conn.Reconnect(); rerr != nil {
			a.log.Warn("reconnecting failed", slog.String("error", rerr.Error()))
		}
		return true, refusalConfirm
	case gen <= a.suspectGen:
		a.mu.Unlock()
		return true, refusalConfirm // the connection of the first refusal
	case now.Sub(a.suspectAt) < refusalConfirm:
		left := refusalConfirm - now.Sub(a.suspectAt)
		a.mu.Unlock()
		return true, left
	}
	a.refusedPersisted = true
	a.stopped = true
	a.mu.Unlock()
	a.confirmRefusal(ctx, now, err)
	return true, 5 * time.Minute
}

// confirmRefusal persists the refusal (fsynced) and wipes every engine (L2).
func (a *Agent) confirmRefusal(ctx context.Context, now time.Time, err error) {
	a.log.Error("the Core refused this node's certificate (revoked, expired or unknown): its engines are emptied; enrol the node again with a new token",
		slog.String("error", err.Error()))
	if serr := a.o.Store.SetRefusedAt(now); serr != nil {
		a.log.Error("the refusal could not be recorded", slog.String("error", serr.Error()))
	}
	p := a.proc
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retry = nil
	for _, e := range a.o.Local.Configured() {
		if werr := a.o.Local.Wipe(ctx, e.ID); werr != nil {
			a.log.Error("engine could not be wiped; it is wiped again at the next start", slog.String("engine", e.ID), slog.String("error", werr.Error()))
		}
	}
}

// accepted runs after an authenticated, successful heartbeat: it clears a
// refusal (the Core reconciles when the stream opens).
func (a *Agent) accepted() {
	a.mu.Lock()
	a.suspectAt = time.Time{}
	was := a.refusedPersisted
	a.mu.Unlock()
	if !was {
		return
	}
	if err := a.o.Store.ClearRefused(); err != nil {
		a.log.Warn("the cleared refusal could not be recorded", slog.String("error", err.Error()))
		return
	}
	a.mu.Lock()
	a.refusedPersisted = false
	a.mu.Unlock()
	a.log.Info("the Core accepts this node again; its peers come back with the Core's reconciliation")
}

// loadClock loads the persisted Core time floor and clock offset (L4).
func (a *Agent) loadClock() error {
	floor, off, err := a.o.Store.TimeFloor()
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.clockOffset = off
	a.floor, a.floorAt = floor, a.now()
	a.savedFloor, a.savedOffset = floor, off
	return nil
}

// recordCoreTime keeps the highest Core time seen and persists it with the
// offset when either moved enough (L4).
func (a *Agent) recordCoreTime(core time.Time, off time.Duration) {
	a.mu.Lock()
	if core.After(a.floor) {
		a.floor, a.floorAt = core, a.now()
	}
	d := off - a.savedOffset
	save := a.savedFloor.IsZero() || a.floor.Sub(a.savedFloor) >= time.Minute || d > 10*time.Second || d < -10*time.Second
	floor := a.floor
	a.mu.Unlock()
	if !save {
		return
	}
	if err := a.o.Store.SetTimeFloor(floor, off); err != nil {
		a.log.Warn("the Core time could not be recorded", slog.String("error", err.Error()))
		return
	}
	a.mu.Lock()
	a.savedFloor, a.savedOffset = floor, off
	a.mu.Unlock()
}

// pruneTime is the time tombstones are pruned by on awg: the later of the
// node's clock plus the offset, and the Core time floor plus the time
// since it was seen (monotonic, so a clock reset to the past cannot keep
// tombstones forever, nor can a stale offset).
func (a *Agent) pruneTime() time.Time {
	a.mu.Lock()
	off, floor, at := a.clockOffset, a.floor, a.floorAt
	a.mu.Unlock()
	now := a.now()
	t := now.Add(off)
	if !floor.IsZero() {
		if f := floor.Add(now.Sub(at)); f.After(t) {
			t = f
		}
	}
	return t
}
