package awg

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// retryRounds bounds the rounds after the first one: only peers whose
// batch was uncertain (an errno, a broken connection, a timeout) are
// retried, with bisection down to single peers (U13).
const retryRounds = 2

type opKind uint8

const (
	opRemove opKind = iota + 1
	opCreate
	opUpdate
)

// op is one peer operation in a set.
type op struct {
	kind   opKind
	engine string
	key    [32]byte
	ips    []netip.Prefix // create
	add    []netip.Prefix // update: added before del is removed
	del    []netip.Prefix
	fixPSK bool // update: clear a preshared key set by someone else
	fixKA  bool // update: switch off a persistent keepalive
	// needs are removals that must have been accepted (errno 0) before this
	// op is sent: a move's old copy, the old holder of an address.
	needs []*op
	item  *item

	accepted  bool // its batch was answered errno=0
	uncertain bool // its batch failed after sending (U13)
	deferred  bool // not sent: a need was not accepted, or ctx ended
	dead      bool // its engine could not be reached
}

// item is one valid desired peer.
type item struct {
	p   engine.Peer
	key [32]byte
	ec  *EngineConfig
	err error // final failure
	// done: the last read-back holds the peer exactly on its engine and
	// nowhere else.
	done bool
	// created / updated: a create / update was sent for it in this call.
	created, updated bool
	// recreate: created in this call but read back inexact: removed and
	// created again in the next round.
	recreate bool
	op       *op
}

func (it *item) fail(err error) {
	if it.err == nil {
		it.err = err
	}
}

// engState is one engine's state as last read in a change.
type engState struct {
	st  *devState // nil when err is set
	err error     // the engine could not be read; isDown(err): it holds no peer
}

func (s *engState) has(k [32]byte) bool { return s.st != nil && s.st.peer(k) != nil }

// planner holds what a change converges to.
type planner struct {
	e   *Engine
	all bool // Reconcile: every key that is not kept is removed
	// items are the valid desired peers, in the order given.
	items []*item
	byKey map[[32]byte]*item
	// keep are keys of desired peers that failed validation: a Reconcile
	// leaves them wherever they are ("never delete a desired peer that
	// failed").
	keep map[[32]byte]bool
	// drop are keys an Apply removes wherever they are: the keys of the
	// peers in remove, and old keys of re-keyed peers.
	drop map[[32]byte]string
}

// dropKey reports whether k is removed on every engine, whoever holds it.
// A desired peer's key never is (moves are planned per item).
func (pl *planner) dropKey(k [32]byte) bool {
	if pl.byKey[k] != nil {
		return false
	}
	if pl.all {
		return !pl.keep[k]
	}
	_, ok := pl.drop[k]
	return ok
}

func exact(cur *peerState, it *item) bool {
	return !cur.hasPSK && !cur.keepalive && sameIPSet(cur.ips, it.p.AllowedIPs)
}

// plan computes the operations that move the engines from states toward
// the desired peers. Removals of dropped keys come first; a desired peer
// then fails, and is left as it is, when an address it needs is held by a
// key that stays (U11: the engine would silently move the address,
// device/allowedips.go:117-122), or when its engine would exceed MaxPeers.
func (pl *planner) plan(states map[string]*engState) []*op {
	var ops []*op
	removing := map[string]map[[32]byte]*op{}
	addRemove := func(engineID string, k [32]byte) *op {
		if removing[engineID] == nil {
			removing[engineID] = map[[32]byte]*op{}
		}
		if r := removing[engineID][k]; r != nil {
			return r
		}
		r := &op{kind: opRemove, engine: engineID, key: k}
		removing[engineID][k] = r
		ops = append(ops, r)
		return r
	}
	count := map[string]int{}
	for _, ec := range pl.e.cfgs {
		s := states[ec.ID]
		if s == nil || s.st == nil {
			continue
		}
		for i := range s.st.peers {
			if pl.dropKey(s.st.peers[i].key) {
				addRemove(ec.ID, s.st.peers[i].key)
			}
		}
		count[ec.ID] = len(s.st.peers) - len(removing[ec.ID])
	}
	for _, it := range pl.items {
		if it.done || it.err != nil {
			continue
		}
		it.op = nil
		id := it.ec.ID
		s := states[id]
		if s == nil || s.st == nil {
			err := unavailable("engine %q could not be read", id)
			if s != nil && s.err != nil {
				err = s.err
			}
			it.fail(err)
			continue
		}
		var needs []*op
		conflict := false
		for _, ip := range it.p.AllowedIPs {
			holder, held := s.st.owner[ip]
			if !held || holder == it.key {
				continue
			}
			if r := removing[id][holder]; r != nil {
				needs = append(needs, r)
				continue
			}
			it.fail(precondition("address %s is held by another peer on engine %q", ip, id))
			conflict = true
			break
		}
		if conflict {
			continue
		}
		cur := s.st.peer(it.key)
		if cur != nil && it.recreate {
			needs = append(needs, addRemove(id, it.key))
			count[id]--
			cur = nil
		}
		if cur == nil {
			if count[id]+1 > MaxPeers {
				it.fail(precondition("engine %q already holds %d peers", id, MaxPeers))
				continue
			}
			count[id]++
		}
		// Copies on other engines (a move) are removed; a create waits for
		// them, so a key is never on two engines.
		for _, ec := range pl.e.cfgs {
			if ec.ID != id && states[ec.ID] != nil && states[ec.ID].has(it.key) {
				needs = append(needs, addRemove(ec.ID, it.key))
			}
		}
		switch {
		case cur != nil && exact(cur, it):
			// Nothing to write here; done once no copy is left elsewhere.
		case cur != nil:
			o := &op{kind: opUpdate, engine: id, key: it.key, item: it, fixPSK: cur.hasPSK, fixKA: cur.keepalive}
			for _, ip := range it.p.AllowedIPs {
				if !slices.Contains(cur.ips, ip) {
					o.add = append(o.add, ip)
				}
			}
			for _, ip := range cur.ips {
				if !slices.Contains(it.p.AllowedIPs, ip) {
					o.del = append(o.del, ip)
				}
			}
			it.op = o
			ops = append(ops, o)
		default:
			o := &op{kind: opCreate, engine: id, key: it.key, ips: slices.Clone(it.p.AllowedIPs), needs: needs, item: it}
			it.op = o
			ops = append(ops, o)
		}
	}
	return ops
}

// run sends ops: every engine's removals first, then creates and updates,
// in batches of at most BatchSize peers and maxBatchBytes. A failed batch
// does not stop the others. With bisect, an uncertain batch is split in
// halves down to single peers. It returns the engines it wrote to.
func (e *Engine) run(ctx context.Context, ops []*op, bisect bool) map[string]bool {
	touched := map[string]bool{}
	dead := map[string]bool{}
	for _, phase := range []func(*op) bool{
		func(o *op) bool { return o.kind == opRemove },
		func(o *op) bool { return o.kind != opRemove },
	} {
		for _, ec := range e.cfgs {
			var list []*op
			for _, o := range ops {
				if o.engine != ec.ID || !phase(o) {
					continue
				}
				ready := true
				for _, n := range o.needs {
					ready = ready && n.accepted
				}
				if !ready {
					o.deferred = true
					continue
				}
				list = append(list, o)
			}
			for len(list) > 0 {
				n, size := 0, 0
				for n < len(list) && n < e.o.BatchSize {
					s := opSize(list[n])
					if n > 0 && size+s > maxBatchBytes {
						break
					}
					size += s
					n++
				}
				batch := list[:n]
				list = list[n:]
				switch {
				case dead[ec.ID]:
					markAll(batch, func(o *op) { o.dead = true })
				case ctx.Err() != nil:
					markAll(batch, func(o *op) { o.deferred = true })
				default:
					e.send(ctx, ec, batch, bisect, touched, dead)
				}
			}
		}
	}
	return touched
}

func markAll(ops []*op, f func(*op)) {
	for _, o := range ops {
		f(o)
	}
}

// opSize is an upper bound of an op's encoded size.
func opSize(o *op) int {
	return 80 + 32 + 48*(len(o.ips)+len(o.add)+len(o.del)) + 80
}

// send writes one batch; an uncertain one is bisected when asked.
func (e *Engine) send(ctx context.Context, ec *EngineConfig, batch []*op, bisect bool, touched, dead map[string]bool) {
	w := &encoder{}
	for _, o := range batch {
		encodeOp(w, o)
	}
	payload, err := w.bytes()
	if err != nil {
		// A bug: nothing is sent, and the peers fail.
		e.o.Log.Error("AmneziaWG operation refused by the encoder", slog.String("engine", ec.ID), slog.String("error", err.Error()))
		markAll(batch, func(o *op) { o.deferred = true })
		return
	}
	start := time.Now()
	_, err = e.set(ctx, ec, payload)
	clear(payload)
	var oe *opError
	switch {
	case err == nil:
		touched[ec.ID] = true
		markAll(batch, func(o *op) { o.accepted = true })
		e.o.Log.Debug("AmneziaWG batch applied", slog.String("engine", ec.ID), slog.String("interface", ec.Interface),
			slog.Int("peers", len(batch)), slog.Duration("took", time.Since(start)))
		return
	case errors.As(err, &oe) && oe.dial:
		dead[ec.ID] = true
		markAll(batch, func(o *op) { o.dead = true })
		e.o.Log.Warn("AmneziaWG engine unreachable", slog.String("engine", ec.ID), slog.String("interface", ec.Interface),
			slog.String("error", err.Error()))
		return
	}
	touched[ec.ID] = true
	errno := int64(0)
	if oe != nil {
		errno = oe.errno
	}
	e.o.Log.Warn("AmneziaWG batch uncertain", slog.String("engine", ec.ID), slog.String("interface", ec.Interface),
		slog.Int("peers", len(batch)), slog.Int64("errno", errno), slog.Duration("took", time.Since(start)))
	if bisect && len(batch) > 1 && ctx.Err() == nil {
		half := len(batch) / 2
		e.send(ctx, ec, batch[:half], bisect, touched, dead)
		if dead[ec.ID] {
			markAll(batch[half:], func(o *op) { o.dead = true })
			return
		}
		e.send(ctx, ec, batch[half:], bisect, touched, dead)
		return
	}
	markAll(batch, func(o *op) { o.uncertain = true })
}

// readAll reads every configured engine (fresh) into states.
func (e *Engine) readAll(ctx context.Context, states map[string]*engState, only map[string]bool) {
	for _, ec := range e.cfgs {
		if only != nil && !only[ec.ID] {
			continue
		}
		st, _, err := e.fresh(ctx, ec)
		states[ec.ID] = &engState{st: st, err: err}
	}
}

// change converges the engines. all=true is Reconcile: every key that is
// not a desired peer's on its engine is removed, foreign ones included,
// except the keys of desired peers that failed. all=false is Apply: only
// the peers in remove (and old copies of desired peers) are removed.
func (e *Engine) change(ctx context.Context, v *engine.View, desired []engine.Peer, remove []string, all bool) (*engine.Outcome, error) {
	e.wmu.Lock()
	defer e.wmu.Unlock()
	start := time.Now()
	out := &engine.Outcome{Applied: map[string]uint64{}, Failed: map[string]error{}}
	_, byKey, err := e.directory()
	if err != nil {
		return nil, err
	}
	pl, err := e.validate(v, desired, remove, all, byKey, out)
	if err != nil {
		return nil, err
	}
	// Reconcile touches only the view's engines; an Apply's removals look
	// on every configured engine (a revoked key must go wherever it is).
	var scope map[string]bool
	if all {
		scope = map[string]bool{}
		if v != nil {
			for id := range v.Engines {
				if e.byID[id] != nil {
					scope[id] = true
				}
			}
		}
	}
	states := map[string]*engState{}
	e.readAll(ctx, states, scope)
	initial := map[string]*engState{}
	for id, s := range states {
		initial[id] = s
		if s.st != nil {
			e.learn(id, s.st, byKey)
		}
	}

	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.o.Timeout)
	defer cancel()
	for round := 0; ; round++ {
		ops := pl.plan(states)
		if len(ops) == 0 {
			pl.evaluate(states, nil, false)
			break
		}
		touched := e.run(ctx, ops, round > 0)
		for _, o := range ops {
			if o.deferred || o.uncertain {
				touched[o.engine] = true // read it back to know where it stands
			}
		}
		// U13: one fresh get per touched engine after all batches.
		e.readAll(rctx, states, touched)
		last := round == retryRounds || ctx.Err() != nil
		if !pl.evaluate(states, ops, last) || last {
			break
		}
	}
	e.cleanup(rctx, pl, states)

	// Results come from the read-back only, never from errnos. Recreated
	// lists every peer a create was sent for, applied or not: its counters
	// restarted either way.
	for _, it := range pl.items {
		if it.created {
			out.Recreated = append(out.Recreated, it.p.ID)
		}
	}
	for _, it := range pl.items {
		switch {
		case it.done:
			out.Applied[it.p.ID] = it.p.Generation
			if it.created {
				out.Created++
			} else if it.updated {
				out.Updated++
			}
		case it.err != nil:
			out.Failed[it.p.ID] = it.err
		default:
			out.Failed[it.p.ID] = unavailable("the engine did not confirm the peer")
		}
	}
	removedIDs, foreign, removeFailed, missing := pl.removals(initial, states, remove, byKey)
	for id, err := range removeFailed {
		out.Failed[id] = err
	}
	out.RemovedIDs = removedIDs
	out.Removed = len(removedIDs) + foreign
	e.remember(pl, out)
	e.o.Log.Info("AmneziaWG peers changed", slog.Bool("reconcile", all), slog.Int("desired", len(desired)),
		slog.Int("remove", len(remove)), slog.Int("created", out.Created), slog.Int("updated", out.Updated),
		slog.Int("removed", out.Removed), slog.Int("failed", len(out.Failed)), slog.Duration("took", time.Since(start)))
	if missing != nil {
		return nil, missing
	}
	return out, nil
}

// evaluate marks items done or failed from the read-back states after a
// round, and reports whether anything is worth another round. ops nil:
// nothing was sent (every pending item is checked as it stands).
func (pl *planner) evaluate(states map[string]*engState, ops []*op, last bool) bool {
	retry := false
	for _, it := range pl.items {
		if it.done || it.err != nil {
			continue
		}
		s := states[it.ec.ID]
		if s == nil || s.st == nil {
			if s != nil && s.err != nil {
				it.fail(s.err)
			} else {
				it.fail(unavailable("engine %q could not be read back", it.ec.ID))
			}
			continue
		}
		o := it.op
		if o != nil && (o.accepted || o.uncertain) {
			switch o.kind {
			case opCreate:
				it.created = true
			case opUpdate:
				it.updated = true
			case opRemove:
			}
		}
		cur := s.st.peer(it.key)
		elsewhere := false
		for id, other := range states {
			if id != it.ec.ID && other.has(it.key) {
				elsewhere = true
			}
		}
		if cur != nil && exact(cur, it) && !elsewhere {
			it.done = true
			it.recreate = false
			continue
		}
		switch {
		case o != nil && o.dead:
			it.fail(unavailable("engine %q stopped answering", it.ec.ID))
		case o == nil && !elsewhere:
			// Not sent, not exact: a removal it needed (a copy) failed.
			it.fail(unavailable("the engine did not confirm the peer"))
		case o != nil && o.accepted && !elsewhere:
			// Accepted, yet not held as sent: something else changed it.
			it.fail(precondition("engine %q did not hold the peer as sent", it.ec.ID))
		case last:
			it.fail(unavailable("engine %q did not confirm the peer after %d attempts", it.ec.ID, retryRounds+1))
		default:
			// Uncertain or waiting for a removal: try again. A peer created
			// in this call that is there with the wrong addresses is
			// removed and created again ("remove again", U13).
			it.recreate = it.created && cur != nil
			retry = true
		}
	}
	for _, o := range ops {
		if o.kind == opRemove && (o.uncertain || o.deferred) {
			if s := states[o.engine]; s != nil && s.has(o.key) {
				retry = true
			}
		}
	}
	return retry
}

// cleanup removes peers created in this call that failed and are held
// with the wrong addresses: they must not serve addresses the Core did not
// assign. Best effort; a Reconcile removes what is left.
func (e *Engine) cleanup(ctx context.Context, pl *planner, states map[string]*engState) {
	var ops []*op
	for _, it := range pl.items {
		if it.done || !it.created {
			continue
		}
		if s := states[it.ec.ID]; s != nil && s.has(it.key) {
			ops = append(ops, &op{kind: opRemove, engine: it.ec.ID, key: it.key})
		}
	}
	if len(ops) == 0 {
		return
	}
	touched := e.run(ctx, ops, false)
	e.readAll(ctx, states, touched)
}

// removals works out which requested removals happened. It returns the
// removed peer IDs, the number of removed keys no peer ID names
// (Reconcile), the per-peer failures of an Apply's removals, and, for a
// Reconcile, an error when a key that must go could not be verified gone:
// revocation wins, so a removal is never reported done on a guess. The
// keys that must go are, for Reconcile, every key on the view's engines
// that is not kept and, for Apply, the keys of the peers in remove.
func (pl *planner) removals(initial, states map[string]*engState, remove []string,
	byKey map[[32]byte]string) (ids []string, foreign int, failed map[string]error, missing error) {
	requested := map[string]bool{}
	for _, id := range remove {
		requested[id] = true
	}
	required := func(k [32]byte) bool {
		if !pl.dropKey(k) {
			return false
		}
		return pl.all || requested[pl.drop[k]]
	}
	failed = map[string]error{}
	failAll := func(err error) {
		for id := range requested {
			if failed[id] == nil {
				failed[id] = err
			}
		}
	}
	held := map[[32]byte]bool{} // required keys held at the start
	for _, ec := range pl.e.cfgs {
		before, after := initial[ec.ID], states[ec.ID]
		if after == nil {
			continue // not in scope (Reconcile: not in the view)
		}
		if after.st == nil && !isDown(after.err) {
			// Unreadable, not down: a key that must go may still be there.
			err := fmt.Errorf("engine %q could not be read, so the removal cannot be verified: %w", ec.ID, after.err)
			if pl.all {
				missing = err
			}
			failAll(err)
			continue
		}
		if before == nil || before.st == nil {
			continue
		}
		for i := range before.st.peers {
			k := before.st.peers[i].key
			if !required(k) {
				continue
			}
			held[k] = true
			if after.has(k) {
				err := unavailable("engine %q still holds the peer after removing it", ec.ID)
				if pl.all {
					missing = err
				} else if failed[pl.drop[k]] == nil {
					failed[pl.drop[k]] = err
				}
			}
		}
	}
	gone := func(k [32]byte) bool {
		for _, ec := range pl.e.cfgs {
			if states[ec.ID] != nil && states[ec.ID].has(k) {
				return false
			}
		}
		return held[k]
	}
	seen := map[string]bool{}
	for k := range held {
		if !gone(k) {
			continue
		}
		id, named := byKey[k]
		if !pl.all {
			id, named = pl.drop[k], true
			if failed[id] != nil {
				continue
			}
		}
		switch {
		case !named:
			foreign++
		case !seen[id]:
			seen[id] = true
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, foreign, failed, missing
}

// remember updates the learned keys after a change.
func (e *Engine) remember(pl *planner, out *engine.Outcome) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, it := range pl.items {
		if it.done {
			e.learned[it.p.ID] = learnedKey{engine: it.ec.ID, key: it.key}
		}
	}
	for _, id := range out.RemovedIDs {
		delete(e.learned, id)
	}
}

// validate checks the desired peers before anything is written (U10, U11,
// U12). Failures are per peer, in out.Failed; the error is for a call that
// is wrong as a whole.
func (e *Engine) validate(v *engine.View, desired []engine.Peer, remove []string, all bool,
	byKey map[[32]byte]string, out *engine.Outcome) (*planner, error) {
	pl := &planner{e: e, all: all, byKey: map[[32]byte]*item{}, keep: map[[32]byte]bool{}, drop: map[[32]byte]string{}}
	removing := map[string]bool{}
	for _, id := range remove {
		removing[id] = true
	}
	ids := map[string]bool{}
	addrs := map[netip.Prefix]string{}
	perEngine := map[string]int{}
	for _, p := range desired {
		if ids[p.ID] {
			out.Failed[p.ID] = invalid("listed twice in the desired set")
			continue
		}
		ids[p.ID] = true
		if removing[p.ID] {
			return nil, invalid("peer %s is both ensured and removed", p.ID)
		}
		fail := func(err error) {
			out.Failed[p.ID] = err
			if len(p.PublicKey) == 32 {
				pl.keep[[32]byte(p.PublicKey)] = true
			}
		}
		if len(p.PublicKey) != 32 || [32]byte(p.PublicKey) == ([32]byte{}) {
			fail(invalid("public_key must be a non-zero 32-byte key"))
			continue
		}
		key := [32]byte(p.PublicKey)
		if other := pl.byKey[key]; other != nil {
			fail(invalid("public key is also used by desired peer %s", other.p.ID))
			continue
		}
		// Apply: a key the Directory gives another peer is that peer's,
		// unless it is being removed. Reconcile: the desired set is all
		// there is; a key used twice in it fails above.
		if owner, ok := byKey[key]; ok && !all && owner != p.ID && !removing[owner] {
			fail(invalid("public key is already used by RouteVPN peer %s on this node", owner))
			continue
		}
		var info *engine.Info
		if v != nil {
			info = v.Engines[p.Engine]
		}
		ec := e.byID[p.Engine]
		if info == nil || ec == nil {
			fail(precondition("engine %q is not available on this node", p.Engine))
			continue
		}
		if [32]byte(info.PublicKey) == key {
			// The engine ignores its own key as a peer (device/uapi.go:585-592).
			fail(invalid("public key is the engine's own server key"))
			continue
		}
		if err := checkAddresses(p, info); err != nil {
			fail(err)
			continue
		}
		clash := ""
		for _, ip := range p.AllowedIPs {
			if other, dup := addrs[ip]; dup {
				clash = fmt.Sprintf("address %s is also assigned to desired peer %s", ip, other)
			}
		}
		if clash != "" {
			fail(precondition("%s", clash))
			continue
		}
		if perEngine[p.Engine] >= MaxPeers {
			fail(precondition("more than %d peers are desired on engine %q", MaxPeers, p.Engine))
			continue
		}
		perEngine[p.Engine]++
		for _, ip := range p.AllowedIPs {
			addrs[ip] = p.ID
		}
		it := &item{p: p, key: key, ec: ec}
		pl.items = append(pl.items, it)
		pl.byKey[key] = it
	}
	if !all {
		e.mu.Lock()
		learned := maps.Clone(e.learned)
		e.mu.Unlock()
		for _, id := range remove {
			if !engine.ValidPeerID(id) {
				return nil, invalid("peer_id %q is not a canonical UUID", id)
			}
			p, ok, err := e.o.Directory.Peer(id)
			if err != nil {
				return nil, unavailable("reading desired peer %s: %v", id, err)
			}
			if ok && len(p.PublicKey) == 32 {
				pl.drop[[32]byte(p.PublicKey)] = id
			}
			if l, ok := learned[id]; ok {
				if owner, named := byKey[l.key]; !named || owner == id {
					pl.drop[l.key] = id
				}
			}
		}
		// Re-keyed peers: the key a desired peer held before goes with the
		// new one, unless another peer is named by it now.
		for _, it := range pl.items {
			l, ok := learned[it.p.ID]
			if !ok || l.key == it.key {
				continue
			}
			if owner, named := byKey[l.key]; !named || owner == it.p.ID {
				if _, taken := pl.byKey[l.key]; !taken {
					pl.drop[l.key] = it.p.ID
				}
			}
		}
	}
	return pl, nil
}

// checkAddresses: exactly one IPv4 /32 inside the engine's IPv4 subnet,
// plus exactly one IPv6 /128 when, and only when, the engine has an IPv6
// subnet (U12; owner decision 4), placed as engine.CheckPlacement wants.
func checkAddresses(p engine.Peer, info *engine.Info) error {
	if len(p.AllowedIPs) == 0 || !p.AllowedIPs[0].Addr().Is4() || p.AllowedIPs[0].Bits() != 32 {
		return invalid("allowed_ips must start with one IPv4 /32")
	}
	switch {
	case info.HasIPv6() && len(p.AllowedIPs) != 2:
		return precondition("engine %q has an IPv6 subnet: the peer needs one IPv6 /128 as well", info.ID)
	case !info.HasIPv6() && len(p.AllowedIPs) != 1:
		return precondition("engine %q has no IPv6 subnet, but the peer has an IPv6 address", info.ID)
	case len(p.AllowedIPs) == 2 && (!p.AllowedIPs[1].Addr().Is6() || p.AllowedIPs[1].Bits() != 128):
		return invalid("allowed_ips[1] must be an IPv6 /128")
	}
	return engine.CheckPlacement(p, info)
}

// Apply makes the peers in ensure exist exactly as given and removes the
// peers in remove, leaving every other peer alone, in as few UAPI sets as
// the batch size allows. A peer must not be in both lists. Per-peer
// results come from a read-back: RemovedIDs lists the peers in remove that
// were held and are gone; a removal that could not be verified is in
// Failed under its peer ID, like an ensure that failed. Removals look on
// every configured engine. An error means the call failed as a whole.
func (e *Engine) Apply(ctx context.Context, v *engine.View, ensure []engine.Peer, remove []string) (*engine.Outcome, error) {
	return e.change(ctx, v, ensure, remove, false)
}

// Reconcile makes the view's engines hold exactly the desired peers:
// missing ones are created, changed ones updated, and every other key
// removed, foreign ones included, except those of desired peers that
// failed. Engines not in the view are not touched; desired peers on them
// fail. An error means a removal could not be verified.
func (e *Engine) Reconcile(ctx context.Context, v *engine.View, desired []engine.Peer) (*engine.Outcome, error) {
	return e.change(ctx, v, desired, nil, true)
}

// Ensure is Apply with one peer. created is true when the peer was
// (re)created, so its counters restart.
func (e *Engine) Ensure(ctx context.Context, v *engine.View, p engine.Peer) (bool, error) {
	out, err := e.change(ctx, v, []engine.Peer{p}, nil, false)
	if err != nil {
		return false, err
	}
	created := slices.Contains(out.Recreated, p.ID)
	if ferr := out.Failed[p.ID]; ferr != nil {
		return created, ferr
	}
	if _, ok := out.Applied[p.ID]; !ok {
		return created, unavailable("the engine did not confirm the peer")
	}
	return created, nil
}

// Remove removes the peer's key (from the Directory, or the key it was
// last seen with) from every engine and reads it back. removed is false
// when no engine held it. An engine that is down holds nothing.
func (e *Engine) Remove(ctx context.Context, peerID string) (bool, error) {
	out, err := e.change(ctx, nil, nil, []string{peerID}, false)
	if err != nil {
		return false, err
	}
	if ferr := out.Failed[peerID]; ferr != nil {
		return false, ferr
	}
	return slices.Contains(out.RemovedIDs, peerID), nil
}
