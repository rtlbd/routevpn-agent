package awg

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

func TestApplyCreatesAndReadsBack(t *testing.T) {
	h := newHarness(t, 2)
	ps := h.desire(mkPeer(1, 0), mkPeer(2, 0), mkPeer(3, 1))
	out := h.apply(ps)
	if len(out.Applied) != 3 || out.Created != 3 || len(out.Failed) != 0 {
		t.Fatalf("outcome %+v", out)
	}
	for _, p := range ps {
		i := int(p.Engine[1] - '0')
		if !h.holds(i, p) {
			t.Fatalf("peer %s not held on engine %d", p.ID, i)
		}
	}
	slices.Sort(out.Recreated)
	if !slices.Equal(out.Recreated, []string{peerID(1), peerID(2), peerID(3)}) {
		t.Fatalf("recreated %v", out.Recreated)
	}
	// Idempotent: a second Apply writes nothing.
	sets := h.fake[0].setCount() + h.fake[1].setCount()
	out = h.apply(ps)
	if out.Created != 0 || out.Updated != 0 || len(out.Applied) != 3 || len(out.Recreated) != 0 {
		t.Fatalf("second outcome %+v", out)
	}
	if n := h.fake[0].setCount() + h.fake[1].setCount(); n != sets {
		t.Fatalf("a no-op Apply sent %d sets", n-sets)
	}
}

func TestEnsureAndRemove(t *testing.T) {
	h := newHarness(t, 1)
	p := h.desire(mkPeer(1, 0))[0]
	created, err := h.e.Ensure(context.Background(), h.view(), p)
	if err != nil || !created {
		t.Fatalf("Ensure: %v %v", created, err)
	}
	created, err = h.e.Ensure(context.Background(), h.view(), p)
	if err != nil || created {
		t.Fatalf("second Ensure: %v %v", created, err)
	}
	removed, err := h.e.Remove(context.Background(), p.ID)
	if err != nil || !removed {
		t.Fatalf("Remove: %v %v", removed, err)
	}
	if h.present(0, [32]byte(p.PublicKey)) {
		t.Fatal("still held")
	}
	removed, err = h.e.Remove(context.Background(), p.ID)
	if err != nil || removed {
		t.Fatalf("second Remove: %v %v", removed, err)
	}
	// A peer the Directory does not know (and was never seen): nothing to do.
	removed, err = h.e.Remove(context.Background(), peerID(99))
	if err != nil || removed {
		t.Fatalf("unknown Remove: %v %v", removed, err)
	}
	if _, err := h.e.Remove(context.Background(), "not-a-uuid"); !errors.Is(err, engine.ErrInvalid) {
		t.Fatalf("bad ID: %v", err)
	}
}

// C's key change: Remove runs while the Directory still names the old
// key, then Ensure with the new one.
func TestRemoveUsesDirectoryAtCallTime(t *testing.T) {
	h := newHarness(t, 1)
	p := h.desire(mkPeer(1, 0))[0]
	h.apply([]engine.Peer{p})
	removed, err := h.e.Remove(context.Background(), p.ID)
	if err != nil || !removed || h.present(0, [32]byte(p.PublicKey)) {
		t.Fatalf("Remove: %v %v", removed, err)
	}
	nk := peerKey(500)
	q := p
	q.PublicKey, q.Generation = nk[:], 2
	if _, err := h.e.Ensure(context.Background(), h.view(), h.desire(q)[0]); err != nil || !h.holds(0, q) {
		t.Fatalf("Ensure: %v", err)
	}
}

// U10: keys.
func TestValidationKeys(t *testing.T) {
	h := newHarness(t, 1)
	zero := mkPeer(1, 0)
	zero.PublicKey = make([]byte, 32)
	short := mkPeer(2, 0)
	short.PublicKey = short.PublicKey[:31]
	own := mkPeer(3, 0)
	ownKey := pubOf(serverKey(0))
	own.PublicKey = ownKey[:]
	a := mkPeer(4, 0)
	dupKey := mkPeer(5, 0)
	dupKey.PublicKey = a.PublicKey
	// A key the Directory gives another peer that stays.
	other := mkPeer(6, 0)
	stolen := mkPeer(7, 0)
	stolen.PublicKey = other.PublicKey
	h.desire(other)
	out := h.apply([]engine.Peer{zero, short, own, a, dupKey, stolen})
	for _, p := range []engine.Peer{zero, short, own, dupKey, stolen} {
		if err := out.Failed[p.ID]; !errors.Is(err, engine.ErrInvalid) {
			t.Errorf("peer %s: %v, want ErrInvalid", p.ID, err)
		}
	}
	if _, ok := out.Applied[a.ID]; !ok {
		t.Fatalf("valid peer not applied: %v", out.Failed[a.ID])
	}
	if h.fake[0].numPeers() != 1 {
		t.Fatalf("engine holds %d peers", h.fake[0].numPeers())
	}
	// The same desired key twice in a Reconcile: the second fails.
	out, err := h.e.Reconcile(context.Background(), h.view(), []engine.Peer{a, dupKey})
	if err != nil || !errors.Is(out.Failed[dupKey.ID], engine.ErrInvalid) {
		t.Fatalf("reconcile: %v %v", err, out.Failed)
	}
}

// U11: addresses are unique in the desired set and against what the engine
// holds; the engine would silently move them.
func TestValidationAddresses(t *testing.T) {
	h := newHarness(t, 1)
	a := mkPeer(1, 0)
	b := mkPeer(2, 0)
	b.AllowedIPs = a.AllowedIPs
	out := h.apply(h.desire(a, b))
	if !errors.Is(out.Failed[b.ID], engine.ErrPrecondition) || out.Applied[a.ID] != 1 {
		t.Fatalf("outcome %+v", out)
	}
	// A foreign key holds an address a desired peer wants: refused, and the
	// foreign peer keeps it.
	foreign := peerKey(50)
	c := mkPeer(3, 0)
	h.fake[0].with(func(d *fakeDev) { d.insert(c.AllowedIPs[0], d.addPeer(foreign)) })
	sets := h.fake[0].setCount()
	out = h.apply(h.desire(c))
	if !errors.Is(out.Failed[c.ID], engine.ErrPrecondition) {
		t.Fatalf("outcome %+v", out)
	}
	if ips, _ := h.fake[0].peerIPs(foreign); len(ips) != 1 {
		t.Fatal("the foreign peer lost its address")
	}
	if h.fake[0].setCount() != sets {
		t.Fatal("something was written for a refused peer")
	}
	// The holder is removed in the same Apply: the address is free.
	h.dir.put(engine.Peer{ID: peerID(50), PublicKey: foreign[:], Engine: "e0", Generation: 1, AllowedIPs: c.AllowedIPs})
	out = h.apply([]engine.Peer{c}, peerID(50))
	if out.Applied[c.ID] != 1 || !slices.Equal(out.RemovedIDs, []string{peerID(50)}) {
		t.Fatalf("outcome %+v", out)
	}
	if h.present(0, foreign) || !h.holds(0, c) {
		t.Fatal("not swapped")
	}
}

// U12: placement, address families, MaxPeers.
func TestValidationPlacement(t *testing.T) {
	h := newHarness(t, 1)
	at := func(n int, addr string) engine.Peer {
		p := mkPeer(n, 0)
		p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix(addr)}
		return p
	}
	v6 := mkPeer(5, 0)
	v6.AllowedIPs = append(v6.AllowedIPs, netip.MustParsePrefix("fd00::5/128"))
	other := mkPeer(6, 0)
	other.Engine = "nope"
	bad := []engine.Peer{at(1, "10.201.0.5/32"), at(2, "10.200.0.0/32"), at(3, "10.200.0.1/32"), at(4, "10.200.0.255/32"), v6, other}
	out := h.apply(h.desire(bad...))
	for _, p := range bad {
		if !errors.Is(out.Failed[p.ID], engine.ErrPrecondition) {
			t.Errorf("peer %v: %v", p.AllowedIPs, out.Failed[p.ID])
		}
	}
	if h.fake[0].numPeers() != 0 || h.fake[0].setCount() != 0 {
		t.Fatal("something was written")
	}
}

func TestValidationIPv6Engine(t *testing.T) {
	h := newHarness(t, 1, func(o *Options) { o.Engines[0].IPv6 = netip.MustParsePrefix("fd00:200::/64") })
	v4only := mkPeer(1, 0)
	dual := mkPeer(2, 0)
	dual.AllowedIPs = append(dual.AllowedIPs, netip.MustParsePrefix("fd00:200::9/128"))
	out := h.apply(h.desire(v4only, dual))
	if !errors.Is(out.Failed[v4only.ID], engine.ErrPrecondition) || out.Applied[dual.ID] != 1 || !h.holds(0, dual) {
		t.Fatalf("outcome %+v", out)
	}
}

func TestMaxPeers(t *testing.T) {
	if testing.Short() {
		t.Skip("fills an engine with 65,536 peers")
	}
	h := newHarness(t, 1, func(o *Options) { o.Engines[0].IPv4 = netip.MustParsePrefix("10.200.0.0/16") })
	h.fake[0].with(func(d *fakeDev) {
		for n := range MaxPeers {
			d.addPeer(peerKey(100000 + n))
		}
	})
	p := mkPeer(1, 0)
	sets := h.fake[0].setCount()
	out := h.apply(h.desire(p))
	if !errors.Is(out.Failed[p.ID], engine.ErrPrecondition) || h.fake[0].setCount() != sets {
		t.Fatalf("outcome %+v", out)
	}
}

// The engine refuses more peers than the plan expected (someone else added
// peers): the batch is uncertain, bisected, and the read-back decides.
func TestEngineRefusesTooManyPeers(t *testing.T) {
	h := newHarness(t, 1, func(o *Options) { o.BatchSize = 8 })
	h.fake[0].mu.Lock()
	h.fake[0].maxPeers = 5
	h.fake[0].mu.Unlock()
	var ps []engine.Peer
	for n := 1; n <= 8; n++ {
		ps = append(ps, mkPeer(n, 0))
	}
	out := h.apply(h.desire(ps...))
	if len(out.Applied) != 5 || len(out.Failed) != 3 || h.fake[0].numPeers() != 5 {
		t.Fatalf("applied %d failed %d held %d", len(out.Applied), len(out.Failed), h.fake[0].numPeers())
	}
	for id := range out.Applied {
		p, _, _ := h.dir.Peer(id)
		if !h.holds(0, p) {
			t.Fatalf("applied peer %s not held exactly", id)
		}
	}
}

// The plan: removes first; creates with replace_allowed_ips; updates of a
// live peer with update_only, new address before the old one goes, drift
// fixed; never endpoint, fwmark, replace_peers or a peer ID.
func TestPlanShape(t *testing.T) {
	h := newHarness(t, 1)
	keep := mkPeer(1, 0)
	gone := mkPeer(2, 0)
	h.apply(h.desire(keep, gone))
	moved := keep
	moved.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.200.0.77/32")}
	moved.Generation = 2
	h.fake[0].with(func(d *fakeDev) {
		p := d.peers[[32]byte(keep.PublicKey)]
		p.psk[0] = 1
		p.keepalive = rng{25, 25}
	})
	fresh := mkPeer(3, 0)
	before := h.fake[0].setCount()
	out := h.apply(h.desire(moved, fresh), gone.ID)
	if out.Updated != 1 || out.Created != 1 || out.Removed != 1 {
		t.Fatalf("outcome %+v", out)
	}
	sets := h.fake[0].allSets()[before:]
	if len(sets) != 2 {
		t.Fatalf("%d sets, want removes then the rest: %q", len(sets), sets)
	}
	k := func(p engine.Peer) string { return hexKey([32]byte(p.PublicKey)) }
	wantRemove := "public_key=" + k(gone) + "\nremove=true\n\n"
	wantRest := "public_key=" + k(moved) + "\nupdate_only=true\nallowed_ip=10.200.0.77/32\nallowed_ip=-10.200.0.3/32\n" +
		"preshared_key=" + zeroKeyHex + "\npersistent_keepalive_interval=0\n" +
		"public_key=" + k(fresh) + "\nreplace_allowed_ips=true\nallowed_ip=10.200.0.5/32\n\n"
	if sets[0] != wantRemove || sets[1] != wantRest {
		t.Fatalf("sets:\n%q\n%q", sets[0], sets[1])
	}
	if !h.holds(0, moved) || !h.holds(0, fresh) || h.present(0, [32]byte(gone.PublicKey)) {
		t.Fatal("engine state")
	}
	for _, s := range h.fake[0].allSets() {
		for _, banned := range []string{"endpoint=", "fwmark=", "replace_peers", "protocol_version", peerID(1), peerID(2), peerID(3)} {
			if strings.Contains(s, banned) {
				t.Fatalf("payload holds %q", banned)
			}
		}
	}
}

// An engine move is a remove on the old engine and a create on the new one.
func TestEngineMove(t *testing.T) {
	h := newHarness(t, 2)
	p := h.desire(mkPeer(1, 0))[0]
	h.apply([]engine.Peer{p})
	q := mkPeer(1, 1)
	q.Generation = 2
	out := h.apply(h.desire(q))
	if out.Applied[q.ID] != 2 || !slices.Contains(out.Recreated, q.ID) {
		t.Fatalf("outcome %+v", out)
	}
	if h.present(0, [32]byte(p.PublicKey)) || !h.holds(1, q) {
		t.Fatal("not moved")
	}
}

// A re-keyed peer whose old key was not removed first: the old key goes
// with the new one's creation (it held the same address).
func TestKeyRotation(t *testing.T) {
	h := newHarness(t, 1)
	p := h.desire(mkPeer(1, 0))[0]
	h.apply([]engine.Peer{p})
	newKey := peerKey(1001)
	q := p
	q.PublicKey = newKey[:]
	q.Generation = 2
	out := h.apply(h.desire(q))
	if out.Applied[q.ID] != 2 || h.present(0, [32]byte(p.PublicKey)) || !h.holds(0, q) {
		t.Fatalf("outcome %+v failed=%v", out, out.Failed)
	}
}

func TestReconcile(t *testing.T) {
	h := newHarness(t, 2)
	a, b, c := mkPeer(1, 0), mkPeer(2, 0), mkPeer(3, 1)
	h.apply(h.desire(a, b, c))
	foreign := peerKey(60)
	h.fake[1].with(func(d *fakeDev) { d.insert(netip.MustParsePrefix("10.200.1.60/32"), d.addPeer(foreign)) })
	// b stays desired but fails (its engine is unknown): kept.
	bad := b
	bad.Engine = "e9"
	h.dir.del(c.ID)
	out, err := h.e.Reconcile(context.Background(), h.view(), []engine.Peer{a, bad})
	if err != nil {
		t.Fatal(err)
	}
	if out.Applied[a.ID] != 1 || out.Failed[bad.ID] == nil {
		t.Fatalf("outcome %+v", out)
	}
	if !h.holds(0, b) {
		t.Fatal("a failed desired peer was removed")
	}
	if h.present(1, [32]byte(c.PublicKey)) || h.present(1, foreign) {
		t.Fatal("non-desired keys left")
	}
	// c is no longer named by the Directory: counted, not listed.
	if out.Removed != 2 || len(out.RemovedIDs) != 0 {
		t.Fatalf("removed %d %v", out.Removed, out.RemovedIDs)
	}
	h.dir.put(c)
	h.apply([]engine.Peer{c})
	out, err = h.e.Reconcile(context.Background(), h.view(), []engine.Peer{a, b})
	if err != nil || !slices.Equal(out.RemovedIDs, []string{c.ID}) {
		t.Fatalf("%v %+v", err, out)
	}
}

// C requirement 4: Reconcile touches only the view's engines.
func TestReconcileOnlyViewEngines(t *testing.T) {
	h := newHarness(t, 2)
	a, c := mkPeer(1, 0), mkPeer(3, 1)
	h.apply(h.desire(a, c))
	v := h.view()
	delete(v.Engines, "e1")
	sets := h.fake[1].setCount()
	gets := h.fake[1].getCount()
	d := mkPeer(4, 1)
	out, err := h.e.Reconcile(context.Background(), v, []engine.Peer{a, d})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(out.Failed[d.ID], engine.ErrPrecondition) || out.Applied[a.ID] != 1 {
		t.Fatalf("outcome %+v", out)
	}
	if h.fake[1].setCount() != sets || h.fake[1].getCount() != gets || !h.holds(1, c) {
		t.Fatal("an engine outside the view was touched")
	}
}

func TestBothEnsuredAndRemoved(t *testing.T) {
	h := newHarness(t, 1)
	p := h.desire(mkPeer(1, 0))[0]
	if _, err := h.e.Apply(context.Background(), h.view(), []engine.Peer{p}, []string{p.ID}); !errors.Is(err, engine.ErrInvalid) {
		t.Fatalf("err %v", err)
	}
}

// U13: an errno in one batch does not stop the others; the uncertain batch
// is retried with bisection; results come from the read-back.
func TestUncertainBatchBisection(t *testing.T) {
	h := newHarness(t, 1, func(o *Options) { o.BatchSize = 4 })
	var ps []engine.Peer
	for n := 1; n <= 12; n++ {
		ps = append(ps, mkPeer(n, 0))
	}
	poison := ps[5]
	h.fake[0].mu.Lock()
	h.fake[0].refuseKey[[32]byte(poison.PublicKey)] = -1
	h.fake[0].mu.Unlock()
	out := h.apply(h.desire(ps...))
	if len(out.Applied) != 11 || !errors.Is(out.Failed[poison.ID], engine.ErrUnavailable) {
		t.Fatalf("applied %d failed %v", len(out.Applied), out.Failed)
	}
	for _, p := range ps {
		if p.ID != poison.ID && !h.holds(0, p) {
			t.Fatalf("peer %s missing", p.ID)
		}
	}
	if h.present(0, [32]byte(poison.PublicKey)) {
		t.Fatal("poison peer present")
	}
	if !strings.Contains(h.log.String(), "errno=-22") {
		t.Fatal("the errno was not logged")
	}
}

// "Key present with wrong addresses -> remove again": a create that died
// after public_key leaves a peer without its address; the retry removes it
// and creates it again.
func TestPartialCreateIsRemovedAndRecreated(t *testing.T) {
	h := newHarness(t, 1)
	p := mkPeer(1, 0)
	h.fake[0].mu.Lock()
	h.fake[0].refuseIP[p.AllowedIPs[0]] = 1
	h.fake[0].mu.Unlock()
	out := h.apply(h.desire(p))
	if out.Applied[p.ID] != 1 || !h.holds(0, p) || !slices.Contains(out.Recreated, p.ID) {
		t.Fatalf("outcome %+v %v", out, out.Failed)
	}
	// A persistent failure: the half-created peer is not left behind, and
	// it is in Recreated (C requirement 3: its counters restarted).
	q := mkPeer(2, 0)
	h.fake[0].mu.Lock()
	h.fake[0].refuseIP[q.AllowedIPs[0]] = -1
	h.fake[0].mu.Unlock()
	out = h.apply(h.desire(q))
	if out.Failed[q.ID] == nil || h.present(0, [32]byte(q.PublicKey)) || !slices.Contains(out.Recreated, q.ID) {
		t.Fatalf("outcome %+v, present=%v", out, h.present(0, [32]byte(q.PublicKey)))
	}
}

// Kill -9 mid-set: the engine is gone, the remaining peers fail
// ErrUnavailable, and a removal on a dead engine is done (it holds nothing).
func TestKillMidSet(t *testing.T) {
	h := newHarness(t, 1)
	a := h.desire(mkPeer(1, 0))[0]
	h.apply([]engine.Peer{a})
	v := h.view()
	b, c := mkPeer(2, 0), mkPeer(3, 0)
	h.fake[0].mu.Lock()
	h.fake[0].killAfterLines = 3
	h.fake[0].mu.Unlock()
	out, err := h.e.Apply(context.Background(), v, h.desire(b, c), []string{a.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []engine.Peer{b, c} {
		if !errors.Is(out.Failed[p.ID], engine.ErrUnavailable) {
			t.Fatalf("peer %s: %v", p.ID, out.Failed[p.ID])
		}
	}
	if out.Failed[a.ID] != nil || !slices.Equal(out.RemovedIDs, []string{a.ID}) {
		t.Fatalf("removed %v failed %v", out.RemovedIDs, out.Failed[a.ID])
	}
}

// A removal that cannot be verified is a per-peer failure (C requirement
// 2): revocation is never reported done on a guess.
func TestRemoveUnverifiable(t *testing.T) {
	h := newHarness(t, 2)
	p := h.desire(mkPeer(1, 0))[0]
	q := h.desire(mkPeer(2, 0))[0]
	h.apply([]engine.Peer{p, q})
	h.sys.setSock(h.fake[1], func(s *fakeSock) { s.st.mode = sIFSOCK | 0o666 })
	if _, err := h.e.Remove(context.Background(), p.ID); !errors.Is(err, engine.ErrPrecondition) {
		t.Fatalf("err %v", err)
	}
	h.sys.setSock(h.fake[1], func(s *fakeSock) { s.st.mode = sIFSOCK | 0o660 })
	// The engine keeps refusing the removal.
	r := h.desire(mkPeer(3, 0))[0]
	h.apply([]engine.Peer{r})
	h.fake[0].mu.Lock()
	h.fake[0].refuseKey[[32]byte(r.PublicKey)] = -1
	h.fake[0].mu.Unlock()
	if _, err := h.e.Remove(context.Background(), r.ID); !errors.Is(err, engine.ErrUnavailable) {
		t.Fatalf("err %v", err)
	}
	// In Apply, the same goes to Failed; the other removal succeeds.
	out, err := h.e.Apply(context.Background(), h.view(), nil, []string{r.ID, q.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(out.Failed[r.ID], engine.ErrUnavailable) || !slices.Equal(out.RemovedIDs, []string{q.ID}) {
		t.Fatalf("failed %v removed %v", out.Failed, out.RemovedIDs)
	}
	if !h.present(0, [32]byte(r.PublicKey)) || h.present(0, [32]byte(q.PublicKey)) {
		t.Fatal("engine state")
	}
}

func TestDirectoryError(t *testing.T) {
	h := newHarness(t, 1)
	h.dir.err = errors.New("bbolt closed")
	if _, err := h.e.Apply(context.Background(), h.view(), []engine.Peer{mkPeer(1, 0)}, nil); !errors.Is(err, engine.ErrUnavailable) {
		t.Fatalf("err %v", err)
	}
	if _, _, err := h.e.Clients(context.Background()); err == nil {
		t.Fatal("Clients without a directory")
	}
}

// Batches respect BatchSize; one operation per connection (U8).
func TestBatchSize(t *testing.T) {
	h := newHarness(t, 1, func(o *Options) { o.BatchSize = 3 })
	var ps []engine.Peer
	for n := 1; n <= 7; n++ {
		ps = append(ps, mkPeer(n, 0))
	}
	h.apply(h.desire(ps...))
	sets := h.fake[0].allSets()
	if len(sets) != 3 {
		t.Fatalf("%d sets", len(sets))
	}
	for _, s := range sets {
		if n := strings.Count(s, "public_key="); n > 3 {
			t.Fatalf("batch of %d", n)
		}
	}
	h.fake[0].mu.Lock()
	defer h.fake[0].mu.Unlock()
	for _, n := range h.fake[0].opsPer {
		if n > 1 {
			t.Fatalf("a connection carried %d operations", n)
		}
	}
}
