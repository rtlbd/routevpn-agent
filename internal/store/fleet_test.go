package store

// ADR-0048 Phase 3 (fleet nodes): renewals that need no engine work (A2),
// the cached desired-set digest and the expiry index (A4).

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// applied records upserts as applied by the engine (read back).
func appliedOK(t *testing.T, s *Store, gens map[string]uint64) {
	t.Helper()
	var outs []SyncOutcome
	for id, gen := range gens {
		outs = append(outs, SyncOutcome{ID: id, Generation: gen, Op: OpUpsert, OK: true, Engine: "default"})
	}
	if _, err := s.RecordSyncOutcomes(outs, now0); err != nil {
		t.Fatal(err)
	}
}

func upAt(id string, gen uint64, k byte, notAfter time.Time) SyncUpsert {
	u := up(id, gen, k)
	u.Desired.NotAfter = notAfter
	return u
}

func pendingUpserts(t *testing.T, s *Store) []string {
	t.Helper()
	_, ups, err := s.PendingSyncWork()
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(ups))
	for _, w := range ups {
		ids = append(ids, w.ID)
	}
	return ids
}

// A renewal (the same key, addresses and engine at a higher generation
// with a new not_after) of a peer the engine holds is stored as applied at
// once: no engine work, its outcome reported, the expiry moved.
func TestRenewalNeedsNoEngineWork(t *testing.T) {
	s := newTestStore(t)
	t1, t2 := now0.Add(time.Hour), now0.Add(48*time.Hour)
	mustDelta(t, s, 0, 1, []SyncUpsert{upAt(pA, 1, 1, t1)}, nil)
	appliedOK(t, s, map[string]uint64{pA: 1})
	if err := s.MarkSyncReported([]SyncReport{{ID: pA, State: *state(t, s, pA)}}, now0); err != nil {
		t.Fatal(err)
	}

	ch := mustDelta(t, s, 1, 2, []SyncUpsert{upAt(pA, 2, 1, t2)}, nil)
	if ch.Changed || ch.Renewed != 1 || ch.Durable != 2 {
		t.Fatalf("change %+v, want one renewal and no engine work", ch)
	}
	if ids := pendingUpserts(t, s); len(ids) != 0 {
		t.Fatalf("engine work after a renewal: %v", ids)
	}
	if ps := state(t, s, pA); ps.Generation != 2 || ps.Op != OpUpsert || ps.Status != StatusApplied || ps.Reported {
		t.Fatalf("state %+v, want applied at 2 and unreported", ps)
	}
	ap, _, err := s.PeerState(pA)
	if err != nil || ap == nil || ap.Generation != 2 || ap.Engine != "default" {
		t.Fatalf("applied record %+v %v", ap, err)
	}
	if d := desired(t, s, pA); d.Generation != 2 || !d.NotAfter.Equal(t2) {
		t.Fatalf("desired %+v", d)
	}
	reps, err := s.UnreportedSync(10)
	if err != nil || len(reps) != 1 || reps[0].ID != pA || reps[0].State.Generation != 2 {
		t.Fatalf("unreported %+v %v", reps, err)
	}
	// The old expiry no longer removes the peer; the new one does.
	if ids, err := s.ExpireDesired(node, t1, now0); err != nil || len(ids) != 0 {
		t.Fatalf("expired at the old not_after: %v %v", ids, err)
	}
	if ids, err := s.ExpireDesired(node, t2, now0); err != nil || len(ids) != 1 || ids[0] != pA {
		t.Fatalf("not expired at the new not_after: %v %v", ids, err)
	}
}

// Anything but a pure renewal of an applied peer is engine work as before.
func TestRenewalOnlyForAnAppliedPeerWithTheSameEngineFields(t *testing.T) {
	t1, t2 := now0.Add(time.Hour), now0.Add(48*time.Hour)
	for _, tc := range []struct {
		name    string
		applied bool
		next    SyncUpsert
		renewed bool
	}{
		{"renewal", true, upAt(pA, 2, 1, t2), true},
		{"not_after removed", true, upAt(pA, 2, 1, time.Time{}), true},
		{"first generation not applied yet", false, upAt(pA, 2, 1, t2), false},
		{"new key", true, upAt(pA, 2, 2, t2), false},
		{"new address", true, func() SyncUpsert {
			u := upAt(pA, 2, 1, t2)
			u.Desired.AllowedIPs = []string{"10.200.0.99/32"}
			return u
		}(), false},
		{"other engine", true, func() SyncUpsert {
			u := upAt(pA, 2, 1, t2)
			u.Desired.EngineID = "alt"
			return u
		}(), false},
		{"invalid", true, SyncUpsert{ID: pA, Generation: 2, Invalid: ReasonInvalidPeer}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			mustDelta(t, s, 0, 1, []SyncUpsert{upAt(pA, 1, 1, t1)}, nil)
			if tc.applied {
				appliedOK(t, s, map[string]uint64{pA: 1})
			}
			ch := mustDelta(t, s, 1, 2, []SyncUpsert{tc.next}, nil)
			if got := ch.Renewed == 1; got != tc.renewed || ch.Changed == tc.renewed {
				t.Fatalf("change %+v, renewal %v", ch, tc.renewed)
			}
			ps := state(t, s, pA)
			if tc.renewed != (ps.Status == StatusApplied) {
				t.Fatalf("state %+v", ps)
			}
		})
	}
}

// A renewal after the applied outcome was pruned (no peer state, only the
// applied record), and in a snapshot, needs no engine work either.
func TestRenewalAfterPruningAndInASnapshot(t *testing.T) {
	s := newTestStore(t)
	t1, t2, t3 := now0.Add(time.Hour), now0.Add(48*time.Hour), now0.Add(96*time.Hour)
	mustDelta(t, s, 0, 1, []SyncUpsert{upAt(pA, 1, 1, t1), upAt(pB, 1, 2, t1)}, nil)
	appliedOK(t, s, map[string]uint64{pA: 1, pB: 1})
	reps, _ := s.UnreportedSync(10)
	if err := s.MarkSyncReported(reps, now0); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneSyncStates(now0.Add(time.Hour), syncGraceForTest); err != nil || n != 2 {
		t.Fatalf("pruned %d %v", n, err)
	}
	if ch := mustDelta(t, s, 1, 2, []SyncUpsert{upAt(pA, 2, 1, t2)}, nil); ch.Renewed != 1 || ch.Changed {
		t.Fatalf("after pruning: %+v", ch)
	}
	stage(t, s, snap1, 5, Chunk{Upserts: []SyncUpsert{upAt(pA, 3, 1, t3), upAt(pB, 4, 2, t3)}})
	ch, _, err := s.CommitSnapshot(node, snap1, 5, 1, now0)
	if err != nil || ch.Renewed != 2 {
		t.Fatalf("snapshot: %+v %v", ch, err)
	}
	if ids := pendingUpserts(t, s); len(ids) != 0 {
		t.Fatalf("engine work after a renewing snapshot: %v", ids)
	}
	if ids, err := s.ExpireDesired(node, t2, now0); err != nil || len(ids) != 0 {
		t.Fatalf("expired early: %v %v", ids, err)
	}
	if ids, err := s.ExpireDesired(node, t3, now0); err != nil || len(ids) != 2 {
		t.Fatalf("expiry: %v %v", ids, err)
	}
}

// With the desired set full, a delta that removes one peer and adds
// another stores the new one: the bound counts the removes made earlier
// in the same transaction (the count is read lazily).
func TestBoundCountsRemovesInTheSameDelta(t *testing.T) {
	if testing.Short() {
		t.Skip("writes 65,536 peers")
	}
	s := newTestStore(t)
	rev := fillFleet(t, s, MaxSyncPeers, nil, false)
	extra := fleetID(MaxSyncPeers)
	mustDelta(t, s, rev, rev+1, []SyncUpsert{{ID: extra, Generation: 1, Desired: fleetRec(MaxSyncPeers, time.Time{})}},
		[]SyncRemove{rm(fleetID(0), 1)})
	if ps := state(t, s, extra); ps == nil || ps.Status != StatusPending || desired(t, s, extra) == nil {
		t.Fatalf("new peer after a remove in the same delta: %+v", ps)
	}
	over := fleetID(MaxSyncPeers + 1)
	mustDelta(t, s, rev+1, rev+2, []SyncUpsert{{ID: over, Generation: 1, Desired: fleetRec(MaxSyncPeers+1, time.Time{})}}, nil)
	if ps := state(t, s, over); ps == nil || ps.LastError != ReasonTooManyPeers {
		t.Fatalf("peer over the bound: %+v", ps)
	}
}

// --- the cached digest ------------------------------------------------------------

// wantCachedStatusExact checks that the status served after a write (from
// the cache when the write kept it) equals a full recomputation.
func wantCachedStatusExact(t *testing.T, s *Store, what string) {
	t.Helper()
	got, err := s.SyncStatus(node)
	if err != nil {
		t.Fatal(err)
	}
	s.invalidateDigest()
	want, err := s.SyncStatus(node)
	if err != nil {
		t.Fatal(err)
	}
	got.TxID, want.TxID = 0, 0
	if got != want {
		t.Fatalf("after %s: status %+v, recomputed %+v", what, got, want)
	}
}

// Every write path leaves a status equal to a recomputation: the digest
// cache is invalidated by every write that can change it.
func TestDigestCacheFollowsEveryWrite(t *testing.T) {
	s := newTestStore(t)
	t1 := now0.Add(time.Hour)
	steps := []struct {
		name string
		do   func() error
	}{
		{"delta", func() error {
			_, err := s.ApplyDelta(node, 0, 1, []SyncUpsert{upAt(pA, 1, 1, t1), up(pB, 1, 2)}, nil, now0)
			return err
		}},
		{"outcomes", func() error {
			_, err := s.RecordSyncOutcomes([]SyncOutcome{{ID: pA, Generation: 1, Op: OpUpsert, OK: true, Engine: "default"},
				{ID: pB, Generation: 1, Op: OpUpsert, Retryable: true, Reason: "engine_error"}}, now0)
			return err
		}},
		{"reported", func() error {
			reps, err := s.UnreportedSync(10)
			if err != nil {
				return err
			}
			return s.MarkSyncReported(reps, now0)
		}},
		{"unreport all", s.UnreportAllSync},
		{"renewal", func() error {
			_, err := s.ApplyDelta(node, 1, 2, []SyncUpsert{upAt(pA, 2, 1, now0.Add(2*time.Hour))}, nil, now0)
			return err
		}},
		{"invalid upsert", func() error {
			_, err := s.ApplyDelta(node, 2, 3, []SyncUpsert{{ID: pC, Generation: 5, Invalid: ReasonInvalidPeer}}, nil, now0)
			return err
		}},
		{"remove only", func() error {
			_, err := s.ApplyRemoves(node, []SyncRemove{rm(pB, 1)}, now0)
			return err
		}},
		{"restored", func() error {
			return s.RecordRestored(map[string]uint64{pA: 2}, nil, now0)
		}},
		{"expiry", func() error {
			_, err := s.ExpireDesired(node, now0.Add(3*time.Hour), now0)
			return err
		}},
		{"prune states", func() error {
			_, err := s.PruneSyncStates(now0.Add(time.Hour), time.Minute)
			return err
		}},
		{"prune nothing", func() error {
			_, err := s.PruneSyncStates(now0.Add(time.Hour), time.Minute)
			return err
		}},
		{"snapshot", func() error {
			if _, err := s.StageBegin(node, snap1, 9, 1); err != nil {
				return err
			}
			if _, err := s.StageChunk(node, snap1, 0, Chunk{Upserts: []SyncUpsert{up(pA, 3, 1), up(pB, 3, 2)}}); err != nil {
				return err
			}
			_, _, err := s.CommitSnapshot(node, snap1, 9, 1, now0)
			return err
		}},
		{"tombstone over a desired peer", func() error { return s.Revoke(pB, 7, now0) }},
		{"tombstones pruned", func() error {
			_, err := s.PruneTombstones(now0.Add(TombstoneRetention + time.Hour))
			return err
		}},
		{"applied", func() error { return s.SetApplied(pA, Applied{Generation: 3, Engine: "default", At: now0}) }},
		{"usage", func() error {
			_, err := s.ObserveUsage(map[string][2]uint64{pA: {1, 2}})
			return err
		}},
		{"usage epoch", func() error { return s.NewUsageEpoch(pA) }},
		{"meta", func() error { return s.SetMeta("x", "y") }},
		{"time floor", func() error { return s.SetTimeFloor(now0, time.Second) }},
		{"forget", func() error { return s.Forget([]string{pA}) }},
		{"mailbox put", func() error {
			return s.PutDesired(pC, Desired{Generation: 9, PublicKey: syncRec(3).PublicKey, EngineID: "default"})
		}},
		{"mailbox revoke", func() error { return s.RevokeDesired(pA, 10, now0) }},
		{"mailbox delete", func() error { return s.DeleteDesired([]string{pC}) }},
		{"leave", func() error {
			_, _, err := s.LeaveSync()
			return err
		}},
		{"mailbox set", func() error { return s.PutDesiredSet(map[string]Desired{pB: *syncRec(2)}, true) }},
		{"reset cursor", s.ResetSyncCursor},
	}
	for _, step := range steps {
		if _, err := s.SyncStatus(node); err != nil { // fills the cache
			t.Fatal(err)
		}
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		wantCachedStatusExact(t, s, step.name)
	}
}

// The cache is used: a write that keeps the digest does not make the next
// status read the desired set again.
func TestDigestCacheIsUsed(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1)}, nil)
	first, err := s.SyncStatus(node)
	if err != nil {
		t.Fatal(err)
	}
	// Change a desired record behind the store's back (no update): a
	// status served from the cache still has the old digest.
	err = s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(bucketPeerState).Delete([]byte(pA)); err != nil {
			return err
		}
		return tx.Bucket(bucketDesired).Delete([]byte(pA))
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ObserveUsage(map[string][2]uint64{pA: {1, 1}}); err != nil {
		t.Fatal(err)
	}
	// The status tick's pruning that deletes nothing keeps the cache too.
	if n, err := s.PruneSyncStates(now0, time.Minute); err != nil || n != 0 {
		t.Fatalf("pruned %d %v", n, err)
	}
	cached, err := s.SyncStatus(node)
	if err != nil || cached.Digest != first.Digest || cached.DesiredCount != 1 {
		t.Fatalf("status not served from the cache: %+v %v", cached, err)
	}
	s.invalidateDigest()
	if fresh, _ := s.SyncStatus(node); fresh.DesiredCount != 0 {
		t.Fatalf("recomputed %+v", fresh)
	}
}

// freshStatus is the status recomputed without the cache.
func freshStatus(t *testing.T, s *Store) SyncStatus {
	t.Helper()
	s.invalidateDigest()
	st, err := s.SyncStatus(node)
	if err != nil {
		t.Fatal(err)
	}
	st.TxID = 0
	return st
}

// wantStatusOfItsRevision checks that a status taken while a write was
// in flight reports the digest of the state it read: never an old
// digest at the new revision (the Core would see a false
// digest_mismatch and send a full snapshot).
func wantStatusOfItsRevision(t *testing.T, got SyncStatus, before, after SyncStatus) {
	t.Helper()
	got.TxID = 0
	switch got.DurableRevision {
	case after.DurableRevision:
		if got != after {
			t.Fatalf("status at revision %d: %+v, want %+v", got.DurableRevision, got, after)
		}
	case before.DurableRevision:
		if got != before {
			t.Fatalf("status at revision %d: %+v, want %+v", got.DurableRevision, got, before)
		}
	default:
		t.Fatalf("status at revision %d, want %d or %d", got.DurableRevision, before.DurableRevision, after.DurableRevision)
	}
}

// A status read between a digest write's commit and the end of its
// update sees the new revision, so it must not be served from the
// digest cached before the write.
func TestDigestCacheStatusBetweenCommitAndBump(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1)}, nil)
	before := freshStatus(t, s) // fills the cache
	var during SyncStatus
	var duringErr error
	s.testAfterCommit = func() {
		s.testAfterCommit = nil
		during, duringErr = s.SyncStatus(node)
	}
	mustDelta(t, s, 1, 2, []SyncUpsert{up(pB, 1, 2)}, nil)
	if duringErr != nil {
		t.Fatal(duringErr)
	}
	if during.DurableRevision != 2 {
		t.Fatalf("the hook did not run between commit and bump: %+v", during)
	}
	after := freshStatus(t, s)
	wantStatusOfItsRevision(t, during, before, after)
	// Nothing read during the write was cached under a count it does not
	// belong to.
	wantCachedStatusExact(t, s, "a status during the write")
}

// A status whose read transaction starts after a whole digest write that
// committed once it had loaded the count must not use the digest cached
// before that write either.
func TestDigestCacheWriteBetweenCountAndRead(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1)}, nil)
	before := freshStatus(t, s) // fills the cache
	s.testBeforeStatusRead = func() {
		s.testBeforeStatusRead = nil
		mustDelta(t, s, 1, 2, []SyncUpsert{up(pB, 1, 2)}, nil)
	}
	during, err := s.SyncStatus(node)
	if err != nil {
		t.Fatal(err)
	}
	if during.DurableRevision != 2 {
		t.Fatalf("the hook did not write between count and read: %+v", during)
	}
	after := freshStatus(t, s)
	wantStatusOfItsRevision(t, during, before, after)
	wantCachedStatusExact(t, s, "a write during the status")
}

// A status read while a digest write is counted but not yet committed
// sees the old state: it must not cache that under the write's count,
// or every status after the commit would report the old digest.
func TestDigestCacheStatusDuringUncommittedWrite(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1)}, nil)
	before := freshStatus(t, s) // fills the cache
	var during SyncStatus
	err := s.update(func(tx *bolt.Tx) error {
		var err error
		if during, err = s.SyncStatus(node); err != nil {
			return err
		}
		if err := tx.Bucket(bucketPeerState).Delete([]byte(pA)); err != nil {
			return err
		}
		return tx.Bucket(bucketDesired).Delete([]byte(pA))
	})
	if err != nil {
		t.Fatal(err)
	}
	during.TxID = 0
	if during != before {
		t.Fatalf("status before the commit %+v, want %+v", during, before)
	}
	wantCachedStatusExact(t, s, "a status before the commit")
}

// Statuses read concurrently with digest writes always report the digest
// of their revision: delta r adds the r-th peer, so a status at revision
// r has r desired peers.
func TestDigestCacheConcurrentStatuses(t *testing.T) {
	s := newTestStore(t)
	const writes = 150
	var wg sync.WaitGroup
	stop := make(chan struct{})
	errs := make(chan error, 4)
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				st, err := s.SyncStatus(node)
				if err == nil && uint64(st.DesiredCount) != st.DurableRevision {
					err = fmt.Errorf("status at revision %d has %d desired peers", st.DurableRevision, st.DesiredCount)
				}
				if err != nil {
					errs <- err
					return
				}
			}
		})
	}
	for i := range writes {
		if _, err := s.ApplyDelta(node, uint64(i), uint64(i+1),
			[]SyncUpsert{{ID: fleetID(i), Generation: 1, Desired: fleetRec(i, time.Time{})}}, nil, now0); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	wantCachedStatusExact(t, s, "concurrent statuses")
}

// keepsDigest lists the only writes allowed to keep the cached digest,
// with why each never changes it (desired records, tombstones, and the
// existence, op and generation of peer states are its inputs).
var keepsDigest = map[string]string{
	"SetApplied":         "applied records only",
	"SetAppliedMany":     "applied records only",
	"Forget":             "applied records only",
	"NewUsageEpoch":      "usage only",
	"ObserveUsage":       "usage only",
	"UnreportUsage":      "usage only",
	"SetMeta":            "meta only (the store ID is read on every status)",
	"ClearRefused":       "meta only",
	"SetTimeFloor":       "meta only",
	"SetEngineSettings":  "engine settings only",
	"EnsureStoreID":      "meta only (the store ID is read on every status)",
	"StageBegin":         "snapshot staging only",
	"StageChunk":         "snapshot staging only",
	"DiscardStaging":     "snapshot staging only",
	"RecordSyncOutcomes": "status, Removing and the applied record of existing states; never their op or generation",
	"MarkSyncReported":   "reported marks only",
	"UnreportAllSync":    "reported marks only",
}

// changesDigestWhenItDeletes lists the writes that invalidate the digest
// only when they report a change (updateIfChanged): frequent writes that
// mostly change nothing.
var changesDigestWhenItDeletes = map[string]string{
	"PruneSyncStates": "every status tick; invalidates when a state was deleted",
	"PruneTombstones": "hourly; invalidates when a tombstone was deleted",
	"ExpireDesired":   "every apply round once due; invalidates when a peer expired",
}

// Every write of the package goes through update, updateIfChanged or
// updateKeepsDigest, and only the writes listed above use the latter two:
// a new write path invalidates the digest unless someone decides
// otherwise here.
func TestEveryWriteInvalidatesOrIsListed(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var keeping, conditional []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch name := sel.Sel.Name; {
				case name == "updateKeepsDigest":
					keeping = append(keeping, fn.Name.Name)
				case name == "updateIfChanged":
					conditional = append(conditional, fn.Name.Name)
				case (name == "Update" || name == "Batch") && isDBField(sel.X):
					if !slices.Contains([]string{"update", "updateIfChanged", "updateKeepsDigest"}, fn.Name.Name) {
						t.Errorf("%s: %s calls bbolt's %s directly; use update or updateKeepsDigest", fset.Position(sel.Pos()), fn.Name.Name, name)
					}
				}
				return true
			})
		}
	}
	for _, c := range []struct {
		got  []string
		list map[string]string
	}{{keeping, keepsDigest}, {conditional, changesDigestWhenItDeletes}} {
		slices.Sort(c.got)
		var listed []string
		for name := range c.list {
			listed = append(listed, name)
		}
		slices.Sort(listed)
		if !slices.Equal(c.got, listed) {
			t.Errorf("writes %v, listed %v", c.got, listed)
		}
	}
}

// isDBField: x is s.db (the Store's database).
func isDBField(x ast.Expr) bool {
	sel, ok := x.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "db"
}

// --- the expiry index ---------------------------------------------------------------

// A cursor written before the index existed (Phase 2) gets it built on
// the first due expiry; records with a not_after are found.
func TestExpiryIndexIsBuiltForAnOlderCursor(t *testing.T) {
	s := newTestStore(t)
	t1 := now0.Add(time.Hour)
	mustDelta(t, s, 0, 1, []SyncUpsert{upAt(pA, 1, 1, t1), up(pB, 1, 2)}, nil)
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.DeleteBucket(bucketExpiry); err != nil {
			return err
		}
		c, _ := readCursor(tx, node)
		c.ExpiryIndexed = false
		return writeCursor(tx, c)
	})
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := s.ExpireDesired(node, t1, now0); err != nil || len(ids) != 1 || ids[0] != pA {
		t.Fatalf("%v %v", ids, err)
	}
	c, _, _ := s.SyncCursor(node)
	if !c.ExpiryIndexed || !c.NextExpiry.IsZero() {
		t.Fatalf("cursor %+v", c)
	}
}

// After leaving and joining again, a snapshot that names a kept peer
// exactly as stored (no write) still leaves its expiry indexed.
func TestExpiryAfterLeavingAndJoiningAgain(t *testing.T) {
	s := newTestStore(t)
	t1 := now0.Add(time.Hour)
	mustDelta(t, s, 0, 1, []SyncUpsert{upAt(pA, 1, 1, t1)}, nil)
	if _, _, err := s.LeaveSync(); err != nil {
		t.Fatal(err)
	}
	stage(t, s, snap1, 4, Chunk{Upserts: []SyncUpsert{upAt(pA, 1, 1, t1)}})
	if _, _, err := s.CommitSnapshot(node, snap1, 4, 1, now0); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.ExpireDesired(node, t1, now0); err != nil || len(ids) != 1 {
		t.Fatalf("%v %v", ids, err)
	}
}

// A mass expiry is removed in transactions of MaxExpiryPerCall; the cursor
// stays due until all are gone.
func TestMassExpiryIsBounded(t *testing.T) {
	s := newTestStore(t)
	end := now0.Add(time.Hour)
	n := MaxExpiryPerCall + 904
	fillFleet(t, s, n, func(int) time.Time { return end }, true)
	var got []int
	for range 3 {
		ids, err := s.ExpireDesired(node, end, now0)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, len(ids))
	}
	if !slices.Equal(got, []int{MaxExpiryPerCall, 904, 0}) {
		t.Fatalf("expired per call %v", got)
	}
	if st, _ := s.SyncStatus(node); st.DesiredCount != 0 {
		t.Fatalf("left %d", st.DesiredCount)
	}
	if c, _, _ := s.SyncCursor(node); !c.NextExpiry.IsZero() {
		t.Fatalf("next expiry %v", c.NextExpiry)
	}
}

// Mailbox writes keep the index exact: a record overwritten without a
// not_after no longer expires; a replaced set drops every entry.
func TestExpiryIndexFollowsMailboxWrites(t *testing.T) {
	s := newTestStore(t)
	t1 := now0.Add(time.Hour)
	mustDelta(t, s, 0, 1, []SyncUpsert{upAt(pA, 1, 1, t1), upAt(pB, 1, 2, t1)}, nil)
	if err := s.PutDesired(pA, Desired{Generation: 2, PublicKey: syncRec(1).PublicKey, AllowedIPs: syncRec(1).AllowedIPs, EngineID: "default"}); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.ExpireDesired(node, t1, now0); err != nil || !slices.Equal(ids, []string{pB}) {
		t.Fatalf("%v %v", ids, err)
	}
	err := s.db.View(func(tx *bolt.Tx) error {
		if k, _ := tx.Bucket(bucketExpiry).Cursor().First(); k != nil {
			t.Errorf("index entry left: %x", k)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
