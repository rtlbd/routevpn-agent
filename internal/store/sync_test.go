package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

const (
	node  = "11111111-1111-4111-8111-111111111111"
	other = "22222222-2222-4222-8222-222222222222"
	pA    = "00000000-0000-4000-8000-00000000000a"
	pB    = "00000000-0000-4000-8000-00000000000b"
	pC    = "00000000-0000-4000-8000-00000000000c"
	snap1 = "33333333-3333-4333-8333-333333333331"
	snap2 = "33333333-3333-4333-8333-333333333332"
)

var now0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func openPath(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func syncRec(k byte) *Desired {
	return &Desired{PublicKey: bytes.Repeat([]byte{k}, 32), AllowedIPs: []string{fmt.Sprintf("10.200.0.%d/32", k)}, EngineID: "default"}
}

func up(id string, gen uint64, k byte) SyncUpsert {
	return SyncUpsert{ID: id, Generation: gen, Desired: syncRec(k)}
}

func rm(id string, gen uint64) SyncRemove { return SyncRemove{ID: id, Generation: gen} }

func mustDelta(t *testing.T, s *Store, from, to uint64, ups []SyncUpsert, rms []SyncRemove) SyncChange {
	t.Helper()
	ch, err := s.ApplyDelta(node, from, to, ups, rms, now0)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func state(t *testing.T, s *Store, id string) *PeerState {
	t.Helper()
	ps, err := s.SyncPeerState(id)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func desired(t *testing.T, s *Store, id string) *Desired {
	t.Helper()
	d, err := s.Desired(id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The digest is the documented one (the Core's
// docs/grpc/agent-protocol.md#desired-set-digest): SHA-256 over
// "<peer_id> <generation>\n" per peer, sorted by the lower-case UUID text
// in byte order, generation in decimal; the empty set hashes "". The
// expected values were computed independently (Python hashlib).
func TestDigestGoldenVector(t *testing.T) {
	gens := map[string]uint64{
		"a0000000-0000-4000-8000-000000000001": 1,
		"0a000000-0000-4000-8000-000000000002": 9223372036854775807,
		"00000000-0000-4000-8000-00000000000f": 7,
		"00000000-0000-4000-8000-0000000000f0": 42,
	}
	for _, tc := range []struct {
		gens map[string]uint64
		want string
	}{
		{gens, "c64311418c456fd860e1458f2218f30db6604170323f5be19d69bdcc5aff9e8f"},
		{nil, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{map[string]uint64{pA: 1}, "5dadf5d3eb4136a1502e067c4786f872b63b8c7fc212a611a22f4dfa60540475"},
	} {
		got := Digest(tc.gens)
		if hex.EncodeToString(got[:]) != tc.want {
			t.Errorf("Digest(%v) = %x, want %s", tc.gens, got, tc.want)
		}
	}
	if hex.EncodeToString(EmptyDigest()) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Error("EmptyDigest is not SHA-256 of the empty string")
	}
}

// SyncStatus digests the stored desired set: removed and tombstoned peers
// are out, a peer that failed the Agent's checks is in (the Core desires
// it), and the count is the number of lines.
func TestSyncStatusDigestsTheDesiredSet(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1), up(pB, 2, 2), {ID: pC, Generation: 5, Invalid: ReasonInvalidPeer}}, nil)
	mustDelta(t, s, 1, 2, nil, []SyncRemove{rm(pB, 2)})
	st, err := s.SyncStatus(node)
	if err != nil {
		t.Fatal(err)
	}
	want := Digest(map[string]uint64{pA: 1, pC: 5})
	if st.Digest != want || st.DesiredCount != 2 || st.DurableRevision != 2 {
		t.Fatalf("status = %+v, want digest %x count 2 revision 2", st, want)
	}
	if st.FailedPeers != 1 || st.PendingPeers != 1 {
		t.Fatalf("failed/pending = %d/%d, want 1/1", st.FailedPeers, st.PendingPeers)
	}
	if st.StoreID != "" {
		t.Fatal("store ID before EnsureStoreID")
	}
	// Another node's cursor reads as none.
	if st, _ := s.SyncStatus(other); st.DurableRevision != 0 {
		t.Fatalf("another node's cursor: %d", st.DurableRevision)
	}
}

func TestStoreIDIsStableAndNewWithANewStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	s := openPath(t, path)
	id, err := s.EnsureStoreID()
	if err != nil || len(id) != 36 {
		t.Fatalf("%q %v", id, err)
	}
	again, _ := s.EnsureStoreID()
	if again != id {
		t.Fatalf("store ID changed: %s, %s", id, again)
	}
	if other, _ := newTestStore(t).EnsureStoreID(); other == id {
		t.Fatal("two stores share an ID")
	}
}

func TestApplyDeltaCursor(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.ApplyDelta(node, 3, 5, nil, nil, now0); !errors.Is(err, ErrCursorMismatch) {
		t.Fatalf("gap: %v", err)
	}
	ch := mustDelta(t, s, 0, 2, []SyncUpsert{up(pA, 1, 1)}, nil)
	if !ch.Changed || ch.Durable != 2 {
		t.Fatalf("%+v", ch)
	}
	// A replay at or below the cursor changes nothing.
	ch = mustDelta(t, s, 0, 2, []SyncUpsert{up(pA, 9, 9)}, nil)
	if ch.Changed || ch.Durable != 2 || desired(t, s, pA).Generation != 1 {
		t.Fatalf("replay changed something: %+v", ch)
	}
	ch, err := s.ApplyDelta(node, 1, 3, nil, nil, now0)
	if !errors.Is(err, ErrCursorMismatch) || ch.Durable != 2 {
		t.Fatalf("wrong from: %+v %v", ch, err)
	}
	if _, err := s.ApplyDelta(node, 2, 3, []SyncUpsert{up(pA, 2, 1)}, []SyncRemove{rm(pA, 2)}, now0); err == nil {
		t.Fatal("a peer listed twice was accepted")
	}
}

func TestApplyDeltaFencing(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 5, 1)}, nil)
	// A remove below the desired generation is ignored.
	ch := mustDelta(t, s, 1, 2, nil, []SyncRemove{rm(pA, 4)})
	if ch.Ignored != 1 || desired(t, s, pA) == nil || state(t, s, pA).Op != OpUpsert {
		t.Fatalf("older remove applied: %+v", ch)
	}
	// An upsert not above the desired generation is ignored.
	ch = mustDelta(t, s, 2, 3, []SyncUpsert{up(pA, 5, 7)}, nil)
	if ch.Ignored != 1 || desired(t, s, pA).PublicKey[0] != 1 {
		t.Fatalf("same generation replaced the record: %+v", ch)
	}
	// The remove at the generation goes through: record gone, tombstone,
	// pending remove that keeps the key; the applied record stays.
	if err := s.SetApplied(pA, Applied{Generation: 5, Engine: "default"}); err != nil {
		t.Fatal(err)
	}
	mustDelta(t, s, 3, 4, nil, []SyncRemove{rm(pA, 5)})
	ps := state(t, s, pA)
	if desired(t, s, pA) != nil || ps.Op != OpRemove || ps.Status != StatusPending || ps.Removing == nil || ps.Removing.PublicKey[0] != 1 {
		t.Fatalf("remove: desired %v, state %+v", desired(t, s, pA), ps)
	}
	if a, tomb, _ := s.PeerState(pA); a == nil || tomb == nil || tomb.Generation != 5 {
		t.Fatalf("applied %v tombstone %v", a, tomb)
	}
	// Not above the tombstone: ignored.
	ch = mustDelta(t, s, 4, 5, []SyncUpsert{up(pA, 5, 1)}, nil)
	if ch.Ignored != 1 || desired(t, s, pA) != nil {
		t.Fatalf("upsert at the tombstone applied: %+v", ch)
	}
	// A second remove of the same peer keeps the key.
	mustDelta(t, s, 5, 6, nil, []SyncRemove{rm(pA, 6)})
	if ps := state(t, s, pA); ps.Generation != 6 || ps.Removing == nil || ps.Removing.PublicKey[0] != 1 {
		t.Fatalf("key lost: %+v", ps)
	}
}

func TestInvalidPeerFailsWithoutRejectingTheDelta(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1)}, nil)
	ch := mustDelta(t, s, 1, 2, []SyncUpsert{{ID: pA, Generation: 2, Invalid: ReasonInvalidPeer}, up(pB, 1, 2)}, nil)
	if ch.Durable != 2 || desired(t, s, pB) == nil {
		t.Fatalf("delta rejected: %+v", ch)
	}
	ps := state(t, s, pA)
	if desired(t, s, pA) != nil || ps.Status != StatusFailed || ps.Retryable || ps.LastError != ReasonInvalidPeer {
		t.Fatalf("invalid peer: %+v", ps)
	}
	// Its old key still leaves the engine.
	removals, _, err := s.PendingSyncWork()
	if err != nil || len(removals) != 1 || removals[0].ID != pA {
		t.Fatalf("removals %v %v", removals, err)
	}
}

func TestRemoveOnlyKeepsTheCursor(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 7, []SyncUpsert{up(pA, 1, 1)}, nil)
	ch, err := s.ApplyRemoves(node, []SyncRemove{rm(pA, 2), rm(pB, 3)}, now0)
	if err != nil || ch.Durable != 7 {
		t.Fatalf("%+v %v", ch, err)
	}
	if c, _, _ := s.SyncCursor(node); c.DurableRevision != 7 {
		t.Fatalf("cursor moved: %+v", c)
	}
	if desired(t, s, pA) != nil || state(t, s, pB).Op != OpRemove {
		t.Fatal("removes not stored")
	}
	// The next delta repeats them: nothing breaks.
	mustDelta(t, s, 7, 9, nil, []SyncRemove{rm(pA, 2), rm(pB, 3)})
}

func TestRecordOutcomesOnlyForTheSameState(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1)}, nil)
	_, ups, _ := s.PendingSyncWork()
	if len(ups) != 1 {
		t.Fatalf("upserts %v", ups)
	}
	// A newer delta replaces the state before the outcome is recorded.
	mustDelta(t, s, 1, 2, []SyncUpsert{up(pA, 2, 1)}, nil)
	got, err := s.RecordSyncOutcomes([]SyncOutcome{{ID: pA, Generation: 1, Op: OpUpsert, OK: true}}, now0)
	if err != nil || len(got) != 0 || state(t, s, pA).Status != StatusPending {
		t.Fatalf("stale outcome recorded: %v %v", got, err)
	}
	got, _ = s.RecordSyncOutcomes([]SyncOutcome{{ID: pA, Generation: 2, Op: OpUpsert, OK: false, Retryable: true, Reason: "engine_unavailable"}}, now0)
	if len(got) != 1 || state(t, s, pA).Attempts != 1 {
		t.Fatal("failure not recorded")
	}
	got, _ = s.RecordSyncOutcomes([]SyncOutcome{{ID: pA, Generation: 2, Op: OpUpsert, OK: true, Engine: "default"}}, now0)
	ps := state(t, s, pA)
	if len(got) != 1 || ps.Status != StatusApplied || ps.Reported || ps.LastError != "" {
		t.Fatalf("%+v", ps)
	}
	if a, _, _ := s.PeerState(pA); a == nil || a.Generation != 2 {
		t.Fatalf("applied %v", a)
	}
	// Reporting, unreporting and pruning.
	reps, _ := s.UnreportedSync(10)
	if len(reps) != 1 {
		t.Fatalf("reports %v", reps)
	}
	if err := s.MarkSyncReported(reps, now0); err != nil {
		t.Fatal(err)
	}
	if reps, _ := s.UnreportedSync(10); len(reps) != 0 {
		t.Fatal("still unreported")
	}
	if err := s.UnreportAllSync(); err != nil {
		t.Fatal(err)
	}
	if reps, _ := s.UnreportedSync(10); len(reps) != 1 {
		t.Fatal("not unreported for a new stream")
	}
	_ = s.MarkSyncReported(reps, now0)
	if n, _ := s.PruneSyncStates(now0.Add(time.Minute), 10*time.Minute); n != 0 {
		t.Fatal("pruned within the grace")
	}
	if n, _ := s.PruneSyncStates(now0.Add(time.Hour), 10*time.Minute); n != 1 || state(t, s, pA) != nil {
		t.Fatal("not pruned after the grace")
	}
}

// A removal's outcome deletes the applied record and the kept key.
func TestRemoveOutcome(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1)}, nil)
	_ = s.SetApplied(pA, Applied{Generation: 1})
	mustDelta(t, s, 1, 2, nil, []SyncRemove{rm(pA, 1)})
	kept, _, err := s.RemovalRecord(pA)
	if err != nil || kept == nil || kept.PublicKey[0] != 1 {
		t.Fatalf("kept %v %v", kept, err)
	}
	if _, err := s.RecordSyncOutcomes([]SyncOutcome{{ID: pA, Generation: 1, Op: OpRemove, OK: true}}, now0); err != nil {
		t.Fatal(err)
	}
	if kept, _, _ := s.RemovalRecord(pA); kept != nil {
		t.Fatal("key kept after the removal was confirmed")
	}
	if a, _, _ := s.PeerState(pA); a != nil {
		t.Fatal("applied record kept")
	}
}

// Reported REMOVE outcomes are offered again until they are pruned;
// upserts, pending removes and unreported ones are not (the latter go
// through UnreportedSync), and resending changes nothing.
func TestRecentRemovesUntilPruned(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1), up(pB, 1, 2), up(pC, 1, 3)}, nil)
	mustDelta(t, s, 1, 2, nil, []SyncRemove{rm(pA, 1), rm(pB, 1)})
	if _, err := s.RecordSyncOutcomes([]SyncOutcome{
		{ID: pA, Generation: 1, Op: OpRemove, OK: true},
		{ID: pB, Generation: 1, Op: OpRemove, Retryable: true, Reason: "engine_unavailable"},
		{ID: pC, Generation: 1, Op: OpUpsert, OK: true},
	}, now0); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.RecentRemoves(now0, 10*time.Minute, 1000); len(got) != 0 {
		t.Fatalf("unreported outcomes offered: %v", got)
	}
	reps, _ := s.UnreportedSync(1000)
	if err := s.MarkSyncReported(reps, now0); err != nil {
		t.Fatal(err)
	}
	got, err := s.RecentRemoves(now0.Add(time.Minute), 10*time.Minute, 1000)
	if err != nil || len(got) != 2 || got[0].ID != pA || got[1].ID != pB || got[1].State.Status != StatusFailed {
		t.Fatalf("recent removes %+v %v", got, err)
	}
	if got, _ := s.RecentRemoves(now0.Add(time.Minute), 10*time.Minute, 1); len(got) != 1 {
		t.Fatalf("limit not applied: %v", got)
	}
	if ps := state(t, s, pA); !ps.Reported || !ps.ReportedAt.Equal(now0) {
		t.Fatalf("reading changed the state: %+v", ps)
	}
	if n, err := s.PruneSyncStates(now0.Add(11*time.Minute), 10*time.Minute); err != nil || n != 2 {
		t.Fatalf("pruned %d %v", n, err) // pA and pC (applied, reported)
	}
	if got, _ := s.RecentRemoves(now0.Add(11*time.Minute), 10*time.Minute, 1000); len(got) != 0 {
		t.Fatalf("offered after the grace: %v", got)
	}
}

func stage(t *testing.T, s *Store, id string, target uint64, chunks ...Chunk) {
	t.Helper()
	n, err := s.StageBegin(node, id, target, uint32(len(chunks)))
	if err != nil || n != 0 {
		t.Fatalf("begin: %d %v", n, err)
	}
	for i, c := range chunks {
		if _, err := s.StageChunk(node, id, uint32(i), c); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSnapshotStagingResumesAndIsDiscardedForANewID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	s := openPath(t, path)
	if _, err := s.StageBegin(node, snap1, 10, 3); err != nil {
		t.Fatal(err)
	}
	if n, err := s.StageChunk(node, snap1, 0, Chunk{Upserts: []SyncUpsert{up(pA, 1, 1)}}); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if n, _ := s.StageChunk(node, snap1, 2, Chunk{Upserts: []SyncUpsert{up(pC, 1, 3)}}); n != 1 {
		t.Fatalf("a gap counted: %d", n)
	}
	// A restart (stream break) keeps the staging; the same ID resumes.
	_ = s.Close()
	s = openPath(t, path)
	if n, err := s.StageBegin(node, snap1, 10, 3); err != nil || n != 1 {
		t.Fatalf("resume: %d %v", n, err)
	}
	if _, _, err := s.CommitSnapshot(node, snap1, 10, 3, now0); !errors.Is(err, ErrSnapshotIncomplete) {
		t.Fatalf("incomplete commit: %v", err)
	}
	// A new ID discards it.
	if n, _ := s.StageBegin(node, snap2, 11, 1); n != 0 {
		t.Fatal("new snapshot resumed the old one")
	}
	if n, _ := s.StagedChunks(snap1); n != 0 {
		t.Fatal("old staging kept")
	}
	if _, err := s.StageChunk(node, snap1, 1, Chunk{}); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("chunk of a discarded snapshot: %v", err)
	}
}

func TestCommitSnapshotReplacesTheDesiredSet(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 3, 1), up(pB, 1, 2)}, nil)
	// pA stays as it is, pB drops out, pC is new; pA's tombstoned twin is
	// skipped.
	stage(t, s, snap1, 20,
		Chunk{Upserts: []SyncUpsert{up(pA, 3, 1)}},
		Chunk{Upserts: []SyncUpsert{up(pC, 4, 3)}, Removes: []SyncRemove{rm("00000000-0000-4000-8000-0000000000dd", 9)}})
	ch, stored, err := s.CommitSnapshot(node, snap1, 20, 2, now0)
	if err != nil || stored != 2 || ch.Durable != 20 {
		t.Fatalf("%+v %d %v", ch, stored, err)
	}
	c, _, _ := s.SyncCursor(node)
	if c.DurableRevision != 20 || c.SnapshotRevision != 20 || c.SnapshotID != snap1 {
		t.Fatalf("cursor %+v", c)
	}
	if desired(t, s, pB) != nil || state(t, s, pB).Op != OpRemove || state(t, s, pB).Generation != 1 {
		t.Fatal("dropped-out peer not removed at its generation")
	}
	if _, tomb, _ := s.PeerState(pB); tomb == nil || tomb.Generation != 1 {
		t.Fatal("dropped-out peer not tombstoned")
	}
	if d := desired(t, s, pC); d == nil || d.Generation != 4 {
		t.Fatal("new peer not stored")
	}
	if ps := state(t, s, "00000000-0000-4000-8000-0000000000dd"); ps == nil || ps.Op != OpRemove || ps.Generation != 9 {
		t.Fatal("snapshot remove not stored")
	}
	if complete, _ := s.DesiredComplete(); !complete {
		t.Fatal("the snapshot's set is complete")
	}
	if n, _ := s.StagedChunks(snap1); n != 0 {
		t.Fatal("staging not cleared")
	}
	// The same END again changes nothing; so do BEGIN and a chunk.
	if ch, stored, err := s.CommitSnapshot(node, snap1, 20, 2, now0); err != nil || ch.Changed || stored != 2 {
		t.Fatalf("replayed END: %+v %v", ch, err)
	}
	if n, _ := s.StageBegin(node, snap1, 20, 2); n != 2 {
		t.Fatalf("replayed BEGIN: %d", n)
	}
	if _, err := s.StageChunk(node, snap1, 0, Chunk{}); !errors.Is(err, ErrSnapshotCommitted) {
		t.Fatalf("replayed chunk: %v", err)
	}
	// A later snapshot does not bring the tombstoned pB back.
	stage(t, s, snap2, 30, Chunk{Upserts: []SyncUpsert{up(pA, 3, 1), up(pB, 1, 2), up(pC, 4, 3)}})
	if _, _, err := s.CommitSnapshot(node, snap2, 30, 1, now0); err != nil {
		t.Fatal(err)
	}
	if desired(t, s, pB) != nil {
		t.Fatal("a peer at its tombstone came back")
	}
}

func TestInvalidSnapshotKeepsTheDesiredSet(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 5, []SyncUpsert{up(pA, 1, 1)}, nil)
	stage(t, s, snap1, 9, Chunk{Upserts: []SyncUpsert{up(pB, 1, 2)}}, Chunk{Upserts: []SyncUpsert{up(pB, 2, 2)}})
	if _, _, err := s.CommitSnapshot(node, snap1, 9, 2, now0); !errors.Is(err, ErrSnapshotInvalid) {
		t.Fatalf("duplicate peer accepted: %v", err)
	}
	if desired(t, s, pA) == nil || desired(t, s, pB) != nil {
		t.Fatal("the desired set changed")
	}
	if c, _, _ := s.SyncCursor(node); c.DurableRevision != 5 {
		t.Fatalf("cursor moved: %+v", c)
	}
	if n, _ := s.StagedChunks(snap1); n != 0 {
		t.Fatal("invalid staging kept")
	}
	// END that does not match BEGIN, and chunks out of range.
	stage(t, s, snap2, 9, Chunk{})
	if _, _, err := s.CommitSnapshot(node, snap2, 8, 1, now0); !errors.Is(err, ErrSnapshotInvalid) {
		t.Fatalf("mismatched END: %v", err)
	}
	if _, err := s.StageBegin(node, snap1, 9, 0); !errors.Is(err, ErrSnapshotInvalid) {
		t.Fatalf("zero chunks: %v", err)
	}
	if _, err := s.StageBegin(node, snap1, 9, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StageChunk(node, snap1, 1, Chunk{}); !errors.Is(err, ErrSnapshotInvalid) {
		t.Fatalf("chunk out of range: %v", err)
	}
}

// At most MaxSyncPeers desired peers: a delta's new peer beyond it fails,
// and a snapshot with more is invalid.
func TestDesiredPeersAreBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("writes 65,537 peers")
	}
	s := newTestStore(t)
	ups := make([]SyncUpsert, 0, MaxSyncPeers+1)
	for i := range MaxSyncPeers + 1 {
		ups = append(ups, SyncUpsert{ID: fmt.Sprintf("00000000-0000-4000-8000-%012x", i), Generation: 1, Desired: syncRec(1)})
	}
	stage(t, s, snap1, 1, Chunk{Upserts: ups})
	if _, _, err := s.CommitSnapshot(node, snap1, 1, 1, now0); !errors.Is(err, ErrSnapshotInvalid) {
		t.Fatalf("snapshot over the bound: %v", err)
	}
	mustDelta(t, s, 0, 1, ups[:MaxSyncPeers], nil)
	mustDelta(t, s, 1, 2, ups[MaxSyncPeers:], nil)
	last := ups[MaxSyncPeers].ID
	if ps := state(t, s, last); desired(t, s, last) != nil || ps.LastError != ReasonTooManyPeers || ps.Retryable {
		t.Fatalf("peer over the bound: %+v", ps)
	}
}

func TestLocalExpiry(t *testing.T) {
	s := newTestStore(t)
	u := up(pA, 2, 1)
	u.Desired.NotAfter = now0.Add(time.Hour)
	mustDelta(t, s, 0, 1, []SyncUpsert{u, up(pB, 1, 2)}, nil)
	if ids, err := s.ExpireDesired(node, now0, now0); err != nil || len(ids) != 0 {
		t.Fatalf("expired early: %v %v", ids, err)
	}
	ids, err := s.ExpireDesired(node, now0.Add(time.Hour), now0)
	if err != nil || len(ids) != 1 || ids[0] != pA {
		t.Fatalf("%v %v", ids, err)
	}
	if ps := state(t, s, pA); desired(t, s, pA) != nil || ps.Op != OpRemove || ps.Generation != 2 || ps.Removing == nil {
		t.Fatalf("expiry: %+v", ps)
	}
	if desired(t, s, pB) == nil {
		t.Fatal("a peer without not_after expired")
	}
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	return openPath(t, filepath.Join(t.TempDir(), "agent.db"))
}

// LeaveSync drops the cursor, every peer state and the staging in one
// transaction and keeps what the mailbox path works on: the desired set and
// its completeness, tombstones, applied records and store_id. A store with
// nothing to drop is not written.
func TestLeaveSync(t *testing.T) {
	s := newTestStore(t)
	id, err := s.EnsureStoreID()
	if err != nil {
		t.Fatal(err)
	}
	if rev, left, err := s.LeaveSync(); rev != 0 || left || err != nil {
		t.Fatalf("LeaveSync on a store that never synced = %d, %v, %v", rev, left, err)
	}
	stage(t, s, snap1, 4, Chunk{Upserts: []SyncUpsert{up(pA, 1, 1), up(pB, 1, 2)}})
	if _, _, err := s.CommitSnapshot(node, snap1, 4, 1, now0); err != nil {
		t.Fatal(err)
	}
	mustDelta(t, s, 4, 5, nil, []SyncRemove{rm(pB, 2)})
	if _, err := s.RecordSyncOutcomes([]SyncOutcome{{ID: pA, Generation: 1, Op: OpUpsert, OK: true, Engine: "default"}}, now0); err != nil {
		t.Fatal(err)
	}
	stage(t, s, snap2, 6, Chunk{Upserts: []SyncUpsert{up(pA, 1, 1)}}) // a transfer in progress

	rev, left, err := s.LeaveSync()
	if rev != 5 || !left || err != nil {
		t.Fatalf("LeaveSync = %d, %v, %v; want 5, true", rev, left, err)
	}
	if c, _, err := s.SyncCursor(node); err != nil || c != (Cursor{}) {
		t.Fatalf("cursor %+v, %v", c, err)
	}
	for _, p := range []string{pA, pB} {
		if ps := state(t, s, p); ps != nil {
			t.Fatalf("state of %s kept: %+v", p, ps)
		}
	}
	if w, u, err := s.PendingSyncWork(); err != nil || len(w)+len(u) != 0 {
		t.Fatalf("sync work left: %v %v %v", w, u, err)
	}
	if n, err := s.StagedChunks(snap2); err != nil || n != 0 {
		t.Fatalf("staging kept: %d chunks, %v", n, err)
	}
	if d := desired(t, s, pA); d == nil || d.Generation != 1 || desired(t, s, pB) != nil {
		t.Fatal("desired set changed")
	}
	if complete, err := s.DesiredComplete(); err != nil || !complete {
		t.Fatalf("completeness lost: %v %v", complete, err)
	}
	if tombs, err := s.Tombstones(); err != nil || tombs[pB].Generation != 2 {
		t.Fatalf("tombstones %v %v", tombs, err)
	}
	if ap, err := s.AllApplied(); err != nil || ap[pA].Generation != 1 {
		t.Fatalf("applied %v %v", ap, err)
	}
	st, err := s.SyncStatus(node)
	if err != nil || st.StoreID != id || st.DurableRevision != 0 || st.DesiredCount != 1 {
		t.Fatalf("status %+v, %v", st, err)
	}

	v, _ := s.SyncVersion()
	if rev, left, err := s.LeaveSync(); rev != 0 || left || err != nil {
		t.Fatalf("second LeaveSync = %d, %v, %v", rev, left, err)
	}
	if w, _ := s.SyncVersion(); w != v {
		t.Fatal("a LeaveSync with nothing to drop wrote the store")
	}
}

// UnreportedSyncAfter resumes after a peer ID (reporting in batches).
func TestUnreportedSyncAfter(t *testing.T) {
	s := newTestStore(t)
	mustDelta(t, s, 0, 1, []SyncUpsert{up(pA, 1, 1), up(pB, 1, 2), up(pC, 1, 3)}, nil)
	outs := []SyncOutcome{{ID: pA, Generation: 1, Op: OpUpsert, OK: true}, {ID: pB, Generation: 1, Op: OpUpsert, OK: true},
		{ID: pC, Generation: 1, Op: OpUpsert, OK: true}}
	if _, err := s.RecordSyncOutcomes(outs, now0); err != nil {
		t.Fatal(err)
	}
	first, err := s.UnreportedSyncAfter("", 2)
	if err != nil || len(first) != 2 || first[0].ID != pA || first[1].ID != pB {
		t.Fatalf("first batch %v %v", first, err)
	}
	rest, err := s.UnreportedSyncAfter(pB, 2)
	if err != nil || len(rest) != 1 || rest[0].ID != pC {
		t.Fatalf("after %s: %v %v", pB, rest, err)
	}
	if rest, _ := s.UnreportedSyncAfter(pC, 2); len(rest) != 0 {
		t.Fatalf("after the last: %v", rest)
	}
}
