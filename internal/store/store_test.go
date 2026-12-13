package store

import (
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.db")
	s, err := Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func sortSamples(s []Sample) []Sample {
	sort.Slice(s, func(i, j int) bool { return s[i].PeerID < s[j].PeerID })
	return s
}

func TestOpenCreatesBucketsAndReopens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	s, err := Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetApplied("p1", Applied{Generation: 3, Engine: "default", At: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("k", "v"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	a, _, err := s.PeerState("p1")
	if err != nil || a == nil || a.Generation != 3 || a.Engine != "default" || !a.At.Equal(t0) {
		t.Fatalf("after reopen: %+v, %v", a, err)
	}
	if v, err := s.Meta("k"); err != nil || v != "v" {
		t.Fatalf("Meta after reopen = %q, %v", v, err)
	}
}

func TestOpenLocked(t *testing.T) {
	_, path := open(t)
	start := time.Now()
	s2, err := Open(path, 50*time.Millisecond)
	if err == nil {
		_ = s2.Close()
		t.Fatal("second Open of the same file succeeded")
	}
	if !strings.Contains(err.Error(), "locked by another process") || !strings.Contains(err.Error(), path) {
		t.Fatalf("error = %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Open took %s despite a 50ms timeout", d)
	}
}

func TestOpenBadPath(t *testing.T) {
	_, err := Open(filepath.Join(t.TempDir(), "missing-dir", "agent.db"), 50*time.Millisecond)
	if err == nil || !strings.HasPrefix(err.Error(), "store ") || strings.Contains(err.Error(), "locked") {
		t.Fatalf("error = %v", err)
	}
}

func TestPeerStateUnknown(t *testing.T) {
	s, _ := open(t)
	a, tomb, err := s.PeerState("nobody")
	if a != nil || tomb != nil || err != nil {
		t.Fatalf("PeerState(unknown) = %v, %v, %v", a, tomb, err)
	}
}

func TestSetAppliedOverwrites(t *testing.T) {
	s, _ := open(t)
	if err := s.SetApplied("p", Applied{Generation: 1, Engine: "a", At: t0}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetApplied("p", Applied{Generation: 2, Engine: "b", At: t0.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	a, tomb, err := s.PeerState("p")
	if err != nil || tomb != nil {
		t.Fatal(tomb, err)
	}
	if a.Generation != 2 || a.Engine != "b" || !a.At.Equal(t0.Add(time.Minute)) {
		t.Fatalf("applied = %+v", a)
	}
}

func TestSetAppliedManyAndAllApplied(t *testing.T) {
	s, _ := open(t)
	if all, err := s.AllApplied(); err != nil || len(all) != 0 {
		t.Fatalf("AllApplied on empty store = %v, %v", all, err)
	}
	if err := s.SetAppliedMany(nil); err != nil {
		t.Fatal(err)
	}
	want := map[string]Applied{
		"p1": {Generation: 1, Engine: "default", At: t0},
		"p2": {Generation: 7, Engine: "alt", At: t0.Add(time.Second)},
		"p3": {Generation: 9, Engine: "default", At: t0.Add(2 * time.Second)},
	}
	if err := s.SetAppliedMany(want); err != nil {
		t.Fatal(err)
	}
	got, err := s.AllApplied()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("AllApplied = %v, want %v", got, want)
	}
}

func TestForget(t *testing.T) {
	s, _ := open(t)
	if err := s.Forget(nil); err != nil {
		t.Fatal(err)
	}
	_ = s.SetAppliedMany(map[string]Applied{"a": {Generation: 1}, "b": {Generation: 2}, "c": {Generation: 3}})
	if err := s.Forget([]string{"a", "c", "never-existed"}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.AllApplied()
	if len(got) != 1 || got["b"].Generation != 2 {
		t.Fatalf("after Forget: %v", got)
	}
	if ts, _ := s.Tombstones(); len(ts) != 0 {
		t.Fatalf("Forget created tombstones: %v", ts)
	}
}

func TestRevoke(t *testing.T) {
	s, _ := open(t)
	_ = s.SetApplied("p", Applied{Generation: 4, Engine: "default", At: t0})
	if err := s.Revoke("p", 5, t0); err != nil {
		t.Fatal(err)
	}
	a, tomb, err := s.PeerState("p")
	if err != nil {
		t.Fatal(err)
	}
	if a != nil {
		t.Fatalf("applied record survived Revoke: %+v", a)
	}
	if tomb == nil || tomb.Generation != 5 || !tomb.At.Equal(t0) {
		t.Fatalf("tombstone = %+v", tomb)
	}

	// A lower or equal generation never lowers the tombstone (or moves its time).
	for _, gen := range []uint64{4, 5, 0} {
		if err := s.Revoke("p", gen, t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		_, tomb, _ = s.PeerState("p")
		if tomb.Generation != 5 || !tomb.At.Equal(t0) {
			t.Fatalf("Revoke(gen %d) changed the tombstone to %+v", gen, tomb)
		}
	}

	// A higher one raises it.
	later := t0.Add(2 * time.Hour)
	if err := s.Revoke("p", 8, later); err != nil {
		t.Fatal(err)
	}
	_, tomb, _ = s.PeerState("p")
	if tomb.Generation != 8 || !tomb.At.Equal(later) {
		t.Fatalf("tombstone after raise = %+v", tomb)
	}
}

func TestRevokeStillRemovesAppliedWhenTombstoneHigher(t *testing.T) {
	s, _ := open(t)
	_ = s.Revoke("p", 10, t0)
	_ = s.SetApplied("p", Applied{Generation: 11})
	if err := s.Revoke("p", 3, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, tomb, _ := s.PeerState("p")
	if a != nil {
		t.Fatalf("applied = %+v, want removed", a)
	}
	if tomb.Generation != 10 {
		t.Fatalf("tombstone = %+v", tomb)
	}
}

func TestRevokeUnknownPeer(t *testing.T) {
	s, _ := open(t)
	if err := s.Revoke("ghost", 1, t0); err != nil {
		t.Fatal(err)
	}
	ts, err := s.Tombstones()
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]Tombstone{"ghost": {Generation: 1, At: t0}}; !reflect.DeepEqual(ts, want) {
		t.Fatalf("Tombstones = %v, want %v", ts, want)
	}
}

func TestPruneTombstones(t *testing.T) {
	s, _ := open(t)
	now := t0.Add(100 * 24 * time.Hour)
	_ = s.Revoke("old", 1, now.Add(-TombstoneRetention-time.Second))
	_ = s.Revoke("edge", 1, now.Add(-TombstoneRetention)) // exactly the retention: kept
	_ = s.Revoke("fresh", 1, now.Add(-time.Hour))
	_ = s.Revoke("future", 1, now.Add(time.Hour))
	n, err := s.PruneTombstones(now)
	if err != nil || n != 1 {
		t.Fatalf("PruneTombstones = %d, %v; want 1", n, err)
	}
	ts, _ := s.Tombstones()
	var ids []string
	for id := range ts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if !reflect.DeepEqual(ids, []string{"edge", "fresh", "future"}) {
		t.Fatalf("remaining = %v", ids)
	}
	if n, err := s.PruneTombstones(now); err != nil || n != 0 {
		t.Fatalf("second prune = %d, %v", n, err)
	}
	if n, err := s.PruneTombstones(now.Add(TombstoneRetention + 2*time.Hour)); err != nil || n != 3 {
		t.Fatalf("prune all = %d, %v", n, err)
	}
	if TombstoneRetention != 30*24*time.Hour {
		t.Fatalf("TombstoneRetention = %s", TombstoneRetention)
	}
}

func TestObserveUsage(t *testing.T) {
	s, _ := open(t)
	if out, err := s.ObserveUsage(nil); err != nil || len(out) != 0 {
		t.Fatalf("ObserveUsage(nil) = %v, %v", out, err)
	}

	// First readings are always reported, even zeros.
	out, err := s.ObserveUsage(map[string][2]uint64{"a": {100, 200}, "b": {0, 0}})
	if err != nil {
		t.Fatal(err)
	}
	want := []Sample{{PeerID: "a", Rx: 100, Tx: 200, Epoch: 1, Seq: 1}, {PeerID: "b", Epoch: 1, Seq: 1}}
	if got := sortSamples(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("first = %+v, want %+v", got, want)
	}

	// Unchanged reported readings are not sent again.
	out, err = s.ObserveUsage(map[string][2]uint64{"a": {100, 200}, "b": {0, 0}})
	if err != nil || len(out) != 0 {
		t.Fatalf("unchanged = %+v, %v", out, err)
	}

	// Growth in either counter is sent with the next sequence.
	out, _ = s.ObserveUsage(map[string][2]uint64{"a": {100, 250}, "b": {1, 0}})
	want = []Sample{{PeerID: "a", Rx: 100, Tx: 250, Epoch: 1, Seq: 2}, {PeerID: "b", Rx: 1, Epoch: 1, Seq: 2}}
	if got := sortSamples(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("growth = %+v, want %+v", got, want)
	}

	// A peer missing from the readings is left alone.
	out, _ = s.ObserveUsage(map[string][2]uint64{"a": {150, 250}})
	want = []Sample{{PeerID: "a", Rx: 150, Tx: 250, Epoch: 1, Seq: 3}}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("partial = %+v, want %+v", out, want)
	}
}

func TestObserveUsageCounterDecreaseStartsEpoch(t *testing.T) {
	tests := []struct {
		name string
		next [2]uint64
	}{
		{"rx down", [2]uint64{99, 300}},
		{"tx down", [2]uint64{500, 199}},
		{"both down", [2]uint64{0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := open(t)
			_, _ = s.ObserveUsage(map[string][2]uint64{"p": {100, 200}})
			_, _ = s.ObserveUsage(map[string][2]uint64{"p": {100, 201}}) // seq 2
			out, err := s.ObserveUsage(map[string][2]uint64{"p": tt.next})
			if err != nil {
				t.Fatal(err)
			}
			want := []Sample{{PeerID: "p", Rx: tt.next[0], Tx: tt.next[1], Epoch: 2, Seq: 1}}
			if !reflect.DeepEqual(out, want) {
				t.Fatalf("after decrease = %+v, want %+v", out, want)
			}
			// The new epoch then counts on as usual.
			out, _ = s.ObserveUsage(map[string][2]uint64{"p": {tt.next[0] + 1, tt.next[1]}})
			want = []Sample{{PeerID: "p", Rx: tt.next[0] + 1, Tx: tt.next[1], Epoch: 2, Seq: 2}}
			if !reflect.DeepEqual(out, want) {
				t.Fatalf("next = %+v, want %+v", out, want)
			}
		})
	}
}

func TestNewUsageEpoch(t *testing.T) {
	s, _ := open(t)
	if err := s.NewUsageEpoch(); err != nil {
		t.Fatal(err)
	}
	// Unknown peer: epoch 1, and its first reading is still reported.
	if err := s.NewUsageEpoch("fresh"); err != nil {
		t.Fatal(err)
	}
	out, _ := s.ObserveUsage(map[string][2]uint64{"fresh": {0, 0}})
	if want := []Sample{{PeerID: "fresh", Epoch: 1, Seq: 1}}; !reflect.DeepEqual(out, want) {
		t.Fatalf("fresh = %+v, want %+v", out, want)
	}

	_, _ = s.ObserveUsage(map[string][2]uint64{"p": {1000, 2000}})
	_, _ = s.ObserveUsage(map[string][2]uint64{"p": {1001, 2000}})
	if err := s.NewUsageEpoch("p", "fresh"); err != nil {
		t.Fatal(err)
	}
	// Counters restarted from zero; a reading above the old values is still
	// in the new epoch, with the sequence restarted.
	out, _ = s.ObserveUsage(map[string][2]uint64{"p": {5000, 6000}, "fresh": {0, 0}})
	want := []Sample{{PeerID: "fresh", Epoch: 2, Seq: 1}, {PeerID: "p", Rx: 5000, Tx: 6000, Epoch: 2, Seq: 1}}
	if got := sortSamples(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("after NewUsageEpoch = %+v, want %+v", got, want)
	}
	_ = s.NewUsageEpoch("p")
	_ = s.NewUsageEpoch("p")
	out, _ = s.ObserveUsage(map[string][2]uint64{"p": {1, 1}})
	if want := []Sample{{PeerID: "p", Rx: 1, Tx: 1, Epoch: 4, Seq: 1}}; !reflect.DeepEqual(out, want) {
		t.Fatalf("epochs = %+v, want %+v", out, want)
	}
}

func TestUnreportUsage(t *testing.T) {
	s, _ := open(t)
	if err := s.UnreportUsage(nil); err != nil {
		t.Fatal(err)
	}
	_, _ = s.ObserveUsage(map[string][2]uint64{"a": {10, 10}, "b": {20, 20}, "c": {30, 30}})
	// The send failed for a and c (and an unknown ID in between).
	if err := s.UnreportUsage([]string{"a", "unknown", "c"}); err != nil {
		t.Fatal(err)
	}
	out, err := s.ObserveUsage(map[string][2]uint64{"a": {10, 10}, "b": {20, 20}, "c": {30, 30}})
	if err != nil {
		t.Fatal(err)
	}
	want := []Sample{{PeerID: "a", Rx: 10, Tx: 10, Epoch: 1, Seq: 2}, {PeerID: "c", Rx: 30, Tx: 30, Epoch: 1, Seq: 2}}
	if got := sortSamples(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("resend = %+v, want %+v", got, want)
	}
	// Unreporting a peer with no usage record creates none.
	out, _ = s.ObserveUsage(map[string][2]uint64{"unknown": {1, 1}})
	if want := []Sample{{PeerID: "unknown", Rx: 1, Tx: 1, Epoch: 1, Seq: 1}}; !reflect.DeepEqual(out, want) {
		t.Fatalf("unknown = %+v, want %+v", out, want)
	}
}

func TestMeta(t *testing.T) {
	s, _ := open(t)
	if v, err := s.Meta("missing"); err != nil || v != "" {
		t.Fatalf("Meta(missing) = %q, %v", v, err)
	}
	if err := s.SetMeta("node", "n-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("node", "n-2"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("empty", ""); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.Meta("node"); v != "n-2" {
		t.Fatalf("Meta = %q", v)
	}
	if v, _ := s.Meta("empty"); v != "" {
		t.Fatalf("Meta(empty) = %q", v)
	}
}

// corrupt writes raw bytes under a key, bypassing the JSON encoding.
func corrupt(t *testing.T, s *Store, bucket []byte, key string) {
	t.Helper()
	err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket).Put([]byte(key), []byte("{not json")) })
	if err != nil {
		t.Fatal(err)
	}
}

func TestCorruptRecords(t *testing.T) {
	s, _ := open(t)
	corrupt(t, s, bucketApplied, "pa")
	corrupt(t, s, bucketTombstones, "pt")
	corrupt(t, s, bucketUsage, "pu")

	if _, _, err := s.PeerState("pa"); err == nil || !strings.Contains(err.Error(), "applied/pa") {
		t.Errorf("PeerState(corrupt applied) = %v", err)
	}
	if _, _, err := s.PeerState("pt"); err == nil || !strings.Contains(err.Error(), "tombstones/pt") {
		t.Errorf("PeerState(corrupt tombstone) = %v", err)
	}
	if _, err := s.AllApplied(); err == nil || !strings.Contains(err.Error(), "applied/pa") {
		t.Errorf("AllApplied = %v", err)
	}
	if _, err := s.Tombstones(); err == nil || !strings.Contains(err.Error(), "tombstones/pt") {
		t.Errorf("Tombstones = %v", err)
	}
	if err := s.Revoke("pt", 1, t0); err == nil {
		t.Error("Revoke over a corrupt tombstone succeeded")
	}
	if _, err := s.ObserveUsage(map[string][2]uint64{"pu": {1, 1}}); err == nil || !strings.Contains(err.Error(), "usage/pu") {
		t.Errorf("ObserveUsage = %v", err)
	}
	if err := s.NewUsageEpoch("pu"); err == nil {
		t.Error("NewUsageEpoch over a corrupt record succeeded")
	}
	if err := s.UnreportUsage([]string{"pu"}); err == nil {
		t.Error("UnreportUsage over a corrupt record succeeded")
	}
	// Pruning skips an unreadable tombstone rather than failing.
	if n, err := s.PruneTombstones(t0.Add(365 * 24 * time.Hour)); err != nil || n != 0 {
		t.Errorf("PruneTombstones = %d, %v", n, err)
	}
}

func TestConcurrentUse(t *testing.T) {
	s, _ := open(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := string(rune('a' + i))
			for g := uint64(1); g <= 20; g++ {
				if err := s.SetApplied(id, Applied{Generation: g}); err != nil {
					t.Error(err)
					return
				}
				if _, err := s.ObserveUsage(map[string][2]uint64{id: {g, g}}); err != nil {
					t.Error(err)
					return
				}
				if _, _, err := s.PeerState(id); err != nil {
					t.Error(err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	all, err := s.AllApplied()
	if err != nil || len(all) != 8 {
		t.Fatalf("AllApplied = %d records, %v", len(all), err)
	}
	for id, a := range all {
		if a.Generation != 20 {
			t.Errorf("%s: generation %d", id, a.Generation)
		}
	}
}

func TestEngineSettings(t *testing.T) {
	s, path := open(t)
	if e, err := s.EngineSettings("default"); err != nil || e != nil {
		t.Fatalf("%v %v", e, err)
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rec := EngineSettings{Generation: 3, SealedKey: []byte{1, 2, 3}, Params: map[string]string{"Jc": "4"}, At: at}
	if err := s.SetEngineSettings("default", rec); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEngineSettings("edge", EngineSettings{Generation: 1}); err != nil {
		t.Fatal(err)
	}
	// It survives a restart.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	got, err := s.EngineSettings("default")
	if err != nil || got == nil || got.Generation != 3 || string(got.SealedKey) != "\x01\x02\x03" || got.Params["Jc"] != "4" || !got.At.Equal(at) {
		t.Fatalf("%+v %v", got, err)
	}
	all, err := s.AllEngineSettings()
	if err != nil || len(all) != 2 || all["edge"].Generation != 1 {
		t.Fatalf("%v %v", all, err)
	}
}
