package store

// Scale of the sync store at a fleet node's size (ADR-0048 Phase 3, task
// A4): 65,000 desired peers, the most one /16 fleet engine takes. These
// benchmarks measure the status (digest) and the local expiry; run them
// with
//
//	go test -run '^$' -bench 'Fleet' -benchtime 20x ./internal/store/

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

const fleetPeers = 65000

func fleetID(i int) string { return fmt.Sprintf("%08x-0000-4000-8000-%012x", i, i) }

func fleetRec(i int, notAfter time.Time) *Desired {
	k := make([]byte, 32)
	binary.BigEndian.PutUint32(k, uint32(i)+1)
	k[31] = 1
	return &Desired{PublicKey: k, AllowedIPs: []string{fmt.Sprintf("10.200.%d.%d/32", (i+2)>>8, (i+2)&0xff)},
		EngineID: "default", NotAfter: notAfter}
}

// fillFleet stores n desired peers in deltas of 4,096 (as the Core sends
// a backfill), peer i expiring at notAfter(i) (zero: none), and returns
// the cursor. With applied, every upsert is recorded as applied, reported
// and pruned: the steady state of a node, whose peer states are gone.
func fillFleet(tb testing.TB, s *Store, n int, notAfter func(int) time.Time, applied bool) uint64 {
	tb.Helper()
	rev := uint64(0)
	for lo := 0; lo < n; lo += 4096 {
		hi := min(lo+4096, n)
		ups := make([]SyncUpsert, 0, hi-lo)
		outs := make([]SyncOutcome, 0, hi-lo)
		for i := lo; i < hi; i++ {
			var na time.Time
			if notAfter != nil {
				na = notAfter(i)
			}
			ups = append(ups, SyncUpsert{ID: fleetID(i), Generation: 1, Desired: fleetRec(i, na)})
			outs = append(outs, SyncOutcome{ID: fleetID(i), Generation: 1, Op: OpUpsert, OK: true, Engine: "default"})
		}
		if _, err := s.ApplyDelta(node, rev, rev+1, ups, nil, now0); err != nil {
			tb.Fatal(err)
		}
		rev++
		if applied {
			if _, err := s.RecordSyncOutcomes(outs, now0); err != nil {
				tb.Fatal(err)
			}
		}
	}
	// The state a snapshot commit leaves: the expiry index known complete
	// (a cursor from deltas alone builds it once, at its first expiry;
	// BenchmarkFleetExpiryIndexBuild measures that).
	err := s.db.Update(func(tx *bolt.Tx) error {
		c, _ := readCursor(tx, node)
		c.ExpiryIndexed = true
		return writeCursor(tx, c)
	})
	if err != nil {
		tb.Fatal(err)
	}
	if applied {
		reps, err := s.UnreportedSync(2 * n)
		if err != nil {
			tb.Fatal(err)
		}
		if err := s.MarkSyncReported(reps, now0); err != nil {
			tb.Fatal(err)
		}
		if _, err := s.PruneSyncStates(now0.Add(time.Hour), syncGraceForTest); err != nil {
			tb.Fatal(err)
		}
	}
	return rev
}

const syncGraceForTest = 10 * time.Minute

func newFleetStore(tb testing.TB) *Store {
	tb.Helper()
	s, err := Open(tb.TempDir()+"/agent.db", time.Second)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = s.Close() })
	return s
}

// The status of a steady 65,000-peer node, read again with nothing
// changed in the desired set (the 60 s tick, a heartbeat): served from
// the digest cache.
func BenchmarkFleetSyncStatusCached(b *testing.B) {
	s := newFleetStore(b)
	fillFleet(b, s, fleetPeers, nil, true)
	if _, err := s.SyncStatus(node); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		st, err := s.SyncStatus(node)
		if err != nil || st.DesiredCount != fleetPeers {
			b.Fatal(st.DesiredCount, err)
		}
	}
}

// The status after a write that changed the desired set: a full
// recomputation over 65,000 records.
func BenchmarkFleetSyncStatusRecomputed(b *testing.B) {
	s := newFleetStore(b)
	fillFleet(b, s, fleetPeers, nil, true)
	b.ResetTimer()
	for b.Loop() {
		s.invalidateDigest()
		st, err := s.SyncStatus(node)
		if err != nil || st.DesiredCount != fleetPeers {
			b.Fatal(st.DesiredCount, err)
		}
	}
}

// The status during a backfill: 65,000 desired peers whose states are all
// still pending (the peerstate bucket is full too).
func BenchmarkFleetSyncStatusBackfillCached(b *testing.B) {
	s := newFleetStore(b)
	fillFleet(b, s, fleetPeers, nil, false)
	if _, err := s.SyncStatus(node); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		st, err := s.SyncStatus(node)
		if err != nil || st.PendingPeers != fleetPeers {
			b.Fatal(st.PendingPeers, err)
		}
	}
}

// ExpireDesired when the cursor's NextExpiry has passed but no peer is due
// (a renewal moved the earliest not_after later): one scan, nothing
// removed, the next expiry recomputed. Every peer has its own not_after,
// one minute apart.
func BenchmarkFleetExpireNothingDue(b *testing.B) {
	s := newFleetStore(b)
	notAfter := func(i int) time.Time { return now0.Add(time.Hour + time.Duration(i)*time.Minute) }
	fillFleet(b, s, fleetPeers, notAfter, true)
	at := now0.Add(30 * time.Minute)
	b.ResetTimer()
	for b.Loop() {
		forceNextExpiry(b, s, now0)
		ids, err := s.ExpireDesired(node, at, now0)
		if err != nil || len(ids) != 0 {
			b.Fatal(len(ids), err)
		}
	}
}

// ExpireDesired that removes one peer of 65,000.
func BenchmarkFleetExpireOne(b *testing.B) {
	s := newFleetStore(b)
	notAfter := func(i int) time.Time { return now0.Add(time.Hour + time.Duration(i)*time.Minute) }
	fillFleet(b, s, fleetPeers, notAfter, true)
	b.ResetTimer()
	i := 0
	for b.Loop() {
		at := notAfter(i)
		ids, err := s.ExpireDesired(node, at, now0)
		if err != nil || len(ids) != 1 {
			b.Fatal(len(ids), err)
		}
		i++
	}
}

// ExpireDesired that removes all 65,000 peers at once (every subscription
// ending at the same instant): calls of at most MaxExpiryPerCall, each
// one transaction, until none is left (the time is the total). The
// longest single call is reported as max-call-ms.
func BenchmarkFleetExpireAll(b *testing.B) {
	var longest time.Duration
	for b.Loop() {
		b.StopTimer()
		dir, err := os.MkdirTemp(b.TempDir(), "expire")
		if err != nil {
			b.Fatal(err)
		}
		s, err := Open(filepath.Join(dir, "agent.db"), time.Second)
		if err != nil {
			b.Fatal(err)
		}
		end := now0.Add(time.Hour)
		fillFleet(b, s, fleetPeers, func(int) time.Time { return end }, true)
		b.StartTimer()
		total := 0
		for {
			start := time.Now()
			ids, err := s.ExpireDesired(node, end, now0)
			longest = max(longest, time.Since(start))
			if err != nil {
				b.Fatal(err)
			}
			if len(ids) == 0 {
				break
			}
			total += len(ids)
		}
		if total != fleetPeers {
			b.Fatal(total)
		}
		b.StopTimer()
		_ = s.Close()
		if err := os.RemoveAll(dir); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
	b.ReportMetric(float64(longest.Microseconds())/1000, "max-call-ms")
}

// The one-time build of the expiry index over 65,000 records (a cursor
// written before the index existed, at its first due expiry).
func BenchmarkFleetExpiryIndexBuild(b *testing.B) {
	s := newFleetStore(b)
	fillFleet(b, s, fleetPeers, func(i int) time.Time { return now0.Add(time.Hour + time.Duration(i)*time.Minute) }, true)
	b.ResetTimer()
	for b.Loop() {
		err := s.update(func(tx *bolt.Tx) error { return rebuildExpiry(tx) })
		if err != nil {
			b.Fatal(err)
		}
	}
}

// One write transaction that changes nothing the sync state reads (a meta
// key) on the 65,000-peer store: bbolt's own cost per commit (fsync,
// freelist), the floor of every write above.
func BenchmarkFleetOneCommit(b *testing.B) {
	s := newFleetStore(b)
	fillFleet(b, s, fleetPeers, nil, true)
	b.ResetTimer()
	for b.Loop() {
		if err := s.SetMeta("bench", "x"); err != nil {
			b.Fatal(err)
		}
	}
}

// forceNextExpiry sets the cursor's NextExpiry (a test helper).
func forceNextExpiry(tb testing.TB, s *Store, t time.Time) {
	tb.Helper()
	err := s.db.Update(func(tx *bolt.Tx) error {
		c, _ := readCursor(tx, node)
		c.NextExpiry = t
		return writeCursor(tx, c)
	})
	if err != nil {
		tb.Fatal(err)
	}
}
