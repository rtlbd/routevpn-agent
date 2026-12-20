package store

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func rec(gen uint64) Desired {
	return Desired{Generation: gen, PublicKey: []byte{1, 2, 3}, AllowedIPs: []string{"10.200.0.2/32"}, EngineID: "default", UpdatedAt: t0}
}

func TestDesiredBucketOnlyOnWrite(t *testing.T) {
	// A 3x-ui node's agent.db never gets the bucket.
	s, _ := open(t)
	if d, err := s.Desired("p1"); d != nil || err != nil {
		t.Fatalf("Desired = %v %v", d, err)
	}
	if m, bad, err := s.AllDesired(); len(m) != 0 || len(bad) != 0 || err != nil {
		t.Fatalf("AllDesired = %v %v %v", m, bad, err)
	}
	has := func() bool {
		var ok bool
		_ = s.db.View(func(tx *bolt.Tx) error { ok = tx.Bucket(bucketDesired) != nil; return nil })
		return ok
	}
	if has() {
		t.Fatal("desired bucket created on open")
	}
	if err := s.PutDesired("p1", rec(1)); err != nil {
		t.Fatal(err)
	}
	if !has() {
		t.Fatal("no bucket after a write")
	}
}

func TestDesiredRoundTripAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	s, err := Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutDesiredMany(map[string]Desired{"p1": rec(2), "p2": rec(3)}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	d, err := s.Desired("p1")
	if err != nil || d == nil || d.Generation != 2 || d.EngineID != "default" || !d.UpdatedAt.Equal(t0) || !d.NotAfter.IsZero() {
		t.Fatalf("Desired = %+v %v", d, err)
	}
	var raw string
	_ = s.db.View(func(tx *bolt.Tx) error { raw = string(tx.Bucket(bucketDesired).Get([]byte("p1"))); return nil })
	if strings.Contains(raw, "not_after") {
		t.Errorf("zero not_after stored: %s", raw)
	}
}

func TestPutDesiredSetReplaces(t *testing.T) {
	s, _ := open(t)
	if err := s.PutDesiredMany(map[string]Desired{"old": rec(1), "keep": rec(1)}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.DesiredComplete(); ok {
		t.Fatal("complete before a set")
	}
	if err := s.PutDesiredSet(map[string]Desired{"keep": rec(4), "new": rec(1)}, true); err != nil {
		t.Fatal(err)
	}
	m, _, err := s.AllDesired()
	if err != nil || len(m) != 2 || m["keep"].Generation != 4 {
		t.Fatalf("AllDesired = %v %v", m, err)
	}
	if ok, err := s.DesiredComplete(); !ok || err != nil {
		t.Fatal("not complete")
	}
}

func TestRevokeDesired(t *testing.T) {
	s, _ := open(t)
	if err := s.PutDesired("p1", rec(3)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetApplied("p1", Applied{Generation: 3}); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke("p1", 9, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeDesired("p1", 4, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, tb, _ := s.PeerState("p1")
	d, _ := s.Desired("p1")
	if a != nil || d != nil || tb == nil || tb.Generation != 9 {
		t.Fatalf("after RevokeDesired: %+v %+v %+v", a, d, tb)
	}
	if err := s.RevokeDesired("p2", 2, t0); err != nil {
		t.Fatal(err)
	}
	if _, tb, _ := s.PeerState("p2"); tb == nil || tb.Generation != 2 {
		t.Fatalf("tomb %+v", tb)
	}
}

func TestDesiredCorrupt(t *testing.T) {
	s, _ := open(t)
	if err := s.PutDesired("good", rec(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetApplied("bad", Applied{Generation: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketDesired).Put([]byte("bad"), []byte("{not json")) }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Desired("bad"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Desired(bad) = %v", err)
	}
	m, bad, err := s.AllDesired()
	if err != nil || len(m) != 1 || !slices.Equal(bad, []string{"bad"}) {
		t.Fatalf("AllDesired = %v %v %v", m, bad, err)
	}
	if err := s.DeleteDesired(bad); err != nil {
		t.Fatal(err)
	}
	if _, bad, _ := s.AllDesired(); len(bad) != 0 {
		t.Fatal("not deleted")
	}
	if a, tb, _ := s.PeerState("bad"); a != nil || tb != nil {
		t.Fatalf("DeleteDesired left %+v or raised %+v", a, tb)
	}
}

func TestRefusedAt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	s, err := Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if at, err := s.RefusedAt(); !at.IsZero() || err != nil {
		t.Fatal("refused on a new store")
	}
	if err := s.SetRefusedAt(t0); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = Open(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if at, err := s.RefusedAt(); !at.Equal(t0) || err != nil {
		t.Fatalf("after reopen: %v %v", at, err)
	}
	if err := s.SetMeta(MetaRefusedAt, "garbage"); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.RefusedAt(); at.IsZero() {
		t.Fatal("an unreadable refusal reads as not refused")
	}
	if err := s.ClearRefused(); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.RefusedAt(); !at.IsZero() {
		t.Fatal("not cleared")
	}
}

func TestTimeFloor(t *testing.T) {
	s, _ := open(t)
	if f, o, err := s.TimeFloor(); !f.IsZero() || o != 0 || err != nil {
		t.Fatal("floor on a new store")
	}
	if err := s.SetTimeFloor(t0, -3*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTimeFloor(t0.Add(-time.Hour), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	f, o, err := s.TimeFloor()
	if err != nil || !f.Equal(t0) || o != 5*time.Second {
		t.Fatalf("floor %v offset %v %v", f, o, err)
	}
}
