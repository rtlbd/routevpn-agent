//go:build awg

package awggate

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// applier changes the engine's peers and reads the result back. The raw
// applier speaks the text protocol itself; the adapter applier
// (adapter_test.go, tag awgadapter) goes through internal/engine/awg.
type applier interface {
	Name() string
	// Apply makes the engine hold every peer in ensure (moved from its
	// address in prev when it has one) and none of remove, and reads the
	// result back. It fails the test when the result is not exact.
	Apply(t testing.TB, ensure []gatePeer, prev map[key]netip.Prefix, remove []gatePeer) applyStats
	// notifyStart makes the next Apply close ch when its change starts
	// (after its own snapshot of the engine, before the first write).
	notifyStart(ch chan struct{})
}

// startSignal is notifyStart's one-shot channel.
type startSignal struct{ ch chan struct{} }

func (s *startSignal) notifyStart(ch chan struct{}) { s.ch = ch }

func (s *startSignal) started() {
	if s.ch != nil {
		close(s.ch)
		s.ch = nil
	}
}

// applyStats is one Apply as measured.
type applyStats struct {
	Peers    int
	Sets     int     // set operations sent (raw) / batches (adapter, if known)
	Ms       float64 // wall time including the read-back
	ReadBack float64 `json:"ReadBackMs"`
}

// rawApplier sends the contract's plan (U6/U7) as raw text in batches of at
// most batch peers: removes first, then creates and updates; then one get.
type rawApplier struct {
	startSignal
	u     uapi
	batch int
}

func (r *rawApplier) Name() string { return fmt.Sprintf("raw UAPI, batches of %d", r.batch) }

func (r *rawApplier) Apply(t testing.TB, ensure []gatePeer, prev map[key]netip.Prefix, remove []gatePeer) applyStats {
	t.Helper()
	before := mustGet(t, r.u)
	r.started()
	start := time.Now()
	st := applyStats{Peers: len(ensure) + len(remove)}
	send := func(b []byte) {
		if len(b) > 1<<20 {
			t.Fatalf("batch of %d bytes: over the 1 MiB bound", len(b))
		}
		mustSet(t, r.u, b)
		st.Sets++
	}
	var b []byte
	for i, p := range remove {
		b = appendRemove(b, p.Key)
		if (i+1)%r.batch == 0 {
			send(b)
			b = b[:0]
		}
	}
	if len(b) > 0 {
		send(b)
		b = b[:0]
	}
	for i, p := range ensure {
		if old, ok := prev[p.Key]; ok {
			b = appendUpdate(b, p, old)
		} else {
			b = appendCreate(b, p)
		}
		if (i+1)%r.batch == 0 {
			send(b)
			b = b[:0]
		}
	}
	if len(b) > 0 {
		send(b)
	}
	rb := time.Now()
	after := mustGet(t, r.u)
	verify(t, after, ensure, remove)
	st.ReadBack = msSince(rb)
	st.Ms = msSince(start)
	untouched(t, before, after, ensure, remove)
	return st
}

// verify is the read-back rule (U13): removed = key absent; ensured = key
// present, allowed IPs exactly equal, no preshared key, no keepalive.
func verify(t testing.TB, st *devState, ensure, remove []gatePeer) {
	t.Helper()
	bad := 0
	for _, p := range remove {
		if _, ok := st.Peers[p.Key]; ok {
			bad++
			if bad <= 3 {
				t.Errorf("read-back: removed peer %s is still there", p.Key.hex()[:8])
			}
		}
	}
	for _, p := range ensure {
		ps, ok := st.Peers[p.Key]
		switch {
		case !ok:
			bad++
			if bad <= 3 {
				t.Errorf("read-back: peer %s is missing", p.Key.hex()[:8])
			}
		case !slices.Equal(ps.Allowed, []netip.Prefix{p.IP}) || ps.PSK || ps.Keepalive != "":
			bad++
			if bad <= 3 {
				t.Errorf("read-back: peer %s holds %v psk=%v keepalive=%q, want %v", p.Key.hex()[:8], ps.Allowed, ps.PSK, ps.Keepalive, p.IP)
			}
		}
	}
	if bad > 0 {
		t.Fatalf("read-back: %d of %d peers are not as desired", bad, len(ensure)+len(remove))
	}
}

// untouched fails the test when a change removed or re-addressed a peer
// that was not part of it: an Apply changes only the peers it is given
// (the adapter: only the Directory's peers it is asked to ensure or
// remove, plus a removed key of a rotated peer ID).
func untouched(t testing.TB, before, after *devState, ensure, remove []gatePeer) {
	t.Helper()
	inChange := make(map[key]bool, len(ensure)+len(remove))
	for _, p := range ensure {
		inChange[p.Key] = true
	}
	for _, p := range remove {
		inChange[p.Key] = true
	}
	bad := 0
	for k, b := range before.Peers {
		if inChange[k] {
			continue
		}
		a, ok := after.Peers[k]
		switch {
		case !ok:
			bad++
			if bad <= 3 {
				t.Errorf("peer %s, not part of the change, was removed (it held %v)", k.hex()[:8], b.Allowed)
			}
		case !slices.Equal(a.Allowed, b.Allowed):
			bad++
			if bad <= 3 {
				t.Errorf("peer %s, not part of the change, holds %v instead of %v", k.hex()[:8], a.Allowed, b.Allowed)
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d peers outside the change were changed", bad)
	}
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }
