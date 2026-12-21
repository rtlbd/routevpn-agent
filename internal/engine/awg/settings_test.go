package awg

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// runAllOperations exercises every writing operation except Wipe.
func runAllOperations(t *testing.T, h *harness) {
	t.Helper()
	ctx := context.Background()
	a, b := mkPeer(1, 0), mkPeer(2, 1)
	h.apply(h.desire(a, b))
	moved := mkPeer(1, 1)
	h.apply(h.desire(moved))
	if _, err := h.e.Remove(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.e.Reconcile(ctx, h.view(), []engine.Peer{moved, mkPeer(3, 0)}); err != nil {
		t.Fatal(err)
	}
	p := testParams()
	p["I1"] = "<b 0x01>"
	newKey := serverKey(10)
	for _, info := range h.e.Configured() {
		if err := h.e.SetEngine(ctx, info, newKey[:], p); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSetEngine(t *testing.T) {
	h := newHarness(t, 1)
	ctx := context.Background()
	// A fresh engine: no key, random port; Inspect leaves it out.
	h.fake[0].restart()
	if v := h.view(); len(v.Engines) != 0 {
		t.Fatal("fresh engine usable")
	}
	priv := serverKey(5)
	hpk := peerKey(9)
	params := testParams()
	params["S1"], params["S2"], params["S3"], params["S4"] = "20", "30", "15", "14"
	params["HeaderProtectionKey"] = base64.StdEncoding.EncodeToString(hpk[:])
	params["I1"] = "<b 0xf6ab3267fa><r 10>"
	params["RandomTrailers"] = "on"
	params["RekeyAfterTime"] = "100-110"
	canonical, err := engine.CheckParams(params)
	if err != nil {
		t.Fatal(err)
	}
	info := h.e.Configured()[0] // static Info, as C passes it (requirement 6)
	if err := h.e.SetEngine(ctx, info, priv[:], canonical); err != nil {
		t.Fatal(err)
	}
	sets := h.fake[0].allSets()
	s := sets[len(sets)-1]
	lines := strings.Split(s, "\n")
	// U9: private_key first, header_protection_key second, no peer.
	if !strings.HasPrefix(lines[0], "private_key=") || !strings.HasPrefix(lines[1], "header_protection_key="+hexKey(hpk)) ||
		strings.Contains(s, "public_key") || !strings.Contains(s, "listen_port=41000\n") {
		t.Fatalf("set %q", s)
	}
	v := h.view()
	pub := pubOf(priv)
	if e := v.Engines["e0"]; e == nil || !engine.Runs(e, pub[:], canonical) {
		t.Fatalf("view %+v", v)
	}
	// Idempotent: the same settings write nothing.
	n := h.fake[0].setCount()
	if err := h.e.SetEngine(ctx, v.Engines["e0"], priv[:], canonical); err != nil || h.fake[0].setCount() != n {
		t.Fatalf("second SetEngine: %v, %d sets", err, h.fake[0].setCount()-n)
	}
	// Removing a signature and the header protection key clears them
	// (empty iN, zero key).
	delete(params, "I1")
	delete(params, "HeaderProtectionKey")
	delete(params, "RekeyAfterTime")
	canonical, _ = engine.CheckParams(params)
	if err := h.e.SetEngine(ctx, info, priv[:], canonical); err != nil {
		t.Fatal(err)
	}
	h.fake[0].with(func(d *fakeDev) {
		if d.i[0] != "" || d.hpk != ([32]byte{}) || !d.ranges["rekey_after_time"].isZero() {
			t.Fatalf("not cleared: %q %x %v", d.i[0], d.hpk, d.ranges)
		}
	})
	// Explicit defaults (H1=1) are accepted and compare equal.
	params["H1"], params["H2"], params["H3"], params["H4"] = "1", "2", "3", "4"
	canonical, _ = engine.CheckParams(params)
	if err := h.e.SetEngine(ctx, info, priv[:], canonical); err != nil {
		t.Fatal(err)
	}
	// Peers are not touched by SetEngine.
	p := h.desire(mkPeer(1, 0))[0]
	h.apply([]engine.Peer{p})
	other := serverKey(6)
	if err := h.e.SetEngine(ctx, info, other[:], canonical); err != nil || !h.holds(0, p) {
		t.Fatalf("SetEngine with a peer: %v", err)
	}
}

func TestSetEngineRefusals(t *testing.T) {
	h := newHarness(t, 1)
	ctx := context.Background()
	info := h.e.Configured()[0]
	key := serverKey(7)
	if err := h.e.SetEngine(ctx, info, key[:5], testParams()); !errors.Is(err, engine.ErrInvalid) {
		t.Fatalf("short key: %v", err)
	}
	if err := h.e.SetEngine(ctx, info, key[:], map[string]string{"Jc": "1"}); !errors.Is(err, engine.ErrInvalid) {
		t.Fatalf("bad params: %v", err)
	}
	if err := h.e.SetEngine(ctx, &engine.Info{ID: "nope"}, key[:], testParams()); !errors.Is(err, engine.ErrPrecondition) {
		t.Fatalf("unknown engine: %v", err)
	}
	// A peer holding the new key's public half would be dropped silently.
	pub := pubOf(key)
	h.fake[0].with(func(d *fakeDev) { d.addPeer(pub) })
	if err := h.e.SetEngine(ctx, info, key[:], testParams()); !errors.Is(err, engine.ErrPrecondition) {
		t.Fatalf("peer with the key: %v", err)
	}
}

// U9: a set that fails at run time (port in use) leaks no secret into the
// engine's log, even with a payload long enough to pass the engine's read
// ahead.
func TestSetEnginePortInUseLeaksNothing(t *testing.T) {
	h := newHarness(t, 1)
	h.fake[0].restart()
	h.fake[0].mu.Lock()
	h.fake[0].portUsed[41000] = true
	h.fake[0].mu.Unlock()
	priv := serverKey(8)
	hpk := peerKey(10)
	params := testParams()
	params["S1"], params["S2"], params["S3"], params["S4"] = "20", "30", "15", "14"
	params["HeaderProtectionKey"] = base64.StdEncoding.EncodeToString(hpk[:])
	for i := 1; i <= 5; i++ { // about 5 KiB of signatures after the failing line
		params["I"+string(rune('0'+i))] = "<b 0x" + strings.Repeat("ab", 500) + ">"
	}
	canonical, err := engine.CheckParams(params)
	if err != nil {
		t.Fatal(err)
	}
	err = h.e.SetEngine(context.Background(), h.e.Configured()[0], priv[:], canonical)
	if !errors.Is(err, engine.ErrPrecondition) || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("err %v", err)
	}
	// The fake answers errno before it reads the rest of the payload, so the
	// raw-fragment line can be logged just after SetEngine returns.
	var logs string
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		logs = strings.Join(h.fake[0].allLogs(), "\n")
		if strings.Contains(logs, "invalid UAPI operation") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected the engine to log a raw fragment: %q", logs)
		}
	}
	for _, secret := range []string{hexKey(priv), hexKey(hpk)} {
		if strings.Contains(logs, secret) || strings.Contains(h.log.String(), secret) {
			t.Fatal("a secret reached a log")
		}
	}
}

func TestPrivateKey(t *testing.T) {
	h := newHarness(t, 1)
	v := h.view()
	k, err := h.e.PrivateKey(context.Background(), v.Engines["e0"])
	want := serverKey(0)
	if err != nil || string(k) != string(want[:]) {
		t.Fatalf("%v", err)
	}
	bad := *v.Engines["e0"]
	bad.PublicKey = make([]byte, 32)
	if _, err := h.e.PrivateKey(context.Background(), &bad); !errors.Is(err, engine.ErrPrecondition) {
		t.Fatalf("mismatch: %v", err)
	}
	h.fake[0].restart()
	if _, err := h.e.PrivateKey(context.Background(), v.Engines["e0"]); !errors.Is(err, engine.ErrPrecondition) {
		t.Fatalf("no key: %v", err)
	}
}

func TestWipe(t *testing.T) {
	h := newHarness(t, 2)
	h.apply(h.desire(mkPeer(1, 0), mkPeer(2, 0), mkPeer(3, 1)))
	h.fake[0].with(func(d *fakeDev) { d.addPeer(peerKey(80)) })
	if err := h.e.Wipe(context.Background(), "e0"); err != nil {
		t.Fatal(err)
	}
	if h.fake[0].numPeers() != 0 || h.fake[1].numPeers() != 1 {
		t.Fatal("wipe scope")
	}
	// Idempotent; a down engine holds nothing.
	if err := h.e.Wipe(context.Background(), "e0"); err != nil {
		t.Fatal(err)
	}
	h.fake[0].kill()
	if err := h.e.Wipe(context.Background(), "e0"); err != nil {
		t.Fatalf("down: %v", err)
	}
	// A refused socket is an error.
	h.sys.setSock(h.fake[1], func(s *fakeSock) { s.uid = 0 })
	if err := h.e.Wipe(context.Background(), "e1"); !errors.Is(err, engine.ErrPrecondition) {
		t.Fatalf("refused: %v", err)
	}
}
