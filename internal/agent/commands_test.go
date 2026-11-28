package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

const (
	stOK       = agentv1.CommandStatus_COMMAND_STATUS_OK
	stInvalid  = agentv1.CommandStatus_COMMAND_STATUS_INVALID_ARGUMENT
	stPrecond  = agentv1.CommandStatus_COMMAND_STATUS_FAILED_PRECONDITION
	stUnavail  = agentv1.CommandStatus_COMMAND_STATUS_UNAVAILABLE
	stInternal = agentv1.CommandStatus_COMMAND_STATUS_INTERNAL
)

type procFixture struct {
	eng   *fakeEngine
	st    *store.Store
	clock *fakeClock
	p     *processor
}

func newProc(t *testing.T) *procFixture {
	t.Helper()
	f := &procFixture{eng: newFakeEngine(), st: newStore(t), clock: newClock()}
	f.p = newProcessor(f.eng, f.st, discardLog(), f.clock.Now)
	return f
}

func (f *procFixture) handle(cmd *agentv1.ConnectResponse) *agentv1.CommandResult {
	return f.p.handle(context.Background(), cmd)
}

func (f *procFixture) applied(t *testing.T, id string) *store.Applied {
	t.Helper()
	a, _, err := f.st.PeerState(id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (f *procFixture) tomb(t *testing.T, id string) *store.Tombstone {
	t.Helper()
	_, tb, err := f.st.PeerState(id)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// usageEpoch returns the counter epoch the store reports for a peer (it
// observes a fresh reading, which is always reported).
func usageEpoch(t *testing.T, st *store.Store, id string, rx uint64) uint64 {
	t.Helper()
	s, err := st.ObserveUsage(map[string][2]uint64{id: {rx, 0}})
	if err != nil || len(s) != 1 {
		t.Fatalf("ObserveUsage = %v, %v", s, err)
	}
	return s[0].Epoch
}

func wantStatus(t *testing.T, res *agentv1.CommandResult, want agentv1.CommandStatus) {
	t.Helper()
	if res.GetStatus() != want {
		t.Fatalf("status = %v (%q), want %v", res.GetStatus(), res.GetMessage(), want)
	}
}

func TestStatusOf(t *testing.T) {
	cases := []struct {
		err  error
		want agentv1.CommandStatus
	}{
		{nil, stOK},
		{engine.ErrInvalid, stInvalid},
		{fmt.Errorf("%w: bad key", engine.ErrInvalid), stInvalid},
		{fmt.Errorf("%w: no engine", engine.ErrPrecondition), stPrecond},
		{fmt.Errorf("%w: panel down", engine.ErrUnavailable), stUnavail},
		{fmt.Errorf("call: %w", context.DeadlineExceeded), stUnavail},
		{errors.New("boom"), stInternal},
		{context.Canceled, stInternal},
	}
	for _, c := range cases {
		if got := statusOf(c.err); got != c.want {
			t.Errorf("statusOf(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Errorf("truncate short = %q", got)
	}
	if got := truncate("abcdef", 3); got != "abc" {
		t.Errorf("truncate = %q", got)
	}
	s := strings.Repeat("é", 300) // 600 bytes
	got := truncate(s, 501)
	if len(got) > 501 || !utf8.ValidString(got) || len(got) != 500 {
		t.Errorf("truncate multibyte: len %d valid %v", len(got), utf8.ValidString(got))
	}
}

func TestHandleWithoutCommandID(t *testing.T) {
	f := newProc(t)
	res := f.handle(ensureCmd("", pbPeer(peerA, 1, "")))
	wantStatus(t, res, stInvalid)
	if f.eng.inspectCount() != 0 || len(f.eng.ensureCalls()) != 0 {
		t.Error("a command without command_id reached the engine")
	}
	if len(f.p.cache) != 0 {
		t.Error("a command without command_id was cached")
	}
}

func TestHandleUnknownCommand(t *testing.T) {
	f := newProc(t)
	res := f.handle(&agentv1.ConnectResponse{CommandId: "c1"})
	wantStatus(t, res, stInvalid)
	if res.GetCommandId() != "c1" {
		t.Errorf("command_id = %q", res.GetCommandId())
	}
}

func TestEnsureAppliesAndRecords(t *testing.T) {
	f := newProc(t)
	f.eng.ensure = func(engine.Peer) (bool, error) { return true, nil }
	// A reading before the client is created: epoch 1.
	if e := usageEpoch(t, f.st, peerA, 10); e != 1 {
		t.Fatalf("initial epoch %d", e)
	}
	res := f.handle(ensureCmd("c1", pbPeer(peerA, 3, "")))
	wantStatus(t, res, stOK)
	if res.GetCommandId() != "c1" || res.GetEnsurePeer().GetAppliedGeneration() != 3 {
		t.Fatalf("result = %v", res)
	}
	calls := f.eng.ensureCalls()
	if len(calls) != 1 || calls[0].ID != peerA || calls[0].Generation != 3 || calls[0].Engine != engine.DefaultID ||
		calls[0].AllowedIPs[0].String() != "10.8.0.10/32" {
		t.Fatalf("Ensure calls = %+v", calls)
	}
	a := f.applied(t, peerA)
	if a == nil || a.Generation != 3 || a.Engine != engine.DefaultID || !a.At.Equal(t0) {
		t.Fatalf("applied = %+v", a)
	}
	// The client was created: its counters restart in a new epoch.
	if e := usageEpoch(t, f.st, peerA, 1); e != 2 {
		t.Errorf("epoch after create = %d, want 2", e)
	}
}

func TestEnsureUpdateKeepsEpochAndEngine(t *testing.T) {
	f := newProc(t)
	usageEpoch(t, f.st, peerA, 10)
	res := f.handle(ensureCmd("c1", pbPeer(peerA, 2, "alt")))
	wantStatus(t, res, stOK)
	if a := f.applied(t, peerA); a.Engine != "alt" {
		t.Errorf("engine = %q, want alt", a.Engine)
	}
	if e := usageEpoch(t, f.st, peerA, 20); e != 1 {
		t.Errorf("epoch after an update = %d, want 1", e)
	}
}

func TestEnsureCreatedButFailedStillStartsEpoch(t *testing.T) {
	f := newProc(t)
	usageEpoch(t, f.st, peerA, 10)
	f.eng.ensure = func(engine.Peer) (bool, error) {
		return true, fmt.Errorf("%w: 3x-ui did not store the client as sent", engine.ErrPrecondition)
	}
	res := f.handle(ensureCmd("c1", pbPeer(peerA, 1, "")))
	wantStatus(t, res, stPrecond)
	if !strings.Contains(res.GetMessage(), "did not store") {
		t.Errorf("message = %q", res.GetMessage())
	}
	if f.applied(t, peerA) != nil {
		t.Error("a failed EnsurePeer was recorded as applied")
	}
	if e := usageEpoch(t, f.st, peerA, 1); e != 2 {
		t.Errorf("epoch = %d, want 2 (the client was created)", e)
	}
}

func TestEnsureEngineErrors(t *testing.T) {
	cases := []struct {
		err  error
		want agentv1.CommandStatus
	}{
		{fmt.Errorf("%w: key in use", engine.ErrInvalid), stInvalid},
		{fmt.Errorf("%w: outside subnet", engine.ErrPrecondition), stPrecond},
		{fmt.Errorf("%w: connection refused", engine.ErrUnavailable), stUnavail},
		{context.DeadlineExceeded, stUnavail},
		{errors.New("unexpected"), stInternal},
	}
	for _, c := range cases {
		f := newProc(t)
		f.eng.ensure = func(engine.Peer) (bool, error) { return false, c.err }
		res := f.handle(ensureCmd("c1", pbPeer(peerA, 1, "")))
		wantStatus(t, res, c.want)
		if res.GetMessage() != c.err.Error() || res.GetCommandId() != "c1" {
			t.Errorf("result = %v", res)
		}
		if f.applied(t, peerA) != nil {
			t.Error("recorded as applied")
		}
	}
}

func TestEnsureGenerationFencing(t *testing.T) {
	cases := []struct {
		name       string
		applied    uint64 // 0: none
		tomb       uint64 // 0: none
		gen        uint64
		wantCalled bool
		wantGen    uint64
		wantStored uint64
	}{
		{"new peer", 0, 0, 1, true, 1, 1},
		{"newer generation", 5, 0, 6, true, 6, 6},
		{"same generation re-applied", 5, 0, 5, true, 5, 5},
		{"older generation ignored", 5, 0, 4, false, 5, 5},
		{"at the tombstone ignored", 0, 7, 7, false, 0, 0},
		{"below the tombstone ignored", 0, 7, 3, false, 0, 0},
		{"above the tombstone applied", 0, 7, 8, true, 8, 8},
		{"re-created peer below its tombstone", 9, 7, 7, false, 9, 9},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newProc(t)
			if c.tomb > 0 {
				if err := f.st.Revoke(peerA, c.tomb, t0); err != nil {
					t.Fatal(err)
				}
			}
			if c.applied > 0 {
				if err := f.st.SetApplied(peerA, store.Applied{Generation: c.applied, Engine: engine.DefaultID}); err != nil {
					t.Fatal(err)
				}
			}
			res := f.handle(ensureCmd("c1", pbPeer(peerA, c.gen, "")))
			wantStatus(t, res, stOK)
			if got := res.GetEnsurePeer().GetAppliedGeneration(); got != c.wantGen {
				t.Errorf("applied_generation = %d, want %d", got, c.wantGen)
			}
			if called := len(f.eng.ensureCalls()) == 1; called != c.wantCalled {
				t.Errorf("engine called = %v, want %v", called, c.wantCalled)
			}
			var stored uint64
			if a := f.applied(t, peerA); a != nil {
				stored = a.Generation
			}
			if stored != c.wantStored {
				t.Errorf("stored generation = %d, want %d", stored, c.wantStored)
			}
		})
	}
}

func TestEnsureInvalidPeer(t *testing.T) {
	good := func() *agentv1.Peer { return pbPeer(peerA, 1, "") }
	cases := map[string]func(*agentv1.Peer) *agentv1.Peer{
		"no peer":        func(*agentv1.Peer) *agentv1.Peer { return nil },
		"bad uuid":       func(p *agentv1.Peer) *agentv1.Peer { p.PeerId = "not-a-uuid"; return p },
		"uppercase uuid": func(p *agentv1.Peer) *agentv1.Peer { p.PeerId = strings.ToUpper(peerA); return p },
		"short key":      func(p *agentv1.Peer) *agentv1.Peer { p.PublicKey = key(1)[:31]; return p },
		"zero key":       func(p *agentv1.Peer) *agentv1.Peer { p.PublicKey = make([]byte, 32); return p },
		"generation 0":   func(p *agentv1.Peer) *agentv1.Peer { p.Generation = 0; return p },
		"no address":     func(p *agentv1.Peer) *agentv1.Peer { p.AllowedIps = nil; return p },
		"ipv4 /24":       func(p *agentv1.Peer) *agentv1.Peer { p.AllowedIps = []string{"10.8.0.0/24"}; return p },
		"ipv6 first":     func(p *agentv1.Peer) *agentv1.Peer { p.AllowedIps = []string{"fd00::2/128"}; return p },
		"three addresses": func(p *agentv1.Peer) *agentv1.Peer {
			p.AllowedIps = []string{"10.8.0.2/32", "fd00::2/128", "fd00::3/128"}
			return p
		},
		"garbage address": func(p *agentv1.Peer) *agentv1.Peer { p.AllowedIps = []string{"x"}; return p },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			f := newProc(t)
			res := f.handle(ensureCmd("c1", mod(good())))
			wantStatus(t, res, stInvalid)
			if len(f.eng.ensureCalls()) != 0 {
				t.Error("an invalid peer reached the engine")
			}
			// Permanent: a replay gets the same answer, still without the engine.
			if again := f.handle(ensureCmd("c1", good())); again != res {
				t.Error("replay of a rejected command was not served from the cache")
			}
		})
	}
}

func TestInspectFailureAndFatal(t *testing.T) {
	cmds := map[string]*agentv1.ConnectResponse{
		"ensure":    ensureCmd("c1", pbPeer(peerA, 1, "")),
		"revoke":    revokeCmd("c1", peerA, 1),
		"reconcile": reconcileCmd("c1", pbPeer(peerA, 1, "")),
	}
	views := []struct {
		name    string
		inspect func() (*engine.View, error)
		want    agentv1.CommandStatus
		msg     string
	}{
		{"unavailable", func() (*engine.View, error) {
			return nil, fmt.Errorf("%w: dial tcp 127.0.0.1:2053: connection refused", engine.ErrUnavailable)
		}, stUnavail, "connection refused"},
		{"deadline", func() (*engine.View, error) { return nil, context.DeadlineExceeded }, stUnavail, "deadline"},
		{"unexpected", func() (*engine.View, error) { return nil, errors.New("3x-ui: HTTP 500 on /panel/api/server/status") }, stInternal, "HTTP 500"},
		{"fatal", func() (*engine.View, error) {
			v := testView()
			v.Fatal = "3x-ui 9.0.0 is not supported"
			return v, nil
		}, stPrecond, "9.0.0 is not supported"},
	}
	for name, cmd := range cmds {
		for _, v := range views {
			t.Run(name+"/"+v.name, func(t *testing.T) {
				f := newProc(t)
				f.eng.inspect = v.inspect
				res := f.handle(cmd)
				wantStatus(t, res, v.want)
				if !strings.Contains(res.GetMessage(), v.msg) {
					t.Errorf("message = %q, want it to contain %q", res.GetMessage(), v.msg)
				}
				f.eng.mu.Lock()
				touched := len(f.eng.ensured) + len(f.eng.removed) + len(f.eng.reconciled)
				f.eng.mu.Unlock()
				if touched != 0 {
					t.Error("the engine was changed")
				}
				if tb := f.tomb(t, peerA); tb != nil {
					t.Error("a tombstone was recorded")
				}
			})
		}
	}
}

func TestExpiredDeadline(t *testing.T) {
	f := newProc(t)
	cmd := ensureCmd("late", pbPeer(peerA, 1, ""))
	cmd.Deadline = timestamppb.New(t0.Add(-time.Millisecond))
	res := f.handle(cmd)
	wantStatus(t, res, stUnavail)
	if res.GetCommandId() != "late" || !strings.Contains(res.GetMessage(), "deadline") {
		t.Errorf("result = %v", res)
	}
	if f.eng.inspectCount() != 0 || len(f.eng.ensureCalls()) != 0 || f.applied(t, peerA) != nil {
		t.Error("an expired command was applied")
	}
	// An expired reconciliation must not remove anything either.
	rc := reconcileCmd("late-rc")
	rc.Deadline = timestamppb.New(t0.Add(-time.Second))
	wantStatus(t, f.handle(rc), stUnavail)
	if len(f.eng.reconciled) != 0 {
		t.Error("an expired Reconcile was applied")
	}

	// A deadline now or later is applied.
	for i, d := range []time.Time{t0, t0.Add(20 * time.Second)} {
		cmd := ensureCmd(fmt.Sprintf("ok-%d", i), pbPeer(peerA, uint64(i+1), ""))
		cmd.Deadline = timestamppb.New(d)
		wantStatus(t, f.handle(cmd), stOK)
	}
	if n := len(f.eng.ensureCalls()); n != 2 {
		t.Errorf("Ensure calls = %d, want 2", n)
	}
}

func TestReplayCache(t *testing.T) {
	f := newProc(t)
	first := f.handle(ensureCmd("c1", pbPeer(peerA, 1, "")))
	wantStatus(t, first, stOK)

	// The same command_id, even with another body, is not applied again.
	f.clock.Advance(replayTTL)
	again := f.handle(ensureCmd("c1", pbPeer(peerA, 2, "")))
	if again != first {
		t.Fatalf("replay returned %v, want the cached %v", again, first)
	}
	if n := len(f.eng.ensureCalls()); n != 1 {
		t.Fatalf("Ensure calls after a replay = %d, want 1", n)
	}
	if f.applied(t, peerA).Generation != 1 {
		t.Error("replay changed the state")
	}

	// A failure is cached too: the Core retries with a new command_id.
	f.eng.ensure = func(engine.Peer) (bool, error) { return false, fmt.Errorf("%w: down", engine.ErrUnavailable) }
	failed := f.handle(ensureCmd("c2", pbPeer(peerB, 1, "")))
	wantStatus(t, failed, stUnavail)
	f.eng.ensure = nil
	if again := f.handle(ensureCmd("c2", pbPeer(peerB, 1, ""))); again != failed {
		t.Error("a failed result was not served from the cache")
	}

	// After the TTL the entry is gone and the command is applied again.
	f.clock.Advance(time.Second)
	res := f.handle(ensureCmd("c1", pbPeer(peerA, 2, "")))
	wantStatus(t, res, stOK)
	if res == first || res.GetEnsurePeer().GetAppliedGeneration() != 2 {
		t.Errorf("after the TTL: %v", res)
	}
	if _, ok := f.p.cache["c1"]; !ok {
		t.Error("the new result is not cached")
	}
	f.clock.Advance(replayTTL + time.Second)
	f.handle(ensureCmd("c3", pbPeer(peerC, 1, "")))
	if len(f.p.cache) != 1 {
		t.Errorf("cache holds %d entries, want only the newest", len(f.p.cache))
	}
}

func TestCommandsAppliedInOrder(t *testing.T) {
	f := newProc(t)
	seq := []struct {
		cmd     *agentv1.ConnectResponse
		wantGen uint64
	}{
		{ensureCmd("1", pbPeer(peerA, 1, "")), 1},
		{ensureCmd("2", pbPeer(peerA, 2, "")), 2},
		{revokeCmd("3", peerA, 2), 0},
		{ensureCmd("4", pbPeer(peerA, 2, "")), 0}, // a late EnsurePeer cannot bring it back
		{ensureCmd("5", pbPeer(peerA, 3, "")), 3}, // a newer generation can
	}
	for _, s := range seq {
		res := f.handle(s.cmd)
		wantStatus(t, res, stOK)
		if ep := res.GetEnsurePeer(); ep != nil && ep.GetAppliedGeneration() != s.wantGen {
			t.Errorf("command %s: applied_generation %d, want %d", s.cmd.GetCommandId(), ep.GetAppliedGeneration(), s.wantGen)
		}
	}
	gens := []uint64{}
	for _, p := range f.eng.ensureCalls() {
		gens = append(gens, p.Generation)
	}
	if fmt.Sprint(gens) != "[1 2 3]" {
		t.Errorf("Ensure generations = %v", gens)
	}
}

func TestRevoke(t *testing.T) {
	f := newProc(t)
	if err := f.st.SetApplied(peerA, store.Applied{Generation: 2, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	// The client is removed before the tombstone is written.
	f.eng.remove = func(id string) (bool, error) {
		if tb := f.tomb(t, id); tb != nil {
			t.Error("tombstone recorded before the client was removed")
		}
		return true, nil
	}
	res := f.handle(revokeCmd("r1", peerA, 3))
	wantStatus(t, res, stOK)
	if !res.GetRevokePeer().GetRemoved() {
		t.Error("removed = false")
	}
	if f.applied(t, peerA) != nil {
		t.Error("applied record kept after revocation")
	}
	if tb := f.tomb(t, peerA); tb == nil || tb.Generation != 3 || !tb.At.Equal(t0) {
		t.Fatalf("tombstone = %+v", tb)
	}

	// Revoking an absent peer succeeds; the tombstone only rises.
	f.eng.remove = func(string) (bool, error) { return false, nil }
	res = f.handle(revokeCmd("r2", peerA, 1))
	wantStatus(t, res, stOK)
	if res.GetRevokePeer().GetRemoved() {
		t.Error("removed = true for an absent peer")
	}
	if tb := f.tomb(t, peerA); tb.Generation != 3 {
		t.Errorf("tombstone lowered to %d", tb.Generation)
	}
	wantStatus(t, f.handle(revokeCmd("r3", peerA, 5)), stOK)
	if tb := f.tomb(t, peerA); tb.Generation != 5 {
		t.Errorf("tombstone = %d, want 5", tb.Generation)
	}
}

func TestRevokeFailures(t *testing.T) {
	f := newProc(t)
	wantStatus(t, f.handle(revokeCmd("r1", "nope", 1)), stInvalid)
	wantStatus(t, f.handle(revokeCmd("r2", peerA, 0)), stInvalid)
	wantStatus(t, f.handle(&agentv1.ConnectResponse{CommandId: "r3",
		Command: &agentv1.ConnectResponse_RevokePeer{}}), stInvalid)
	if len(f.eng.removeCalls()) != 0 {
		t.Fatal("an invalid RevokePeer reached the engine")
	}

	f.eng.remove = func(string) (bool, error) { return false, fmt.Errorf("%w: panel down", engine.ErrUnavailable) }
	wantStatus(t, f.handle(revokeCmd("r4", peerA, 4)), stUnavail)
	if f.tomb(t, peerA) != nil {
		t.Error("tombstone recorded although the client was not removed")
	}
}

func TestReconcile(t *testing.T) {
	f := newProc(t)
	// Tombstones: B at 3 (desired at 3: skipped), C at 4 (desired at 5: kept).
	for id, g := range map[string]uint64{peerB: 3, peerC: 4} {
		if err := f.st.Revoke(id, g, t0); err != nil {
			t.Fatal(err)
		}
	}
	// E is applied and not desired; F is applied, desired, and fails.
	for id, g := range map[string]uint64{peerE: 1, peerF: 1} {
		if err := f.st.SetApplied(id, store.Applied{Generation: g, Engine: engine.DefaultID}); err != nil {
			t.Fatal(err)
		}
	}
	usageEpoch(t, f.st, peerA, 5)
	f.clock.Advance(time.Minute)

	bad := pbPeer(peerD, 1, "")
	bad.PublicKey = key(1)[:5]
	f.eng.reconcile = func(desired []engine.Peer) (*engine.Outcome, error) {
		return &engine.Outcome{Created: 1, Updated: 1, Removed: 1,
			Applied:    map[string]uint64{peerC: 5, peerA: 2},
			Recreated:  []string{peerA},
			RemovedIDs: []string{peerE},
			Failed:     map[string]error{peerF: fmt.Errorf("%w: engine \"alt\" is not available", engine.ErrPrecondition)},
		}, nil
	}
	res := f.handle(reconcileCmd("rc", pbPeer(peerA, 2, ""), pbPeer(peerB, 3, ""), pbPeer(peerC, 5, "alt"), bad, pbPeer(peerF, 2, "alt")))
	wantStatus(t, res, stOK)

	// The engine got the desired set without tombstoned and invalid peers.
	var ids []string
	for _, p := range f.eng.reconciled[0] {
		ids = append(ids, p.ID)
	}
	if fmt.Sprint(ids) != fmt.Sprint([]string{peerA, peerC, peerF}) {
		t.Errorf("desired passed to the engine = %v", ids)
	}

	rr := res.GetReconcile()
	if rr.GetCreated() != 1 || rr.GetUpdated() != 1 || rr.GetRemoved() != 1 {
		t.Errorf("counts = %v", rr)
	}
	if len(rr.GetApplied()) != 2 || rr.GetApplied()[0].GetPeerId() != peerA || rr.GetApplied()[0].GetGeneration() != 2 ||
		rr.GetApplied()[1].GetPeerId() != peerC || rr.GetApplied()[1].GetGeneration() != 5 {
		t.Errorf("applied = %v", rr.GetApplied())
	}
	wantMsg := "2 peer(s) not applied: " + peerD + ": invalid: public_key must be 32 bytes, got 5; " + peerF + ": precondition: engine \"alt\" is not available"
	if res.GetMessage() != wantMsg {
		t.Errorf("message = %q\nwant      %q", res.GetMessage(), wantMsg)
	}

	// The store: SetAppliedMany with each peer's engine, Forget, NewUsageEpoch.
	all, err := f.st.AllApplied()
	if err != nil {
		t.Fatal(err)
	}
	wantAt := t0.Add(time.Minute)
	if a := all[peerA]; a.Generation != 2 || a.Engine != engine.DefaultID || !a.At.Equal(wantAt) {
		t.Errorf("A = %+v", a)
	}
	if a := all[peerC]; a.Generation != 5 || a.Engine != "alt" {
		t.Errorf("C = %+v", a)
	}
	if _, ok := all[peerE]; ok {
		t.Error("removed peer E is still recorded")
	}
	if a, ok := all[peerF]; !ok || a.Generation != 1 {
		t.Errorf("failed peer F's previous record = %+v, %v (want it kept)", a, ok)
	}
	if len(all) != 3 {
		t.Errorf("applied = %v", all)
	}
	if e := usageEpoch(t, f.st, peerA, 1); e != 2 {
		t.Errorf("A's epoch = %d, want 2 (recreated)", e)
	}
	if tb := f.tomb(t, peerB); tb == nil || tb.Generation != 3 {
		t.Error("B's tombstone changed")
	}
}

// A peer recorded as applied whose client is already gone and which the
// Core no longer wants is forgotten: otherwise Drift reports it after every
// reconciliation, which asks for another reconciliation, forever.
func TestReconcileForgetsUndesiredPeersAlreadyGone(t *testing.T) {
	f := newProc(t)
	for _, id := range []string{peerA, peerB} {
		if err := f.st.SetApplied(id, store.Applied{Generation: 1, Engine: engine.DefaultID}); err != nil {
			t.Fatal(err)
		}
	}
	// The engine had no client for B, so it removed nothing.
	res := f.handle(reconcileCmd("rc", pbPeer(peerA, 1, "")))
	wantStatus(t, res, stOK)
	all, err := f.st.AllApplied()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := all[peerB]; ok || len(all) != 1 {
		t.Errorf("applied after reconcile = %v, want only A", all)
	}
}

func TestReconcileEmptyDesiredRemovesAll(t *testing.T) {
	f := newProc(t)
	if err := f.st.SetApplied(peerA, store.Applied{Generation: 1, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	f.eng.reconcile = func(desired []engine.Peer) (*engine.Outcome, error) {
		if len(desired) != 0 {
			t.Errorf("desired = %v", desired)
		}
		return &engine.Outcome{Removed: 1, RemovedIDs: []string{peerA}, Applied: map[string]uint64{}}, nil
	}
	res := f.handle(reconcileCmd("rc"))
	wantStatus(t, res, stOK)
	if res.GetReconcile().GetRemoved() != 1 || len(res.GetReconcile().GetApplied()) != 0 || res.GetMessage() != "" {
		t.Errorf("result = %v", res)
	}
	if all, _ := f.st.AllApplied(); len(all) != 0 {
		t.Errorf("applied = %v", all)
	}
}

func TestReconcileEngineFailure(t *testing.T) {
	f := newProc(t)
	if err := f.st.SetApplied(peerA, store.Applied{Generation: 1, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	f.eng.reconcile = func([]engine.Peer) (*engine.Outcome, error) {
		return nil, fmt.Errorf("%w: bulk delete failed", engine.ErrUnavailable)
	}
	res := f.handle(reconcileCmd("rc", pbPeer(peerB, 1, "")))
	wantStatus(t, res, stUnavail)
	if res.GetReconcile() != nil {
		t.Error("a failed Reconcile carries a result")
	}
	if all, _ := f.st.AllApplied(); len(all) != 1 || all[peerA].Generation != 1 {
		t.Errorf("store changed by a failed Reconcile: %v", all)
	}
}

func TestReconcileMessageCapped(t *testing.T) {
	f := newProc(t)
	var desired []*agentv1.Peer
	for i := range 60 {
		p := pbPeer(fmt.Sprintf("bad-peer-%03d-ü", i), 1, "")
		desired = append(desired, p)
	}
	res := f.handle(reconcileCmd("rc", desired...))
	wantStatus(t, res, stOK)
	msg := res.GetMessage()
	if len(msg) > maxMessage || !utf8.ValidString(msg) {
		t.Errorf("message: %d bytes, valid UTF-8 %v", len(msg), utf8.ValidString(msg))
	}
	if !strings.HasPrefix(msg, "60 peer(s) not applied: bad-peer-000-ü: invalid: peer_id") {
		t.Errorf("message = %q", msg)
	}
	if len(msg) < maxMessage-10 {
		t.Errorf("message was cut short: %d bytes", len(msg))
	}
}

func TestFailureMessageCapped(t *testing.T) {
	f := newProc(t)
	long := strings.Repeat("x", 2000)
	f.eng.ensure = func(engine.Peer) (bool, error) { return false, errors.New(long) }
	res := f.handle(ensureCmd("c1", pbPeer(peerA, 1, "")))
	wantStatus(t, res, stInternal)
	if len(res.GetMessage()) != maxMessage {
		t.Errorf("message length %d, want %d", len(res.GetMessage()), maxMessage)
	}
}
