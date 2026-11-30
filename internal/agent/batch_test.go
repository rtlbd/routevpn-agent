package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// Peer commands handled together make one engine change, and each gets the
// result it would get alone.
func TestHandleBatch(t *testing.T) {
	f := newProc(t)
	ctx := context.Background()
	newA, newB, gone, old, tombed, applied := uid(1), uid(2), uid(3), uid(4), uid(5), uid(6)
	// old is applied at generation 3; tombed was revoked at generation 2;
	// applied is applied at generation 1 and changes.
	if err := f.st.SetApplied(old, store.Applied{Generation: 3, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.Revoke(tombed, 2, f.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetApplied(applied, store.Applied{Generation: 1, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	flushed := 0
	f.p.flush = func(context.Context) { flushed++ }
	cached := f.handle(revokeCmd("c-cached", uid(9), 1))
	wantStatus(t, cached, stOK)
	f.eng.reset()
	flushed = 0

	expired := ensureCmd("c-expired", pbPeer(uid(7), 1, ""))
	expired.Deadline = timestamppb.New(f.clock.Now().Add(-time.Second))
	cmds := []*agentv1.ConnectResponse{
		ensureCmd("c-a", pbPeer(newA, 1, "")),
		revokeCmd("c-gone", gone, 2),
		ensureCmd("c-old", pbPeer(old, 2, "")),       // older than applied: no change
		ensureCmd("c-tombed", pbPeer(tombed, 2, "")), // not above its tombstone: no change
		ensureCmd("", pbPeer(uid(8), 1, "")),         // no command_id
		expired,
		revokeCmd("c-cached", uid(9), 1), // a replay
		ensureCmd("c-bad", &agentv1.Peer{PeerId: "nope", Generation: 1}),
		ensureCmd("c-applied", pbPeer(applied, 2, "")),
		ensureCmd("c-b", pbPeer(newB, 1, "")),
	}
	res := f.p.handleBatch(ctx, cmds)
	if len(res) != len(cmds) {
		t.Fatalf("%d results", len(res))
	}
	wantStatus(t, res[0], stOK)
	wantStatus(t, res[1], stOK)
	wantStatus(t, res[2], stOK)
	wantStatus(t, res[3], stOK)
	wantStatus(t, res[4], stInvalid)
	wantStatus(t, res[5], stUnavail)
	if res[6] != cached {
		t.Fatal("a replayed command must return the cached result")
	}
	wantStatus(t, res[7], stInvalid)
	wantStatus(t, res[8], stOK)
	wantStatus(t, res[9], stOK)
	for i, r := range res {
		if r.GetCommandId() != cmds[i].GetCommandId() {
			t.Fatalf("result %d answers %q", i, r.GetCommandId())
		}
	}
	if res[2].GetEnsurePeer().GetAppliedGeneration() != 3 || res[3].GetEnsurePeer().GetAppliedGeneration() != 0 ||
		res[0].GetEnsurePeer().GetAppliedGeneration() != 1 || res[8].GetEnsurePeer().GetAppliedGeneration() != 2 {
		t.Fatalf("generations: %v %v %v %v", res[0], res[2], res[3], res[8])
	}
	if !res[1].GetRevokePeer().GetRemoved() {
		t.Fatalf("revoke: %v", res[1])
	}

	// One engine change for the three peers that needed one.
	if len(f.eng.applies) != 1 {
		t.Fatalf("Apply calls: %d", len(f.eng.applies))
	}
	call := f.eng.applies[0]
	var ensured []string
	for _, p := range call.ensure {
		ensured = append(ensured, p.ID)
	}
	if !slices.Equal(ensured, []string{newA, applied, newB}) || !slices.Equal(call.remove, []string{gone}) {
		t.Fatalf("Apply(%v, %v)", ensured, call.remove)
	}
	if len(f.eng.ensured) != 0 || len(f.eng.removed) != 0 || f.eng.inspects != 1 || flushed != 1 {
		t.Fatalf("single-peer calls %d/%d, inspects %d, usage flushes %d", len(f.eng.ensured), len(f.eng.removed), f.eng.inspects, flushed)
	}

	// The store holds what one-by-one handling would have recorded.
	if a := f.applied(t, newA); a == nil || a.Generation != 1 {
		t.Fatalf("newA: %+v", a)
	}
	if a := f.applied(t, applied); a == nil || a.Generation != 2 {
		t.Fatalf("applied: %+v", a)
	}
	if tb := f.tomb(t, gone); tb == nil || tb.Generation != 2 {
		t.Fatalf("gone: %+v", tb)
	}
	if a := f.applied(t, old); a.Generation != 3 {
		t.Fatalf("old: %+v", a)
	}
	if e := usageEpoch(t, f.st, newB, 5); e != 1 {
		t.Fatalf("usage epoch of a created peer: %d", e)
	}

	// Results are cached: replaying the batch changes nothing.
	f.eng.reset()
	again := f.p.handleBatch(ctx, cmds)
	for i := range cmds {
		if cmds[i].GetCommandId() != "" && again[i] != res[i] && i != 5 {
			t.Fatalf("result %d not replayed", i)
		}
	}
	if len(f.eng.applies) != 0 {
		t.Fatal("a replayed batch reached the engine")
	}
}

// An engine failure fails every command that needed the engine; the
// others keep their own results.
func TestHandleBatchEngineErrors(t *testing.T) {
	f := newProc(t)
	ctx := context.Background()
	if err := f.st.SetApplied(uid(3), store.Applied{Generation: 5, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	f.eng.apply = func([]engine.Peer, []string) (*engine.Outcome, error) {
		return nil, fmt.Errorf("%w: panel down", engine.ErrUnavailable)
	}
	cmds := []*agentv1.ConnectResponse{ensureCmd("e1", pbPeer(uid(1), 1, "")), revokeCmd("r2", uid(2), 1), ensureCmd("e3", pbPeer(uid(3), 4, ""))}
	res := f.p.handleBatch(ctx, cmds)
	wantStatus(t, res[0], stUnavail)
	wantStatus(t, res[1], stUnavail)
	wantStatus(t, res[2], stOK) // older generation: answered from the store
	if f.applied(t, uid(1)) != nil || f.tomb(t, uid(2)) != nil {
		t.Fatal("state recorded for a failed change")
	}

	// A peer the engine could not apply fails alone.
	f.eng.apply = func(ensure []engine.Peer, remove []string) (*engine.Outcome, error) {
		return &engine.Outcome{Applied: map[string]uint64{uid(11): 1}, Failed: map[string]error{uid(12): fmt.Errorf("%w: subnet", engine.ErrPrecondition)},
			RemovedIDs: nil}, nil
	}
	res = f.p.handleBatch(ctx, []*agentv1.ConnectResponse{ensureCmd("e11", pbPeer(uid(11), 1, "")), ensureCmd("e12", pbPeer(uid(12), 1, "")),
		revokeCmd("r13", uid(13), 1)})
	wantStatus(t, res[0], stOK)
	wantStatus(t, res[1], stPrecond)
	wantStatus(t, res[2], stOK)
	if res[2].GetRevokePeer().GetRemoved() || f.tomb(t, uid(13)) == nil {
		t.Fatalf("revoke of a peer without a client: %v", res[2])
	}

	// An unusable panel fails them all before any change.
	f.eng.reset()
	f.eng.setInspect(func() (*engine.View, error) { v := testView(); v.Fatal = "unsafe panel"; return v, nil })
	res = f.p.handleBatch(ctx, []*agentv1.ConnectResponse{ensureCmd("e21", pbPeer(uid(21), 1, "")), revokeCmd("r22", uid(22), 1)})
	wantStatus(t, res[0], stPrecond)
	wantStatus(t, res[1], stPrecond)
	if len(f.eng.applies) != 0 {
		t.Fatal("engine changed with an unusable panel")
	}
}

// gather collects peer commands that arrive within the window, keeps their
// order and stops at a command that cannot join.
func TestGather(t *testing.T) {
	a := newTestAgent(t, agentOpts{cfg: &config.Config{StateDir: t.TempDir(), HandshakeInterval: time.Hour, UsageInterval: time.Hour,
		DriftInterval: time.Hour, BatchWindow: 200 * time.Millisecond}})
	ctx := context.Background()
	ids := func(b []*agentv1.ConnectResponse) []string {
		var out []string
		for _, c := range b {
			out = append(out, c.GetCommandId())
		}
		return out
	}
	feed := func(cmds ...*agentv1.ConnectResponse) chan *agentv1.ConnectResponse {
		ch := make(chan *agentv1.ConnectResponse, len(cmds))
		for _, c := range cmds {
			ch <- c
		}
		return ch
	}

	// Peer commands within the window, up to a Reconcile.
	ch := feed(revokeCmd("2", uid(2), 1), ensureCmd("3", pbPeer(uid(3), 1, "")), reconcileCmd("4"), ensureCmd("5", pbPeer(uid(5), 1, "")))
	batch, next := a.gather(ctx, ensureCmd("1", pbPeer(uid(1), 1, "")), ch)
	if !slices.Equal(ids(batch), []string{"1", "2", "3"}) || next.GetCommandId() != "4" {
		t.Fatalf("batch %v next %v", ids(batch), next)
	}

	// A second command for a peer already in the batch starts the next one.
	ch = feed(ensureCmd("2", pbPeer(uid(2), 1, "")), revokeCmd("3", uid(1), 2))
	batch, next = a.gather(ctx, ensureCmd("1", pbPeer(uid(1), 1, "")), ch)
	if !slices.Equal(ids(batch), []string{"1", "2"}) || next.GetCommandId() != "3" {
		t.Fatalf("same peer: batch %v next %v", ids(batch), next)
	}

	// The window ends the batch.
	ch = make(chan *agentv1.ConnectResponse, 1)
	start := time.Now()
	batch, next = a.gather(ctx, revokeCmd("1", uid(1), 1), ch)
	if len(batch) != 1 || next != nil || time.Since(start) < 200*time.Millisecond {
		t.Fatalf("window: %v %v after %s", ids(batch), next, time.Since(start))
	}

	// A Reconcile is never held back; with a window of 0 nothing is.
	batch, next = a.gather(ctx, reconcileCmd("r"), feed(ensureCmd("1", pbPeer(uid(1), 1, ""))))
	if len(batch) != 1 || next != nil {
		t.Fatalf("reconcile: %v %v", ids(batch), next)
	}
	a.o.Config.BatchWindow = 0
	batch, next = a.gather(ctx, ensureCmd("1", pbPeer(uid(1), 1, "")), feed(ensureCmd("2", pbPeer(uid(2), 1, ""))))
	if len(batch) != 1 || next != nil {
		t.Fatalf("window 0: %v %v", ids(batch), next)
	}

	// A cancelled stream ends the batch at once.
	a.o.Config.BatchWindow = time.Hour
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	batch, _ = a.gather(cctx, ensureCmd("1", pbPeer(uid(1), 1, "")), make(chan *agentv1.ConnectResponse))
	if len(batch) != 1 {
		t.Fatalf("cancelled: %v", ids(batch))
	}
	if !errors.Is(cctx.Err(), context.Canceled) {
		t.Fatal(cctx.Err())
	}
}
