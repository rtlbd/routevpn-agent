package agent

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

func uid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", n) }

// steppedSleep runs one step per loop round: before round i it checks
// the previous round (check) and prepares this one (setup).
type steppedSleep struct {
	steps []step
	calls int
}

type step struct {
	setup func()
	check func()
}

func (s *steppedSleep) sleep(ctx context.Context, _ time.Duration) bool {
	i := s.calls
	s.calls++
	if i > 0 && s.steps[i-1].check != nil {
		s.steps[i-1].check()
	}
	if i >= len(s.steps) || ctx.Err() != nil {
		return false
	}
	if s.steps[i].setup != nil {
		s.steps[i].setup()
	}
	return true
}

func twoEngineView() *engine.View {
	v := testView()
	v.Engines["alt"] = engineInfoFor("alt", 2, "10.9.0.0/24")
	return v
}

func setApplied(t *testing.T, st *store.Store, m map[string]string) {
	t.Helper()
	all := map[string]store.Applied{}
	for id, e := range m {
		all[id] = store.Applied{Generation: 1, Engine: e}
	}
	if err := st.SetAppliedMany(all); err != nil {
		t.Fatal(err)
	}
}

func client(inbounds ...int) *engine.Current {
	return &engine.Current{InboundIDs: inbounds, Enable: true, Unlimited: true}
}

func TestDrift(t *testing.T) {
	st := newStore(t)
	eng := newFakeEngine()
	a := newTestAgent(t, agentOpts{eng: eng, st: st})
	a.setView(twoEngineView(), nil)
	setApplied(t, st, map[string]string{
		uid(1):  "default", // fine
		uid(2):  "default", // missing
		uid(3):  "default", // on alt's inbound
		uid(4):  "alt",     // on default's inbound
		uid(5):  "default", // disabled by hand
		uid(6):  "default", // limited by hand
		uid(7):  "default", // on two inbounds
		uid(8):  "gone",    // its engine is left out: not compared
		uid(10): "alt",     // fine
		uid(11): "default", // a device or forwarded port added by hand
	})
	disabled, limited := client(1), client(1)
	disabled.Enable = false
	limited.Unlimited = false
	extras := client(1)
	extras.Extras = true
	eng.clients = func() (map[string]*engine.Current, error) {
		return map[string]*engine.Current{
			uid(1): client(1), uid(3): client(2), uid(4): client(1), uid(5): disabled, uid(6): limited, uid(7): client(1, 2),
			uid(9):  client(1), // managed, never applied
			uid(10): client(2),
			uid(11): extras,
		}, nil
	}
	got, err := a.Drift(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{uid(2), uid(3), uid(4), uid(5), uid(6), uid(7), uid(9), uid(11)}
	if !slices.Equal(got, want) {
		t.Errorf("Drift = %v\nwant    %v", got, want)
	}

	// Nothing differs: nothing reported.
	eng.clients = func() (map[string]*engine.Current, error) {
		return map[string]*engine.Current{uid(1): client(1), uid(2): client(1), uid(3): client(1), uid(4): client(2),
			uid(5): client(1), uid(6): client(1), uid(7): client(1), uid(10): client(2), uid(11): client(1)}, nil
	}
	if got, err := a.Drift(context.Background()); err != nil || len(got) != 0 {
		t.Errorf("Drift = %v, %v; want none", got, err)
	}
}

func TestDriftUnusable(t *testing.T) {
	eng := newFakeEngine()
	called := 0
	eng.clients = func() (map[string]*engine.Current, error) { called++; return nil, errors.New("clients failed") }
	a := newTestAgent(t, agentOpts{eng: eng})

	down := fmt.Errorf("%w: down", engine.ErrUnavailable)
	a.setView(nil, down)
	if ids, err := a.Drift(context.Background()); ids != nil || !errors.Is(err, down) {
		t.Errorf("Drift with the panel down = %v, %v", ids, err)
	}
	v := testView()
	v.Fatal = "unsupported"
	a.setView(v, nil)
	if ids, err := a.Drift(context.Background()); ids != nil || err != nil {
		t.Errorf("Drift with a fatal view = %v, %v", ids, err)
	}
	if called != 0 {
		t.Error("the panel's clients were read although the view is unusable")
	}
	a.setView(testView(), nil)
	if _, err := a.Drift(context.Background()); err == nil || called != 1 {
		t.Errorf("Drift with failing Clients: err %v", err)
	}
}

func TestDriftLoop(t *testing.T) {
	st := newStore(t)
	eng := newFakeEngine()
	managed := map[string]*engine.Current{}
	for i := range maxBatch + 5 {
		managed[uid(i)] = client(1)
	}
	eng.clients = func() (map[string]*engine.Current, error) { return managed, nil }
	a := newTestAgent(t, agentOpts{eng: eng, st: st})
	a.setView(testView(), nil)
	send := a.openSend(4)
	s := &sleepRecorder{rounds: 1}
	a.sleep = s.sleep
	a.driftLoop(context.Background(), nil)
	msgs := drain(send)
	if len(msgs) != 1 {
		t.Fatalf("events = %d", len(msgs))
	}
	ids := msgs[0].GetEvent().GetPeerDrift().GetPeerIds()
	if len(ids) != maxBatch || ids[0] != uid(0) || !slices.IsSorted(ids) {
		t.Errorf("drift event: %d ids from %s", len(ids), ids[0])
	}
	if s.Waits()[0] != time.Hour {
		t.Errorf("waited %s, want DRIFT_INTERVAL", s.Waits()[0])
	}

	// No drift: no event.
	setApplied(t, st, func() map[string]string {
		m := map[string]string{}
		for id := range managed {
			m[id] = engine.DefaultID
		}
		return m
	}())
	s = &sleepRecorder{rounds: 1}
	a.sleep = s.sleep
	a.driftLoop(context.Background(), nil)
	if msgs := drain(send); len(msgs) != 0 {
		t.Errorf("events without drift: %v", msgs)
	}
}

type counters struct {
	mu sync.Mutex
	m  map[string]*engine.Current
	n  int // Clients calls
}

func (c *counters) set(id string, rx, tx uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[id] = &engine.Current{InboundIDs: []int{1}, Enable: true, Unlimited: true, Rx: rx, Tx: tx}
}

func (c *counters) clients() (map[string]*engine.Current, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	out := map[string]*engine.Current{}
	for k, v := range c.m {
		cp := *v
		out[k] = &cp
	}
	return out, nil
}

func usageSamples(t *testing.T, msgs []*agentv1.ConnectRequest) []*agentv1.PeerUsageSample {
	t.Helper()
	var out []*agentv1.PeerUsageSample
	for _, m := range msgs {
		u := m.GetEvent().GetPeerUsage()
		if u == nil {
			t.Fatalf("unexpected message %v", m)
		}
		out = append(out, u.GetSamples()...)
	}
	return out
}

func sampleString(s []*agentv1.PeerUsageSample) string {
	var out string
	for _, x := range s {
		out += fmt.Sprintf("%s:%d/%d e%d s%d;", x.GetPeerId()[len(x.GetPeerId())-2:], x.GetRxBytes(), x.GetTxBytes(), x.GetEpoch(), x.GetSequence())
	}
	return out
}

func TestUsageLoop(t *testing.T) {
	st := newStore(t)
	eng := newFakeEngine()
	c := &counters{m: map[string]*engine.Current{}}
	eng.clients = c.clients
	clock := newClock()
	a := newTestAgent(t, agentOpts{eng: eng, st: st, clock: clock})
	a.setView(testView(), nil)
	setApplied(t, st, map[string]string{uid(1): "default", uid(2): "default"})
	c.set(uid(1), 100, 200)
	c.set(uid(2), 5, 6)
	c.set(uid(3), 1, 1) // managed, but not given to this node by the Core: never reported

	var send chan *agentv1.ConnectRequest
	expect := func(want string) func() {
		return func() {
			got := sampleString(usageSamples(t, drain(send)))
			if got != want {
				t.Errorf("samples = %q, want %q", got, want)
			}
		}
	}
	steps := []step{
		{setup: func() { send = a.openSend(16) }, check: func() {
			msgs := drain(send)
			if len(msgs) != 1 {
				t.Fatalf("messages = %d, want 1", len(msgs))
			}
			s := usageSamples(t, msgs)
			if got := sampleString(s); got != "01:100/200 e1 s1;02:5/6 e1 s1;" {
				t.Errorf("first round = %q", got)
			}
			if !s[0].GetObservedAt().AsTime().Equal(t0) {
				t.Errorf("observed_at = %v", s[0].GetObservedAt().AsTime())
			}
		}},
		// Unchanged: nothing to report.
		{check: expect("")},
		// One changed.
		{setup: func() { c.set(uid(1), 150, 200) }, check: expect("01:150/200 e1 s2;")},
		// The stream is gone: the sample is marked unreported ...
		{setup: func() {
			a.mu.Lock()
			a.send = nil
			a.mu.Unlock()
			c.set(uid(2), 7, 6)
		}},
		// ... and sent again, with a new sequence, once it is back.
		{setup: func() { send = a.openSend(16) }, check: expect("02:7/6 e1 s3;")},
		// A counter that went down starts a new epoch.
		{setup: func() { c.set(uid(1), 10, 20) }, check: expect("01:10/20 e2 s1;")},
		// The panel is unreachable: nothing is read.
		{setup: func() {
			a.setView(nil, fmt.Errorf("%w: down", engine.ErrUnavailable))
			c.mu.Lock()
			c.n = 0
			c.mu.Unlock()
		}, check: func() {
			if c.n != 0 {
				t.Error("clients read while the panel is unreachable")
			}
			expect("")()
		}},
	}
	s := &steppedSleep{steps: steps}
	a.sleep = s.sleep
	a.usageLoop(context.Background(), nil)
	if s.calls != len(steps)+1 {
		t.Errorf("rounds = %d", s.calls-1)
	}
}

func TestUsageLoopBatchesAndPartialFailure(t *testing.T) {
	st := newStore(t)
	eng := newFakeEngine()
	c := &counters{m: map[string]*engine.Current{}}
	eng.clients = c.clients
	a := newTestAgent(t, agentOpts{eng: eng, st: st})
	a.setView(testView(), nil)
	applied := map[string]string{}
	for i := range maxBatch + 1 {
		applied[uid(i)] = engine.DefaultID
		c.set(uid(i), uint64(i), 1)
	}
	setApplied(t, st, applied)

	// The first batch is taken, then the stream ends.
	ch := make(chan *agentv1.ConnectRequest) // unbuffered
	a.mu.Lock()
	a.send = ch
	a.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan *agentv1.ConnectRequest, 1)
	go func() {
		m := <-ch
		cancel()
		got <- m
	}()
	s := &sleepRecorder{rounds: 1}
	a.sleep = s.sleep
	a.usageLoop(ctx, nil)
	first := (<-got).GetEvent().GetPeerUsage().GetSamples()
	if len(first) != maxBatch || first[0].GetPeerId() != uid(0) || first[maxBatch-1].GetPeerId() != uid(maxBatch-1) {
		t.Fatalf("first batch: %d samples", len(first))
	}

	// Next round: only the unsent peer is reported again.
	send := a.openSend(4)
	s = &sleepRecorder{rounds: 1}
	a.sleep = s.sleep
	a.usageLoop(context.Background(), nil)
	samples := usageSamples(t, drain(send))
	if len(samples) != 1 || samples[0].GetPeerId() != uid(maxBatch) || samples[0].GetSequence() != 2 {
		t.Errorf("resent = %v", samples)
	}
}

type hsFeed struct {
	mu sync.Mutex
	hs []engine.Handshake
}

func (f *hsFeed) set(hs ...engine.Handshake) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hs = hs
}

func (f *hsFeed) get() ([]engine.Handshake, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]engine.Handshake(nil), f.hs...), nil
}

func TestHandshakeLoop(t *testing.T) {
	eng := newFakeEngine()
	feed := &hsFeed{}
	eng.handshakes = feed.get
	a := newTestAgent(t, agentOpts{eng: eng})
	a.setView(testView(), nil)
	a.counterEpoch = "1700000000"
	var send chan *agentv1.ConnectRequest
	expect := func(want string, active uint32) func() {
		return func() {
			var got string
			for _, m := range drain(send) {
				for _, h := range m.GetEvent().GetPeerHandshakes().GetHandshakes() {
					if h.GetCounterEpoch() != "1700000000" {
						t.Errorf("counter_epoch = %q", h.GetCounterEpoch())
					}
					got += fmt.Sprintf("%s@%d/%d;", h.GetPeerId()[len(h.GetPeerId())-1:], h.GetLatestHandshake().AsTime().UnixMilli(), h.GetRxBytes())
				}
			}
			if got != want {
				t.Errorf("handshakes = %q, want %q", got, want)
			}
			a.mu.Lock()
			n := a.activePeers
			a.mu.Unlock()
			if n != active {
				t.Errorf("active peers = %d, want %d", n, active)
			}
		}
	}
	h := func(n int, ms int64, online bool) engine.Handshake {
		return engine.Handshake{PeerID: uid(n), UnixMilli: ms, Rx: uint64(ms), Online: online}
	}
	steps := []step{
		{setup: func() {
			send = a.openSend(16)
			feed.set(h(1, 1000, true), h(2, 0, false), h(3, 500, true))
		}, check: expect("1@1000/1000;3@500/500;", 2)},
		{check: expect("", 2)},
		{setup: func() { feed.set(h(1, 2000, true), h(2, 0, false), h(3, 500, false)) }, check: expect("1@2000/2000;", 1)},
		// Not sent (no stream): sent next round.
		{setup: func() {
			a.mu.Lock()
			a.send = nil
			a.mu.Unlock()
			feed.set(h(1, 3000, true), h(3, 500, false))
		}},
		{setup: func() { send = a.openSend(16) }, check: expect("1@3000/3000;", 1)},
		// A peer that disappeared is forgotten: when it is back, it is reported.
		{setup: func() { feed.set(h(1, 3000, true)) }, check: expect("", 1)},
		{setup: func() { feed.set(h(1, 3000, true), h(3, 500, true)) }, check: expect("3@500/500;", 2)},
	}
	s := &steppedSleep{steps: steps}
	a.sleep = s.sleep
	a.handshakeLoop(context.Background(), nil)
}

func TestHandshakeLoopBatches(t *testing.T) {
	eng := newFakeEngine()
	var hs []engine.Handshake
	for i := range maxBatch + 1 {
		hs = append(hs, engine.Handshake{PeerID: uid(i), UnixMilli: int64(i + 1), Online: true})
	}
	eng.handshakes = func() ([]engine.Handshake, error) { return hs, nil }
	a := newTestAgent(t, agentOpts{eng: eng})
	a.setView(testView(), nil)
	send := a.openSend(4)
	s := &sleepRecorder{rounds: 1}
	a.sleep = s.sleep
	a.handshakeLoop(context.Background(), nil)
	msgs := drain(send)
	if len(msgs) != 2 || len(msgs[0].GetEvent().GetPeerHandshakes().GetHandshakes()) != maxBatch ||
		len(msgs[1].GetEvent().GetPeerHandshakes().GetHandshakes()) != 1 {
		t.Errorf("batches: %d messages", len(msgs))
	}
	if a.activePeers != maxBatch+1 {
		t.Errorf("active peers = %d", a.activePeers)
	}
}

// The address a peer connects from travels with its handshakes only: a new
// address alone is not reported, the next handshake has it, and nothing of
// it is logged or stored.
func TestHandshakeLoopEndpointIP(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "agent.db")
	st, err := store.Open(dbPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	eng, feed, logs := newFakeEngine(), &hsFeed{}, &logBuffer{}
	eng.handshakes = feed.get
	a := newTestAgent(t, agentOpts{eng: eng, st: st, log: newLog(logs)})
	a.setView(testView(), nil)
	setApplied(t, st, map[string]string{uid(1): "default"})
	h := func(n int, ms int64, addr string) engine.Handshake {
		x := engine.Handshake{PeerID: uid(n), UnixMilli: ms, Online: true}
		if addr != "" {
			x.EndpointIP = engine.NewEndpointIP(netip.MustParseAddr(addr))
		}
		return x
	}
	send := a.openSend(16)
	expect := func(want ...string) func() {
		return func() {
			var got []string
			for _, m := range drain(send) {
				for _, x := range m.GetEvent().GetPeerHandshakes().GetHandshakes() {
					got = append(got, x.GetPeerId()[len(x.GetPeerId())-1:]+"="+x.GetEndpointIp())
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("reported %q, want %q", got, want)
			}
		}
	}
	s := &steppedSleep{steps: []step{
		{setup: func() { feed.set(h(1, 1000, "192.0.2.77"), h(2, 1000, ""), h(3, 0, "192.0.2.79")) }, check: expect("1=192.0.2.77", "2=")},
		// Only the address changed.
		{setup: func() { feed.set(h(1, 1000, "2001:db8:77::1"), h(2, 1000, "192.0.2.78")) }, check: expect()},
		{setup: func() { feed.set(h(1, 2000, "2001:db8:77::1"), h(2, 1000, "192.0.2.78")) }, check: expect("1=2001:db8:77::1")},
		// Not sent (no stream): the next round has the address of then.
		{setup: func() {
			a.mu.Lock()
			a.send = nil
			a.mu.Unlock()
			feed.set(h(1, 3000, "192.0.2.80"))
		}},
		{setup: func() { send = a.openSend(16); feed.set(h(1, 3000, "192.0.2.81")) }, check: expect("1=192.0.2.81")},
	}}
	a.sleep = s.sleep
	a.handshakeLoop(context.Background(), nil)
	a.reportDrift(context.Background())

	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(db), uid(1)) {
		t.Fatal("the store file does not hold the applied peer: the check below would prove nothing")
	}
	for name, out := range map[string]string{"log": logs.String(), "store": string(db)} {
		if strings.Contains(out, "192.0.2.") || strings.Contains(out, "2001:db8:77") {
			t.Errorf("the %s holds an address", name)
		}
	}
}

// A full batch with the longest values stays far below the gateway's message
// limit (4 MiB): the address adds at most 41 bytes to an entry.
func TestHandshakeBatchSize(t *testing.T) {
	hs := make([]*agentv1.PeerHandshake, maxBatch)
	for i := range hs {
		hs[i] = &agentv1.PeerHandshake{PeerId: uid(i), LatestHandshake: ts(time.Unix(1<<33, 999999999)), RxBytes: math.MaxUint64,
			TxBytes: math.MaxUint64, CounterEpoch: "1700000000"}
	}
	msg := &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
		Event: &agentv1.Event_PeerHandshakes{PeerHandshakes: &agentv1.PeerHandshakes{Handshakes: hs}}}}}
	before := proto.Size(msg)
	for _, h := range hs {
		h.EndpointIp = engine.NewEndpointIP(netip.MustParseAddr("2001:db8:1111:2222:3333:4444:5555:6666")).Reveal()
	}
	after := proto.Size(msg)
	t.Logf("%d handshakes: %d bytes, %d with addresses", maxBatch, before, after)
	if after-before > 45*maxBatch || after > 4<<20/8 {
		t.Errorf("%d bytes, %d with addresses", before, after)
	}
}

// On a node without revision sync, a public key no peer names is not
// drift: PeerDrift carries peer IDs only (the Core's periodic Reconcile
// removes such a key), nothing is sent and nothing is logged for it.
func TestUnownedKeyIsNotDriftWithoutSync(t *testing.T) {
	st := newStore(t)
	eng := newFakeEngine()
	logs := &logBuffer{}
	a := newTestAgent(t, agentOpts{eng: eng, st: st, log: newLog(logs)})
	if a.proc.sync != nil {
		t.Fatal("a non-awg Agent has revision sync")
	}
	a.setView(testView(), nil)
	setApplied(t, st, map[string]string{uid(1): "default"})
	eng.clients = func() (map[string]*engine.Current, error) {
		return map[string]*engine.Current{uid(1): client(1)}, nil
	}
	foreign := engine.KeyString(key(9))
	eng.owners = func() map[string]string {
		return map[string]string{engine.KeyString(key(1)): engine.Email(uid(1)), foreign: ""}
	}
	if ids, err := a.Drift(context.Background()); err != nil || len(ids) != 0 {
		t.Fatalf("Drift = %v, %v; want none", ids, err)
	}
	ch := a.openSend(8)
	a.reportDrift(context.Background())
	if msgs := drain(ch); len(msgs) != 0 {
		t.Fatalf("sent %v", msgs)
	}
	if out := logs.String(); out != "" {
		t.Fatalf("logged: %s", out)
	}
	if len(reconcileCalls(eng)) != 0 {
		t.Fatal("reconciled")
	}

	// A drifted peer next to it: PeerDrift names the peer only.
	eng.clients = func() (map[string]*engine.Current, error) { return map[string]*engine.Current{}, nil }
	a.reportDrift(context.Background())
	msgs := drain(ch)
	if len(msgs) != 1 || !slices.Equal(msgs[0].GetEvent().GetPeerDrift().GetPeerIds(), []string{uid(1)}) {
		t.Fatalf("sent %v, want PeerDrift for %s", msgs, uid(1))
	}
	if out := logs.String(); strings.Contains(out, "no peer names") || strings.Contains(out, foreign) {
		t.Fatalf("logged: %s", out)
	}
}
