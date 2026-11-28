package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/gateway"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/store"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

type gwFixture struct {
	ca  *testCA
	gw  *fakeGateway
	id  *identity.Identity
	eng *fakeEngine
	a   *Agent
	log *logBuffer
}

// newGWFixture is an enrolled Agent (real clock) and a fake gateway.
func newGWFixture(t *testing.T) *gwFixture {
	t.Helper()
	f := &gwFixture{ca: newCA(t), eng: newFakeEngine(), log: &logBuffer{}, id: &identity.Identity{}}
	f.gw = startGateway(t, f.ca)
	f.id.Set(f.ca.identityCert(t, "node-1", time.Now().Add(-time.Hour), time.Now().Add(72*time.Hour)))
	st := newStore(t)
	cfg := &config.Config{CoreAddr: f.gw.addr, CoreServerName: gatewayName, StateDir: t.TempDir(),
		HandshakeInterval: time.Hour, UsageInterval: time.Hour, DriftInterval: time.Hour}
	f.a = New(Options{Config: cfg, Node: &identity.Node{NodeID: "node-1"}, Identity: f.id, Roots: f.ca.pool, Store: st,
		Engine: f.eng, Sampler: sysinfo.NewAt(t.TempDir()), Log: newLog(f.log), Version: "9.9.9-test",
		Dial: func() (*gateway.Conn, error) {
			return gateway.Dial(cfg.CoreAddr, identity.TLSConfig(f.ca.pool, cfg.CoreServerName, f.id))
		}})
	f.a.refreshView(context.Background()) // as Run does before its loops
	return f
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitFor)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRunAgainstGateway(t *testing.T) {
	f := newGWFixture(t)
	f.eng.ensure = func(engine.Peer) (bool, error) { return true, nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.a.Run(ctx) }()

	// The heartbeat arrives over TLS 1.3 with the node's certificate.
	waitUntil(t, "a heartbeat", func() bool { return len(f.gw.Heartbeats()) > 0 })
	hb := f.gw.Heartbeats()[0]
	if hb.version != tls.VersionTLS13 || hb.serial != serialOf(f.id.Certificate()) {
		t.Errorf("heartbeat over TLS %x with certificate %s", hb.version, hb.serial)
	}
	if hb.req.GetEngineStatus() != esOK || hb.req.GetEngine() == nil || hb.req.GetAgentVersion() != "9.9.9-test" {
		t.Errorf("heartbeat = %v", hb.req)
	}

	// The stream opens; commands are applied in order and answered.
	s := f.gw.nextSession(t)
	if s.serial != serialOf(f.id.Certificate()) {
		t.Errorf("stream certificate %s", s.serial)
	}
	deadline := timestamppb.New(time.Now().Add(20 * time.Second))
	cmds := []*agentv1.ConnectResponse{
		ensureCmd("cmd-1", pbPeer(peerA, 1, "")),
		ensureCmd("cmd-2", pbPeer(peerA, 2, "")),
		revokeCmd("cmd-3", peerA, 2),
		ensureCmd("cmd-4", pbPeer(peerA, 2, "")),
	}
	for _, c := range cmds {
		c.Deadline = deadline
		s.send <- c
	}
	wantGen := []uint64{1, 2, 0, 0}
	for i, c := range cmds {
		r := s.nextResult(t)
		if r.GetCommandId() != c.GetCommandId() || r.GetStatus() != stOK {
			t.Fatalf("result %d = %v", i, r)
		}
		if ep := r.GetEnsurePeer(); ep != nil && ep.GetAppliedGeneration() != wantGen[i] {
			t.Errorf("result %d applied_generation %d, want %d", i, ep.GetAppliedGeneration(), wantGen[i])
		}
	}
	if r := s.nextResultOrNil(); r != nil {
		t.Errorf("unexpected result %v", r)
	}
	if calls := f.eng.ensureCalls(); len(calls) != 2 || calls[0].Generation != 1 || calls[1].Generation != 2 {
		t.Errorf("Ensure calls = %+v", calls)
	}
	if rm := f.eng.removeCalls(); len(rm) != 1 || rm[0] != peerA {
		t.Errorf("Remove calls = %v", rm)
	}

	// A replay of a command ID is answered from the cache.
	s.send <- ensureCmd("cmd-1", pbPeer(peerA, 9, ""))
	if r := s.nextResult(t); r.GetCommandId() != "cmd-1" || r.GetEnsurePeer().GetAppliedGeneration() != 1 {
		t.Errorf("replayed result = %v", r)
	}
	if n := len(f.eng.ensureCalls()); n != 2 {
		t.Errorf("Ensure calls after the replay = %d", n)
	}

	// An expired command is not applied.
	late := ensureCmd("cmd-5", pbPeer(peerB, 1, ""))
	late.Deadline = timestamppb.New(time.Now().Add(-time.Second))
	s.send <- late
	if r := s.nextResult(t); r.GetStatus() != stUnavail {
		t.Errorf("expired command: %v", r)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(waitFor):
		t.Fatal("Run did not return after cancellation")
	}
}

func (s *gwSession) nextResultOrNil() *agentv1.CommandResult {
	for {
		select {
		case m := <-s.recv:
			if r := m.GetResult(); r != nil {
				return r
			}
		case <-time.After(50 * time.Millisecond):
			return nil
		}
	}
}

func TestRunDialFailure(t *testing.T) {
	a := newTestAgent(t, agentOpts{})
	want := errors.New("no route")
	a.o.Dial = func() (*gateway.Conn, error) { return nil, want }
	if err := a.Run(context.Background()); !errors.Is(err, want) {
		t.Errorf("Run = %v", err)
	}
}

func TestStreamReconnectsAfterServerClose(t *testing.T) {
	f := newGWFixture(t)
	conn := f.gw.dial(t, f.id)
	s := &fastSleep{}
	f.a.sleep = s.sleep
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		f.a.streamLoop(ctx, conn)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	s1 := f.gw.nextSession(t)
	s1.send <- ensureCmd("c1", pbPeer(peerA, 1, ""))
	if r := s1.nextResult(t); r.GetStatus() != stOK {
		t.Fatalf("first stream: %v", r)
	}
	s1.end <- errors.New("gateway shutting down") // the server closes the stream

	s2 := f.gw.nextSession(t)
	s2.send <- ensureCmd("c2", pbPeer(peerA, 2, ""))
	if r := s2.nextResult(t); r.GetCommandId() != "c2" || r.GetEnsurePeer().GetAppliedGeneration() != 2 {
		t.Fatalf("second stream: %v", r)
	}
	// Events now go to the new stream.
	waitUntil(t, "an event on the new stream", func() bool {
		return f.a.trySend(ctx, &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
			Event: &agentv1.Event_PeerDrift{PeerDrift: &agentv1.PeerDrift{PeerIds: []string{peerB}}}}}})
	})
	if ev := s2.next(t).GetEvent().GetPeerDrift(); ev == nil || ev.GetPeerIds()[0] != peerB {
		t.Errorf("event = %v", ev)
	}
	waits := s.Waits()
	if len(waits) < 2 || waits[0] != 0 || waits[1] < 800*time.Millisecond || waits[1] > 1200*time.Millisecond {
		t.Errorf("waits = %v, want 0 then a backoff of about 1 s", waits)
	}
	if f.log.Count("command stream closed; reconnecting") < 1 {
		t.Errorf("logs:\n%s", f.log)
	}
}

func TestRenewalUsedForNextConnection(t *testing.T) {
	f := newGWFixture(t)
	old := serialOf(f.id.Certificate())
	conn1 := f.gw.dial(t, f.id)
	if _, err := conn1.Heartbeat(context.Background(), f.a.heartbeatRequest()); err != nil {
		t.Fatal(err)
	}

	f.a.renewAfter = time.Now().Add(-time.Second)
	s := &sleepRecorder{rounds: 1}
	f.a.sleep = s.sleep
	f.a.renewLoop(context.Background(), conn1)

	cur := f.id.Certificate()
	if serialOf(cur) == old {
		t.Fatalf("identity not renewed:\n%s", f.log)
	}
	f.gw.mu.Lock()
	renewals := append([]string(nil), f.gw.renewals...)
	f.gw.mu.Unlock()
	if len(renewals) != 1 || renewals[0] != old {
		t.Errorf("renewals authenticated with %v, want [%s]", renewals, old)
	}
	if !f.a.renewAfter.Equal(f.gw.renewAfter) {
		t.Errorf("renewAfter = %v, want %v", f.a.renewAfter, f.gw.renewAfter)
	}
	saved, err := identity.Load(f.a.o.Config.StateDir)
	if err != nil || serialOf(saved) != serialOf(cur) {
		t.Fatalf("saved identity: %v", err)
	}

	// The same connection presents the new certificate at once: the Agent
	// reconnected (an open TLS connection keeps the old one, and the Core
	// answers heartbeats for the presented certificate).
	if _, err := conn1.Heartbeat(context.Background(), f.a.heartbeatRequest()); err != nil {
		t.Fatal(err)
	}
	if hbs := f.gw.Heartbeats(); hbs[len(hbs)-1].serial != serialOf(cur) {
		t.Errorf("after the renewal the connection still presented %s, want %s", hbs[len(hbs)-1].serial, serialOf(cur))
	}

	// The next connection presents the new certificate.
	conn2, err := f.a.o.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn2.Close() }()
	if _, err := conn2.Heartbeat(context.Background(), f.a.heartbeatRequest()); err != nil {
		t.Fatal(err)
	}
	hbs := f.gw.Heartbeats()
	if got := hbs[len(hbs)-1].serial; got != serialOf(cur) {
		t.Errorf("next connection presented %s, want the renewed %s", got, serialOf(cur))
	}
}

func TestRefusedCertificate(t *testing.T) {
	f := newGWFixture(t)
	f.gw.revoke(serialOf(f.id.Certificate()))
	conn := f.gw.dial(t, f.id)

	s := &sleepRecorder{rounds: 3}
	f.a.sleep = s.sleep
	f.a.heartbeatLoop(context.Background(), conn)
	if w := s.Waits(); len(w) != 4 || w[0] != 0 || w[1] != 5*time.Minute || w[2] != 5*time.Minute || w[3] != 5*time.Minute {
		t.Errorf("heartbeat waits = %v", w)
	}

	s = &sleepRecorder{rounds: 2}
	f.a.sleep = s.sleep
	f.a.streamLoop(context.Background(), conn)
	if w := s.Waits(); len(w) != 3 || w[1] != 5*time.Minute || w[2] != 5*time.Minute {
		t.Errorf("stream waits = %v", w)
	}
	if n := f.log.Count("the Core refused this node's certificate"); n != 1 {
		t.Errorf("refusal logged %d times, want once:\n%s", n, f.log)
	}
	if len(f.gw.Heartbeats()) != 0 {
		t.Error("a refused heartbeat reached the handler")
	}
}

// Usage queued on a stream that broke is sent again on the next one: each
// new stream marks every applied peer's reading unreported.
func TestNewStreamResendsUsage(t *testing.T) {
	f := newGWFixture(t)
	st := f.a.o.Store
	if err := st.SetApplied(peerA, store.Applied{Generation: 1, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	reading := map[string][2]uint64{peerA: {10, 20}}
	if s, err := st.ObserveUsage(reading); err != nil || len(s) != 1 {
		t.Fatalf("%v %v", s, err)
	}
	conn := f.gw.dial(t, f.id)
	f.a.sleep = (&fastSleep{}).sleep
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		f.a.streamLoop(ctx, conn)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	f.gw.nextSession(t)
	waitUntil(t, "the reading to be due again", func() bool {
		s, err := st.ObserveUsage(reading)
		return err == nil && len(s) == 1
	})
}
