package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// The heartbeat's renew_after describes the certificate the connection
// presented. After a renewal the connection may still present the old one;
// its (past) renew_after must not trigger another renewal.
func TestHeartbeatIgnoresTheOldCertificatesRenewAfter(t *testing.T) {
	ca := newCA(t)
	id := &identity.Identity{}
	id.Set(ca.identityCert(t, "node-1", t0, t0.Add(30*24*time.Hour))) // the renewed certificate
	a := newTestAgent(t, agentOpts{id: id})
	a.setView(testView(), nil)
	old := t0.Add(-time.Hour) // the previous certificate's renew_after: before t0
	fresh := t0.Add(20 * 24 * time.Hour)
	for _, c := range []struct {
		renewAfter time.Time
		want       time.Time
	}{{old, time.Time{}}, {fresh, fresh}, {old, fresh}} {
		fc := &fakeClient{heartbeat: func(*agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
			return &agentv1.HeartbeatResponse{HeartbeatInterval: durationpb.New(30 * time.Second),
				CertificateRenewAfter: timestamppb.New(c.renewAfter)}, nil
		}}
		a.sleep = (&sleepRecorder{rounds: 1}).sleep
		a.heartbeatLoop(context.Background(), fakeConn(fc))
		a.mu.Lock()
		got := a.renewAfter
		a.mu.Unlock()
		if !got.Equal(c.want) {
			t.Fatalf("renew_after %v: stored %v, want %v", c.renewAfter, got, c.want)
		}
	}
}

// Command deadlines are the Core's clock: a node whose clock is ahead must
// still apply commands once a heartbeat told it the offset.
func TestCommandDeadlineUsesTheCoresClock(t *testing.T) {
	clock := newClock()
	logs := &logBuffer{}
	a := newTestAgent(t, agentOpts{clock: clock, log: newLog(logs)})
	a.setView(testView(), nil)
	clock.Set(t0.Add(time.Hour)) // the node's clock is an hour ahead
	coreTime := t0
	fc := &fakeClient{heartbeat: func(*agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
		return &agentv1.HeartbeatResponse{HeartbeatInterval: durationpb.New(30 * time.Second), ServerTime: timestamppb.New(coreTime)}, nil
	}}
	a.sleep = (&sleepRecorder{rounds: 1}).sleep
	a.heartbeatLoop(context.Background(), fakeConn(fc))
	if logs.Count("clock differs") != 1 {
		t.Errorf("no clock warning: %s", logs.String())
	}
	cmd := ensureCmd("c1", pbPeer(peerA, 1, ""))
	cmd.Deadline = timestamppb.New(coreTime.Add(20 * time.Second))
	if res := a.proc.handle(context.Background(), cmd); res.GetStatus() != agentv1.CommandStatus_COMMAND_STATUS_OK {
		t.Fatalf("status %v (%s): the deadline was compared with the node's wrong clock", res.GetStatus(), res.GetMessage())
	}
}

// Usage is reported before a client is removed or may be re-created, and a
// usage round never interleaves with a command.
func TestUsageFlushedBeforeChangesAndSerialised(t *testing.T) {
	st := newStore(t)
	eng := newFakeEngine()
	a := newTestAgent(t, agentOpts{st: st, eng: eng})
	a.setView(testView(), nil)
	send := a.openSend(16)
	if err := st.SetApplied(peerA, store.Applied{Generation: 1, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	eng.mu.Lock()
	eng.clients = func() (map[string]*engine.Current, error) {
		return map[string]*engine.Current{peerA: {Rx: 700, Tx: 9000}}, nil
	}
	eng.mu.Unlock()

	for name, cmd := range map[string]*agentv1.ConnectResponse{
		"revoke":    revokeCmd("r1", peerA, 2),
		"reconcile": reconcileCmd("k1"),
		"ensure":    ensureCmd("e1", pbPeer(peerA, 3, "")),
	} {
		_ = st.UnreportUsage([]string{peerA})
		_ = st.SetApplied(peerA, store.Applied{Generation: 1, Engine: engine.DefaultID})
		a.proc.handle(context.Background(), cmd)
		select {
		case m := <-send:
			s := m.GetEvent().GetPeerUsage().GetSamples()
			if len(s) != 1 || s[0].GetPeerId() != peerA || s[0].GetTxBytes() != 9000 {
				t.Errorf("%s: flushed %v", name, s)
			}
		default:
			t.Errorf("%s: no usage reported before the change", name)
		}
	}

	// A command waits while a usage round holds the lock.
	a.proc.mu.Lock()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		a.proc.handle(context.Background(), ensureCmd("e2", pbPeer(peerB, 1, "")))
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("a command ran during a usage round")
	case <-time.After(50 * time.Millisecond):
	}
	a.proc.mu.Unlock()
	wg.Wait()
}
