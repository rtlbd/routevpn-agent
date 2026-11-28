package agent

import (
	"fmt"
	"testing"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/store"
)

// A malformed command is permanently invalid even while the panel is down
// or refused: the Core must not retry it forever.
func TestMalformedCommandInvalidWhateverThePanel(t *testing.T) {
	cmds := map[string]*agentv1.ConnectResponse{
		"ensure generation 0": ensureCmd("c1", pbPeer(peerA, 0, "")),
		"ensure without peer": ensureCmd("c1", nil),
		"revoke bad id":       revokeCmd("c1", "not-a-uuid", 1),
		"revoke generation 0": revokeCmd("c1", peerA, 0),
	}
	panels := map[string]func() (*engine.View, error){
		"down": func() (*engine.View, error) { return nil, fmt.Errorf("%w: connection refused", engine.ErrUnavailable) },
		"fatal": func() (*engine.View, error) {
			v := testView()
			v.Fatal = "the 3x-ui panel listens on all interfaces"
			return v, nil
		},
		"no view": func() (*engine.View, error) { return nil, nil },
	}
	for cname, cmd := range cmds {
		for pname, inspect := range panels {
			t.Run(cname+"/"+pname, func(t *testing.T) {
				f := newProc(t)
				f.eng.inspect = inspect
				wantStatus(t, f.handle(cmd), stInvalid)
			})
		}
	}
	// A well-formed command still waits for the panel.
	f := newProc(t)
	f.eng.inspect = func() (*engine.View, error) { return nil, nil }
	wantStatus(t, f.handle(ensureCmd("c2", pbPeer(peerA, 1, ""))), stUnavail)
}

func TestHeartbeatBeforeTheFirstView(t *testing.T) {
	a := newTestAgent(t, agentOpts{})
	a.mu.Lock()
	a.view, a.viewErr = nil, nil
	a.mu.Unlock()
	req := a.heartbeatRequest()
	if req.GetEngineStatus() != agentv1.EngineStatus_ENGINE_STATUS_DOWN {
		t.Fatalf("status = %v, want DOWN", req.GetEngineStatus())
	}
}

// Usage queued on a stream that broke is sent again on the next stream.
func TestResendUsageAfterReconnect(t *testing.T) {
	st := newStore(t)
	a := newTestAgent(t, agentOpts{st: st})
	if err := st.SetApplied(peerA, store.Applied{Generation: 1, Engine: engine.DefaultID}); err != nil {
		t.Fatal(err)
	}
	reading := map[string][2]uint64{peerA: {100, 2000}}
	first, err := st.ObserveUsage(reading)
	if err != nil || len(first) != 1 {
		t.Fatalf("first observation: %v %v", first, err)
	}
	if again, _ := st.ObserveUsage(reading); len(again) != 0 {
		t.Fatalf("an unchanged reading was reported twice: %v", again)
	}
	a.resendUsage()
	again, err := st.ObserveUsage(reading)
	if err != nil || len(again) != 1 {
		t.Fatalf("after a reconnect the reading must be sent again: %v %v", again, err)
	}
	if again[0].Rx != 100 || again[0].Tx != 2000 || again[0].Epoch != first[0].Epoch || again[0].Seq <= first[0].Seq {
		t.Fatalf("resent sample %+v, first %+v: same epoch and counters, a higher sequence", again[0], first[0])
	}
}
