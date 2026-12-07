package agent

import (
	"strings"
	"testing"
	"time"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
)

func failLine(at string, inbound int) engine.DeviceEvent {
	return engine.DeviceEvent{InboundID: inbound, Failed: true, Error: "listen udp4 :51821: bind: address already in use",
		Line: at + " WARNING - amneziawgnet: reconcile failed for inbound 1: listen udp4 :51821: bind: address already in use"}
}

func upLine(at string, inbound int) engine.DeviceEvent {
	return engine.DeviceEvent{InboundID: inbound, Line: at + " INFO - amneziawgnet: started embedded interface awg1 for inbound 1"}
}

// A device whose 3x-ui reconciliation keeps failing takes the node down
// (its only engine) and comes back once 3x-ui starts it.
func TestDeviceDown(t *testing.T) {
	clock := newClock()
	logs := &logBuffer{}
	a := newTestAgent(t, agentOpts{clock: clock, log: newLog(logs),
		cfg: &config.Config{StateDir: t.TempDir(), HandshakeInterval: 15 * time.Second, UsageInterval: time.Hour, DriftInterval: time.Hour}})
	a.setView(testView(), nil)
	status := func() (agentv1.EngineStatus, string) {
		r := a.heartbeatRequest()
		return r.GetEngineStatus(), r.GetEngineMessage()
	}

	// The first read only sets the baseline: an old failure is not news.
	a.observeDevices(map[int]engine.DeviceEvent{1: failLine("2026/12/06 15:00:00", 1)})
	if s, m := status(); s != esOK || m != "" {
		t.Fatalf("after the first read: %v %q", s, m)
	}
	// The same line again: still nothing new.
	clock.Advance(15 * time.Second)
	a.observeDevices(map[int]engine.DeviceEvent{1: failLine("2026/12/06 15:00:00", 1)})
	if s, _ := status(); s != esOK {
		t.Fatalf("an old failure counted: %v", s)
	}
	// A new failure line: the only engine is down.
	clock.Advance(15 * time.Second)
	a.observeDevices(map[int]engine.DeviceEvent{1: failLine("2026/12/06 15:05:10", 1)})
	s, m := status()
	want := "engine default (inbound 1, port 51821): 3x-ui cannot bring up or update its AmneziaWG device: listen udp4 :51821: bind: address already in use"
	if s != esDown || m != want {
		t.Fatalf("status %v %q, want down %q", s, m, want)
	}
	if logs.Count("3x-ui cannot bring up or update an AmneziaWG device") != 1 {
		t.Fatalf("log: %s", logs)
	}
	// It persists: every read sees a newer failure; logged once.
	for i := range 4 {
		clock.Advance(15 * time.Second)
		a.observeDevices(map[int]engine.DeviceEvent{1: failLine("2026/12/06 15:05:2"+string(rune('0'+i)), 1)})
		if s, _ := status(); s != esDown {
			t.Fatalf("round %d: %v", i, s)
		}
	}
	if logs.Count("3x-ui cannot bring up or update an AmneziaWG device") != 1 {
		t.Fatalf("logged more than once: %s", logs)
	}
	// 3x-ui started it: up at once.
	clock.Advance(15 * time.Second)
	a.observeDevices(map[int]engine.DeviceEvent{1: upLine("2026/12/06 15:06:30", 1)})
	if s, m := status(); s != esOK || m != "" {
		t.Fatalf("after the start: %v %q", s, m)
	}
	if logs.Count("AmneziaWG device started again") != 1 {
		t.Fatalf("log: %s", logs)
	}
}

// A failure that is not logged again (the inbound lost its last client, so
// 3x-ui stopped retrying) stops counting after the window.
func TestDeviceDownExpires(t *testing.T) {
	clock := newClock()
	a := newTestAgent(t, agentOpts{clock: clock,
		cfg: &config.Config{StateDir: t.TempDir(), HandshakeInterval: 15 * time.Second, UsageInterval: time.Hour, DriftInterval: time.Hour}})
	a.setView(testView(), nil)
	a.observeDevices(map[int]engine.DeviceEvent{})
	a.observeDevices(map[int]engine.DeviceEvent{1: failLine("2026/12/06 15:00:00", 1)})
	clock.Advance(45 * time.Second) // the window: 15 s + 30 s
	if s := a.heartbeatRequest().GetEngineStatus(); s != esDown {
		t.Fatalf("inside the window: %v", s)
	}
	clock.Advance(time.Second)
	if s := a.heartbeatRequest().GetEngineStatus(); s != esOK {
		t.Fatalf("after the window: %v", s)
	}
	// Lines that left the log buffer are forgotten.
	a.observeDevices(map[int]engine.DeviceEvent{})
	a.mu.Lock()
	n := len(a.devices)
	a.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d devices kept", n)
	}
}

// One of two engines down: the node is degraded (out of scheduling), both
// engines are still reported.
func TestDeviceDownOneOfTwo(t *testing.T) {
	a := newTestAgent(t, agentOpts{})
	a.setView(multiView("default", "alt"), nil) // inbounds 1 and 2
	a.observeDevices(map[int]engine.DeviceEvent{})
	a.observeDevices(map[int]engine.DeviceEvent{2: failLine("2026/12/06 15:00:00", 2), 7: failLine("2026/12/06 15:00:00", 7)})
	r := a.heartbeatRequest()
	if r.GetEngineStatus() != esDegraded || !strings.HasPrefix(r.GetEngineMessage(), "engine alt (inbound 2, port 51822): 3x-ui cannot bring up or update its AmneziaWG device") {
		t.Fatalf("%v %q", r.GetEngineStatus(), r.GetEngineMessage())
	}
	if len(r.GetEngines()) != 2 {
		t.Fatalf("engines %v", r.GetEngines())
	}
}

// The handshake loop feeds the device events.
func TestHandshakeLoopObservesDevices(t *testing.T) {
	eng := newFakeEngine()
	n := 0
	eng.devices = func() map[int]engine.DeviceEvent {
		n++
		return map[int]engine.DeviceEvent{1: failLine("2026/12/06 15:00:0"+string(rune('0'+n)), 1)}
	}
	a := newTestAgent(t, agentOpts{eng: eng})
	a.setView(testView(), nil)
	s := &sleepRecorder{rounds: 2}
	a.sleep = s.sleep
	a.handshakeLoop(t.Context(), nil)
	if st := a.heartbeatRequest().GetEngineStatus(); st != esDown {
		t.Fatalf("%v", st)
	}
}
