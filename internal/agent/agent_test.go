package agent

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/store"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

const (
	esOK       = agentv1.EngineStatus_ENGINE_STATUS_OK
	esDegraded = agentv1.EngineStatus_ENGINE_STATUS_DEGRADED
	esDown     = agentv1.EngineStatus_ENGINE_STATUS_DOWN
)

func TestBackoff(t *testing.T) {
	within := func(d, want time.Duration) bool {
		return d >= want*8/10 && d <= want*12/10
	}
	cases := []struct{ prev, want time.Duration }{
		{0, time.Second},
		{100 * time.Millisecond, time.Second},
		{time.Second, 2 * time.Second},
		{20 * time.Second, 40 * time.Second},
		{40 * time.Second, time.Minute},
		{5 * time.Minute, time.Minute},
	}
	for _, c := range cases {
		for range 50 {
			if got := backoff(c.prev, time.Minute); !within(got, c.want) {
				t.Fatalf("backoff(%s) = %s, want %s ±20%%", c.prev, got, c.want)
			}
		}
	}
}

func TestSleep(t *testing.T) {
	if !sleep(context.Background(), time.Millisecond) {
		t.Error("sleep returned false")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleep(ctx, time.Hour) {
		t.Error("sleep on a cancelled context returned true")
	}
}

func TestFirstLine(t *testing.T) {
	for in, want := range map[string]string{"": "", "a": "a", "a|b": "a (and 1 more)", "a|b|c": "a (and 2 more)"} {
		var s []string
		if in != "" {
			s = strings.Split(in, "|")
		}
		if got := firstLine(s); got != want {
			t.Errorf("firstLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func multiView(ids ...string) *engine.View {
	v := testView()
	v.Engines = map[string]*engine.Info{}
	for i, id := range ids {
		v.Engines[id] = engineInfoFor(id, i+1, fmt.Sprintf("10.%d.0.0/24", 8+i))
	}
	return v
}

func TestHeartbeatPolicy(t *testing.T) {
	dual := testView()
	dual.Engines[engine.DefaultID].IPv6 = netip.MustParsePrefix("fd00:8::/64")
	cases := []struct {
		name    string
		view    *engine.View
		err     error
		status  agentv1.EngineStatus
		msg     string
		engine  bool     // the lone default engine, in HeartbeatRequest.engine
		engines []string // HeartbeatRequest.engines
	}{
		{name: "panel unreachable", err: fmt.Errorf("%w: dial tcp: connection refused", engine.ErrUnavailable),
			status: esDown, msg: "3x-ui unreachable: unavailable: dial tcp: connection refused"},
		{name: "fatal", view: func() *engine.View {
			v := multiView("default", "alt")
			v.Fatal = "the 3x-ui panel listens on \"0.0.0.0\""
			return v
		}(), status: esDown, msg: "the 3x-ui panel listens on \"0.0.0.0\""},
		{name: "no engine", view: func() *engine.View {
			v := multiView()
			v.Problems = []string{"no AmneziaWG inbound in 3x-ui", "second"}
			return v
		}(), status: esDown, msg: "no usable engine: no AmneziaWG inbound in 3x-ui (and 1 more)"},
		{name: "xray not running", view: func() *engine.View {
			v := testView()
			v.XrayRunning = false
			v.Problems = []string{"Xray is not running in 3x-ui (stop)"}
			return v
		}(), status: esDegraded, msg: "Xray is not running in 3x-ui (stop)", engine: true},
		{name: "xray not running, several engines", view: func() *engine.View {
			v := multiView("default", "alt")
			v.XrayRunning = false
			return v
		}(), status: esDegraded, engines: []string{"alt", "default"}},
		{name: "ok, lone default engine", view: testView(), status: esOK, engine: true},
		{name: "ok, dual stack default engine", view: dual, status: esOK, engine: true},
		{name: "ok, one engine not called default", view: multiView("alt"), status: esOK, engines: []string{"alt"}},
		{name: "ok, extra engine left out", view: func() *engine.View {
			v := multiView("default", "b-engine")
			v.Problems = []string{`engine "c" (inbound port 51830) is left out: no public key`, "and another"}
			return v
		}(), status: esOK, msg: `engine "c" (inbound port 51830) is left out: no public key (and 1 more)`,
			engines: []string{"b-engine", "default"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newTestAgent(t, agentOpts{})
			a.setView(c.view, c.err)
			req := a.heartbeatRequest()
			if req.GetEngineStatus() != c.status || req.GetEngineMessage() != c.msg {
				t.Errorf("status %v %q, want %v %q", req.GetEngineStatus(), req.GetEngineMessage(), c.status, c.msg)
			}
			if req.GetAgentVersion() != "9.9.9-test" {
				t.Errorf("agent_version = %q", req.GetAgentVersion())
			}
			// Fixed whatever the panel's state (the review's finding: a
			// capability that came and went with the view made the Core
			// drop non-default engines' peers from reconciliations).
			wantCaps := []string{CapPeers, CapEngines}
			if !slices.Equal(req.GetCapabilities(), wantCaps) {
				t.Errorf("capabilities = %v, want %v", req.GetCapabilities(), wantCaps)
			}
			if e := req.GetEngine(); c.engine != (e != nil) {
				t.Fatalf("engine = %v, want set %v", e, c.engine)
			} else if e != nil {
				want := c.view.Engines[engine.DefaultID]
				if e.GetEngineId() != "" || e.GetKind() != engine.Kind || e.GetListenPort() != uint32(want.ListenPort) ||
					string(e.GetServerPublicKey()) != string(want.PublicKey) || e.GetIpv4Subnet() != want.IPv4.String() ||
					e.GetParams()["jc"] != "4" {
					t.Errorf("engine = %v", e)
				}
				if want.HasIPv6() != (e.GetIpv6Subnet() != "") || (want.HasIPv6() && e.GetIpv6Subnet() != want.IPv6.String()) {
					t.Errorf("ipv6_subnet = %q", e.GetIpv6Subnet())
				}
			}
			var ids []string
			for _, e := range req.GetEngines() {
				ids = append(ids, e.GetEngineId())
				if e.GetKind() != engine.Kind || e.GetIpv4Subnet() != c.view.Engines[e.GetEngineId()].IPv4.String() {
					t.Errorf("engines entry = %v", e)
				}
			}
			if !slices.Equal(ids, c.engines) {
				t.Errorf("engines = %v, want %v", ids, c.engines)
			}
			if req.GetMetrics() == nil || req.GetMetrics().GetMemoryTotalBytes() == 0 {
				t.Errorf("metrics = %v", req.GetMetrics())
			}
		})
	}
}

// The Core refuses an engine_message longer than 200 characters or with
// control characters; Xray's error is often several log lines.
func TestHeartbeatMessageAcceptedByCore(t *testing.T) {
	cases := map[string]string{
		"multi-line": "Xray is not running in 3x-ui (error failed to start: main: failed to load config\n> infra/conf: x\r\n\tat line 3)",
		"long":       strings.Repeat("é", 150),
		"invalid":    "bad \xff byte",
	}
	for name, problem := range cases {
		t.Run(name, func(t *testing.T) {
			a := newTestAgent(t, agentOpts{})
			v := testView()
			v.XrayRunning = false
			v.Problems = []string{problem}
			a.setView(v, nil)
			msg := a.heartbeatRequest().GetEngineMessage()
			if len(msg) > 200 || !utf8.ValidString(msg) || strings.IndexFunc(msg, unicode.IsControl) >= 0 {
				t.Errorf("engine_message %q: %d bytes, valid %v", msg, len(msg), utf8.ValidString(msg))
			}
			if msg == "" || !strings.HasPrefix(problem, msg[:3]) {
				t.Errorf("engine_message %q lost the problem", msg)
			}
		})
	}
}

func TestHeartbeatMetrics(t *testing.T) {
	// Nothing readable: the Core still gets a memory total.
	a := newTestAgent(t, agentOpts{})
	a.setView(testView(), nil)
	m := a.heartbeatRequest().GetMetrics()
	if m.GetMemoryTotalBytes() != 1 || m.GetMemoryUsedBytes() != 0 || m.GetHost() != nil {
		t.Errorf("metrics without /proc = %v", m)
	}

	root := t.TempDir()
	files := map[string]string{
		"stat":    "cpu  100 0 100 800 0 0 0 0 0 0\n",
		"meminfo": "MemTotal:        2048 kB\nMemAvailable:    1536 kB\n",
		"net/dev": "Inter-|   Receive\n face |bytes\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n    lo: 5 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\n",
		"uptime":  "3600.50 100.00\n",
		"loadavg": "1.50 0.75 0.25 1/100 42\n",
		"cpuinfo": "processor\t: 0\nmodel name\t: Test\x01 CPU\n\nprocessor\t: 1\n",

		"sys/kernel/osrelease": "6.8.0-88-generic\n",
		"etc/os-release":       "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\n",
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a.o.Sampler = sysinfo.NewAt(root)
	a.activePeers = 7
	m = a.heartbeatRequest().GetMetrics()
	if m.GetMemoryTotalBytes() != 2048*1024 || m.GetMemoryUsedBytes() != 512*1024 || m.GetUptimeSeconds() != 3600 || m.GetActivePeers() != 7 {
		t.Errorf("metrics = %v", m)
	}
	h := m.GetHost()
	if h.GetLoad_1M() != 1.5 || h.GetLoad_5M() != 0.75 || h.GetLoad_15M() != 0.25 || h.GetSwapTotalBytes() != 0 ||
		h.GetDiskTotalBytes() == 0 || h.GetDiskUsedBytes() > h.GetDiskTotalBytes() {
		t.Errorf("host metrics = %v", h)
	}

	v := testView()
	v.PanelVersion, v.XrayVersion = "3.12.0", "  26.1.0\n"
	a.setView(v, nil)
	info := a.heartbeatRequest().GetHostInfo()
	if info.GetOsName() != "Ubuntu 24.04.3 LTS" || info.GetKernelRelease() != "6.8.0-88-generic" || info.GetArchitecture() == "" ||
		info.GetCpuCores() != 2 || info.GetPanelVersion() != "3.12.0" || info.GetXrayVersion() != "26.1.0" {
		t.Errorf("host info = %v", info)
	}
	if model := info.GetCpuModel(); !strings.HasPrefix(model, "Test") || !strings.HasSuffix(model, "CPU") || strings.ContainsRune(model, 1) {
		t.Errorf("cpu model %q is not made printable", model)
	}

	// A long text is cut to the Core's limit.
	v.PanelVersion = strings.Repeat("9", 300)
	a.setView(v, nil)
	if n := len(a.heartbeatRequest().GetHostInfo().GetPanelVersion()); n == 0 || n > 200 {
		t.Errorf("panel version of %d bytes", n)
	}
}

func TestObserveRestart(t *testing.T) {
	type obs struct {
		at      int64 // seconds after t0
		running bool
		uptime  uint64
		want    bool
	}
	cases := []struct {
		name  string
		steps []obs
	}{
		{"first view running", []obs{{0, true, 100, false}}},
		{"first view down", []obs{{0, false, 0, false}}},
		{"steady", []obs{{0, true, 100, false}, {30, true, 130, false}, {60, true, 160, false}}},
		{"clock jitter of a second or two", []obs{{0, true, 100, false}, {30, true, 128, false}, {60, true, 162, false},
			{90, true, 188, false}, {120, true, 219, false}}},
		{"start later by the slack", []obs{{0, true, 100, false}, {30, true, 125, false}}},
		{"start later by more than the slack", []obs{{0, true, 100, false}, {30, true, 124, true}}},
		{"restart", []obs{{0, true, 100, false}, {30, true, 10, true}, {60, true, 40, false}}},
		{"restart while the panel was unreachable longer than the old uptime",
			[]obs{{0, true, 100, false}, {300, true, 200, true}}},
		{"panel unreachable for a while, no restart", []obs{{0, true, 100, false}, {300, true, 400, false}}},
		{"xray stops and comes back", []obs{{0, true, 100, false}, {30, false, 0, false}, {60, false, 0, false},
			{90, true, 5, true}, {120, true, 35, false}}},
		{"xray down at first, then up", []obs{{0, false, 0, false}, {30, true, 3, true}}},
		{"xray reported down once", []obs{{0, true, 100, false}, {30, false, 0, false}, {60, true, 160, true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clock := newClock()
			a := newTestAgent(t, agentOpts{clock: clock})
			var lastStart int64
			for i, s := range c.steps {
				clock.Set(t0.Add(time.Duration(s.at) * time.Second))
				a.mu.Lock()
				got, start := a.observeRestart(&engine.View{XrayRunning: s.running, XrayUptime: s.uptime})
				a.mu.Unlock()
				if got != s.want {
					t.Errorf("step %d (%+v): restarted = %v, want %v", i, s, got, s.want)
				}
				wantStart := lastStart
				if s.running {
					wantStart = t0.Unix() + s.at - int64(s.uptime)
				}
				if start != wantStart {
					t.Errorf("step %d: start = %d, want %d", i, start, wantStart)
				}
				lastStart = start
			}
		})
	}
}

// monitorLoop advances the clock 30 s per round.
type tickingSleep struct {
	sleepRecorder
	clock *fakeClock
}

func (s *tickingSleep) sleep(ctx context.Context, d time.Duration) bool {
	s.clock.Advance(d)
	return s.sleepRecorder.sleep(ctx, d)
}

func TestMonitorLoop(t *testing.T) {
	clock := newClock()
	eng := newFakeEngine()
	views := []func() (*engine.View, error){
		func() (*engine.View, error) { v := testView(); v.XrayUptime = 100; return v, nil },
		func() (*engine.View, error) { return nil, fmt.Errorf("%w: down", engine.ErrUnavailable) },
		func() (*engine.View, error) { v := testView(); v.Fatal = "bad"; return v, nil },
		func() (*engine.View, error) { v := testView(); v.XrayUptime = 5; return v, nil },
		func() (*engine.View, error) { v := testView(); v.XrayUptime = 35; return v, nil },
	}
	n := 0
	eng.inspect = func() (*engine.View, error) {
		f := views[n]
		n++
		return f()
	}
	logs := &logBuffer{}
	a := newTestAgent(t, agentOpts{eng: eng, clock: clock, log: newLog(logs)})
	send := a.openSend(16)
	s := &tickingSleep{sleepRecorder: sleepRecorder{rounds: len(views)}, clock: clock}
	a.sleep = s.sleep
	a.monitorLoop(context.Background(), nil)

	for _, w := range s.Waits() {
		if w != 30*time.Second {
			t.Errorf("wait %s, want 30s", w)
		}
	}
	start1 := t0.Add(30*time.Second).Unix() - 100
	start4 := t0.Add(120*time.Second).Unix() - 5
	msgs := drain(send)
	if len(msgs) != 1 {
		t.Fatalf("events = %v, want one EngineRestarted", msgs)
	}
	if got := msgs[0].GetEvent().GetEngineRestarted().GetCounterEpoch(); got != strconv.FormatInt(start4, 10) {
		t.Errorf("counter_epoch = %q, want %d (first epoch was %d)", got, start4, start1)
	}
	if a.counterEpoch != strconv.FormatInt(start4, 10) {
		t.Errorf("counterEpoch = %q", a.counterEpoch)
	}
	if logs.Count("refusing to manage 3x-ui") != 1 || logs.Count("3x-ui is manageable again") != 1 || logs.Count("engine unavailable") != 1 {
		t.Errorf("logs:\n%s", logs)
	}
}

// A restart is checked for drift first: a client deleted by hand makes
// 3x-ui restart Xray, and the Core should hear which peer differs.
func TestMonitorLoopReportsDriftOnRestart(t *testing.T) {
	clock := newClock()
	st := newStore(t)
	eng := newFakeEngine()
	uptimes := []uint64{100, 5}
	n := 0
	eng.inspect = func() (*engine.View, error) {
		v := testView()
		v.XrayUptime = uptimes[n]
		n++
		return v, nil
	}
	eng.clients = func() (map[string]*engine.Current, error) { return map[string]*engine.Current{uid(2): client(1)}, nil }
	logs := &logBuffer{}
	a := newTestAgent(t, agentOpts{eng: eng, st: st, clock: clock, log: newLog(logs)})
	setApplied(t, st, map[string]string{uid(1): engine.DefaultID, uid(2): engine.DefaultID})
	send := a.openSend(8)
	s := &tickingSleep{sleepRecorder: sleepRecorder{rounds: len(uptimes)}, clock: clock}
	a.sleep = s.sleep
	a.monitorLoop(context.Background(), nil)

	msgs := drain(send)
	if len(msgs) != 2 {
		t.Fatalf("events = %v, want PeerDrift then EngineRestarted", msgs)
	}
	if ids := msgs[0].GetEvent().GetPeerDrift().GetPeerIds(); !slices.Equal(ids, []string{uid(1)}) {
		t.Errorf("first event = %v, want PeerDrift for %s", msgs[0], uid(1))
	}
	if msgs[1].GetEvent().GetEngineRestarted() == nil {
		t.Errorf("second event = %v, want EngineRestarted", msgs[1])
	}
	want := "xray_started=" + strconv.FormatInt(t0.Add(60*time.Second).Unix()-5, 10)
	if logs.Count("engine restarted") != 1 || logs.Count(want) != 1 || logs.Count("peers drifted") != 1 {
		t.Errorf("logs (want %s):\n%s", want, logs)
	}

	// No restart: the monitor does not check for drift.
	uptimes, n = []uint64{65}, 0 // the clock is at +120 s: Xray still started at +55 s
	s = &tickingSleep{sleepRecorder: sleepRecorder{rounds: 1}, clock: clock}
	a.sleep = s.sleep
	a.monitorLoop(context.Background(), nil)
	if msgs := drain(send); len(msgs) != 0 {
		t.Errorf("events without a restart: %v", msgs)
	}
}

func TestMonitorLoopFirstEpoch(t *testing.T) {
	clock := newClock()
	a := newTestAgent(t, agentOpts{clock: clock})
	send := a.openSend(4)
	s := &tickingSleep{sleepRecorder: sleepRecorder{rounds: 1}, clock: clock}
	a.sleep = s.sleep
	a.monitorLoop(context.Background(), nil)
	if want := strconv.FormatInt(t0.Add(30*time.Second).Unix()-100, 10); a.counterEpoch != want {
		t.Errorf("counterEpoch = %q, want %q", a.counterEpoch, want)
	}
	if msgs := drain(send); len(msgs) != 0 {
		t.Errorf("first view reported as a restart: %v", msgs)
	}
}

func TestRefreshViewLogsFatalOnce(t *testing.T) {
	logs := &logBuffer{}
	eng := newFakeEngine()
	a := newTestAgent(t, agentOpts{eng: eng, log: newLog(logs)})
	fatal := func() (*engine.View, error) { v := testView(); v.Fatal = "LDAP auto-delete"; return v, nil }
	eng.setInspect(fatal)
	for range 3 {
		if v := a.refreshView(context.Background()); v == nil || v.Fatal == "" {
			t.Fatal("view not returned")
		}
	}
	eng.setInspect(func() (*engine.View, error) { return testView(), nil })
	a.refreshView(context.Background())
	if logs.Count("refusing to manage 3x-ui") != 1 || logs.Count("manageable again") != 1 {
		t.Errorf("logs:\n%s", logs)
	}
	v, err := a.currentView()
	if err != nil || v == nil || v.Fatal != "" {
		t.Errorf("currentView = %v, %v", v, err)
	}
}

func TestRefused(t *testing.T) {
	logs := &logBuffer{}
	a := newTestAgent(t, agentOpts{log: newLog(logs)})
	if a.refused(nil) || a.refused(status.Error(codes.Unavailable, "x")) || a.refused(errors.New("plain")) ||
		a.refused(status.Error(codes.PermissionDenied, "x")) {
		t.Error("refused() true for an error other than UNAUTHENTICATED")
	}
	for range 3 {
		if !a.refused(status.Error(codes.Unauthenticated, "client certificate not accepted")) {
			t.Fatal("refused() false for UNAUTHENTICATED")
		}
	}
	if n := logs.Count("the Core refused this node's certificate"); n != 1 {
		t.Errorf("logged %d times, want once", n)
	}
}

func TestTrySend(t *testing.T) {
	a := newTestAgent(t, agentOpts{})
	msg := &agentv1.ConnectRequest{}
	if a.trySend(context.Background(), msg) {
		t.Error("trySend without a stream returned true")
	}
	ch := a.openSend(1)
	if !a.trySend(context.Background(), msg) || <-ch != msg {
		t.Error("message not queued")
	}
	a.trySend(context.Background(), msg) // fills the queue
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if a.trySend(ctx, msg) {
		t.Error("trySend on a full queue with a cancelled context returned true")
	}
}

func TestHeartbeatLoop(t *testing.T) {
	logs := &logBuffer{}
	a := newTestAgent(t, agentOpts{log: newLog(logs)})
	a.setView(testView(), nil)
	renewAt := t0.Add(48 * time.Hour)
	ok := func(interval time.Duration) func() (*agentv1.HeartbeatResponse, error) {
		return func() (*agentv1.HeartbeatResponse, error) {
			return &agentv1.HeartbeatResponse{HeartbeatInterval: durationpb.New(interval), CertificateRenewAfter: timestamppb.New(renewAt),
				AdminState: agentv1.AdminState_ADMIN_STATE_MAINTENANCE}, nil
		}
	}
	fail := func(c codes.Code) func() (*agentv1.HeartbeatResponse, error) {
		return func() (*agentv1.HeartbeatResponse, error) { return nil, status.Error(c, "no") }
	}
	steps := []struct {
		resp func() (*agentv1.HeartbeatResponse, error)
		wait time.Duration // 0: a backoff of about 1 s
	}{
		{fail(codes.Unavailable), 0},
		{fail(codes.Unauthenticated), 5 * time.Minute},
		{fail(codes.Unauthenticated), 5 * time.Minute},
		{ok(30 * time.Second), 30 * time.Second},
		{ok(500 * time.Millisecond), 30 * time.Second}, // out of bounds: ignored
		{ok(11 * time.Minute), 30 * time.Second},       // out of bounds: ignored
		{ok(20 * time.Second), 20 * time.Second},
		{fail(codes.Unauthenticated), 5 * time.Minute},
	}
	i := 0
	fc := &fakeClient{heartbeat: func(*agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
		r := steps[i].resp
		i++
		return r()
	}}
	s := &sleepRecorder{rounds: len(steps)}
	a.sleep = s.sleep
	a.heartbeatLoop(context.Background(), fakeConn(fc))

	waits := s.Waits()
	if len(waits) != len(steps)+1 || waits[0] != 0 {
		t.Fatalf("waits = %v", waits)
	}
	for j, st := range steps {
		w := waits[j+1]
		if st.wait == 0 {
			if w < 800*time.Millisecond || w > 1200*time.Millisecond {
				t.Errorf("after step %d: wait %s, want a backoff of about 1 s", j, w)
			}
		} else if w != st.wait {
			t.Errorf("after step %d: wait %s, want %s", j, w, st.wait)
		}
	}
	// Logged once per refusal episode: a successful heartbeat ends one.
	if n := logs.Count("the Core refused this node's certificate"); n != 2 {
		t.Errorf("refusal logged %d times, want 2:\n%s", n, logs)
	}
	if !a.renewAfter.Equal(renewAt) || !a.stopped {
		t.Errorf("renewAfter %v stopped %v", a.renewAfter, a.stopped)
	}
	if len(fc.hbReqs) != len(steps) || fc.hbReqs[0].GetAgentVersion() != "9.9.9-test" {
		t.Errorf("heartbeats sent: %d", len(fc.hbReqs))
	}
}

// The Agent reports how long its previous heartbeat call took (the node's
// latency to the Core): none on the first call, after a failed one, or when
// the call took longer than the Core accepts.
func TestHeartbeatReportsRoundTrip(t *testing.T) {
	clock := newClock()
	a := newTestAgent(t, agentOpts{clock: clock})
	a.setView(testView(), nil)
	ok := &agentv1.HeartbeatResponse{HeartbeatInterval: durationpb.New(15 * time.Second)}
	steps := []struct {
		took time.Duration
		fail bool
	}{
		{took: 85 * time.Millisecond},
		{took: 120 * time.Millisecond},
		{took: 3 * time.Second, fail: true},
		{took: 90 * time.Millisecond},
		{took: maxRoundTrip + time.Second},
		{took: 40 * time.Millisecond},
		{took: time.Millisecond},
	}
	i := 0
	fc := &fakeClient{heartbeat: func(*agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
		st := steps[i]
		i++
		clock.Advance(st.took)
		if st.fail {
			return nil, status.Error(codes.Unavailable, "no")
		}
		return ok, nil
	}}
	s := &sleepRecorder{rounds: len(steps)}
	a.sleep = s.sleep
	a.heartbeatLoop(context.Background(), fakeConn(fc))

	var got []string
	for _, r := range fc.hbReqs {
		if rt := r.GetPreviousRoundTrip(); rt == nil {
			got = append(got, "-")
		} else {
			got = append(got, rt.AsDuration().String())
		}
	}
	if want := "- 85ms 120ms - 90ms - 40ms"; strings.Join(got, " ") != want {
		t.Fatalf("reported round trips %q, want %q", strings.Join(got, " "), want)
	}
}

func TestHeartbeatLoopStopsWithContext(t *testing.T) {
	a := newTestAgent(t, agentOpts{})
	a.setView(testView(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	fc := &fakeClient{heartbeat: func(*agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
		cancel()
		return nil, status.Error(codes.Canceled, "context canceled")
	}}
	s := &sleepRecorder{rounds: 100}
	a.sleep = s.sleep
	a.heartbeatLoop(ctx, fakeConn(fc))
	if n := len(s.Waits()); n != 1 {
		t.Errorf("loop went on after cancellation: %d waits", n)
	}
}

func TestStreamLoopBackoff(t *testing.T) {
	logs := &logBuffer{}
	clock := newClock()
	a := newTestAgent(t, agentOpts{clock: clock, log: newLog(logs)})
	type step struct {
		code     codes.Code
		lived    time.Duration
		wantWait func(prev time.Duration) (lo, hi time.Duration)
	}
	backoffOf := func(prev time.Duration) (time.Duration, time.Duration) {
		n := min(max(prev*2, time.Second), time.Minute)
		return n * 8 / 10, n * 12 / 10
	}
	exactly := func(d time.Duration) func(time.Duration) (time.Duration, time.Duration) {
		return func(time.Duration) (time.Duration, time.Duration) { return d, d }
	}
	fromZero := func(time.Duration) (time.Duration, time.Duration) { return backoffOf(0) }
	steps := []step{
		{codes.Unavailable, 0, backoffOf},
		{codes.Unavailable, 0, backoffOf},
		{codes.Unavailable, 0, backoffOf},
		{codes.Unauthenticated, 0, exactly(5 * time.Minute)},
		{codes.Unavailable, 0, backoffOf}, // from 5 min: capped at 1 min
		{codes.Aborted, 2 * time.Minute, fromZero},
	}
	i := 0
	fc := &fakeClient{connect: func() (agentv1.AgentService_ConnectClient, error) {
		st := steps[i]
		i++
		clock.Advance(st.lived)
		return nil, status.Error(st.code, "stream failed")
	}}
	s := &sleepRecorder{rounds: len(steps)}
	a.sleep = s.sleep
	a.streamLoop(context.Background(), fakeConn(fc))
	waits := s.Waits()
	if len(waits) != len(steps)+1 || waits[0] != 0 {
		t.Fatalf("waits = %v", waits)
	}
	for j, st := range steps {
		lo, hi := st.wantWait(waits[j])
		if w := waits[j+1]; w < lo || w > hi {
			t.Errorf("after step %d (%v): wait %s, want %s..%s", j, st.code, w, lo, hi)
		}
	}
	if logs.Count("the Core refused") != 1 || logs.Count("command stream closed; reconnecting") != len(steps)-1 {
		t.Errorf("logs:\n%s", logs)
	}
}

func TestRenewLoop(t *testing.T) {
	ca := newCA(t)
	now := time.Now().Truncate(time.Second)
	newFixture := func(t *testing.T, notBefore, notAfter time.Time) (*Agent, *identity.Identity, *fakeClock, string) {
		clock := newClock()
		clock.Set(now)
		dir := t.TempDir()
		id := &identity.Identity{}
		id.Set(ca.identityCert(t, "node-1", notBefore, notAfter))
		a := newTestAgent(t, agentOpts{clock: clock, id: id})
		a.o.Config.StateDir = dir
		return a, id, clock, dir
	}
	issue := func(renewAfter time.Time) func([]byte) (*agentv1.RenewCertificateResponse, error) {
		return func(csr []byte) (*agentv1.RenewCertificateResponse, error) {
			der, err := ca.fromCSR(csr, "node-1", now.Add(-time.Minute), now.Add(30*24*time.Hour))
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			return &agentv1.RenewCertificateResponse{Certificate: &agentv1.IssuedCertificate{CertificateDer: der,
				ChainDer: [][]byte{ca.cert.Raw}, RenewAfter: timestamppb.New(renewAfter)}}, nil
		}
	}

	t.Run("no certificate", func(t *testing.T) {
		a := newTestAgent(t, agentOpts{})
		s := &sleepRecorder{rounds: 2}
		a.sleep = s.sleep
		a.renewLoop(context.Background(), fakeConn(&fakeClient{}))
		if w := s.Waits(); !slices.Equal(w, []time.Duration{time.Minute, time.Minute, time.Minute}) {
			t.Errorf("waits = %v", w)
		}
	})

	t.Run("waits for renew_after", func(t *testing.T) {
		a, _, _, _ := newFixture(t, now.Add(-24*time.Hour), now.Add(29*24*time.Hour))
		calls := 0
		fc := &fakeClient{renew: func([]byte) (*agentv1.RenewCertificateResponse, error) { calls++; return nil, errors.New("no") }}
		s := &sleepRecorder{rounds: 3}
		a.sleep = func(ctx context.Context, d time.Duration) bool {
			ok := s.sleep(ctx, d)
			switch len(s.Waits()) {
			case 1:
				a.renewAfter = now.Add(10 * time.Minute)
			case 2:
				a.renewAfter = now.Add(5 * time.Hour)
			case 3:
				a.renewAfter = time.Time{} // default: 2/3 of the lifetime, 19 days away
			}
			return ok
		}
		a.renewLoop(context.Background(), fakeConn(fc))
		want := []time.Duration{time.Minute, 10*time.Minute + time.Second, time.Hour, time.Hour}
		if w := s.Waits(); !slices.Equal(w, want) {
			t.Errorf("waits = %v, want %v", w, want)
		}
		if calls != 0 {
			t.Error("renewed early")
		}
	})

	t.Run("renews at 2/3 of the lifetime by default", func(t *testing.T) {
		a, id, _, dir := newFixture(t, now.Add(-20*24*time.Hour), now.Add(10*24*time.Hour))
		old := serialOf(id.Certificate())
		renewAt := now.Add(20 * 24 * time.Hour)
		fc := &fakeClient{renew: issue(renewAt)}
		s := &sleepRecorder{rounds: 1}
		a.sleep = s.sleep
		a.renewLoop(context.Background(), fakeConn(fc))
		cur := id.Certificate()
		if serialOf(cur) == old {
			t.Fatal("identity not replaced")
		}
		if !a.renewAfter.Equal(renewAt) {
			t.Errorf("renewAfter = %v, want %v", a.renewAfter, renewAt)
		}
		saved, err := identity.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		if serialOf(saved) != serialOf(cur) || !saved.PrivateKey.(*ecdsa.PrivateKey).Equal(cur.PrivateKey) {
			t.Error("the saved identity is not the new one")
		}
		if w := s.Waits(); !slices.Equal(w, []time.Duration{time.Minute, time.Minute}) {
			t.Errorf("waits = %v", w)
		}
	})

	failures := []struct {
		name  string
		renew func([]byte) (*agentv1.RenewCertificateResponse, error)
		dir   string
		wait  time.Duration
	}{
		{"unavailable", func([]byte) (*agentv1.RenewCertificateResponse, error) {
			return nil, status.Error(codes.Unavailable, "down")
		}, "", 10 * time.Minute},
		{"too early", func([]byte) (*agentv1.RenewCertificateResponse, error) {
			return nil, status.Error(codes.FailedPrecondition, "renewal too early")
		}, "", time.Hour},
		{"certificate for another key", func([]byte) (*agentv1.RenewCertificateResponse, error) {
			other := ca.identityCert(t, "node-1", now, now.Add(time.Hour))
			return &agentv1.RenewCertificateResponse{Certificate: &agentv1.IssuedCertificate{CertificateDer: other.Certificate[0]}}, nil
		}, "", 10 * time.Minute},
		{"cannot save", issue(now.Add(time.Hour)), "/nonexistent/state", 10 * time.Minute},
	}
	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			a, id, _, _ := newFixture(t, now.Add(-24*time.Hour), now.Add(24*time.Hour))
			if f.dir != "" {
				a.o.Config.StateDir = f.dir
			}
			before := id.Certificate()
			a.renewAfter = now.Add(-time.Second)
			s := &sleepRecorder{rounds: 1}
			a.sleep = s.sleep
			a.renewLoop(context.Background(), fakeConn(&fakeClient{renew: f.renew}))
			if w := s.Waits(); len(w) != 2 || w[1] != f.wait {
				t.Errorf("waits = %v, want then %s", w, f.wait)
			}
			if id.Certificate() != before {
				t.Error("identity replaced although the renewal failed")
			}
		})
	}
}

func TestHousekeeping(t *testing.T) {
	st := newStore(t)
	if err := st.Revoke(peerA, 1, t0.Add(-store.TombstoneRetention-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.Revoke(peerB, 1, t0); err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	a := newTestAgent(t, agentOpts{st: st, log: newLog(logs)})
	s := &sleepRecorder{rounds: 2}
	a.sleep = s.sleep
	a.housekeeping(context.Background(), nil)
	tombs, err := st.Tombstones()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tombs[peerA]; ok || len(tombs) != 1 {
		t.Errorf("tombstones = %v", tombs)
	}
	if logs.Count("old tombstones pruned") != 1 || s.Waits()[0] != time.Hour {
		t.Errorf("waits %v logs:\n%s", s.Waits(), logs)
	}
}
