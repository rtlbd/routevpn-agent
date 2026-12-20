package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
	"github.com/rtlbd/routevpn-agent/internal/store"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

// Peer IDs used throughout (canonical UUIDs).
const (
	peerA = "00000000-0000-4000-8000-00000000000a"
	peerB = "00000000-0000-4000-8000-00000000000b"
	peerC = "00000000-0000-4000-8000-00000000000c"
	peerD = "00000000-0000-4000-8000-00000000000d"
	peerE = "00000000-0000-4000-8000-00000000000e"
	peerF = "00000000-0000-4000-8000-00000000000f"
)

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

// logBuffer is a goroutine-safe log sink.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logBuffer) Count(sub string) int { return strings.Count(l.String(), sub) }

func newLog(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func newStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "agent.db"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func engineInfoFor(id string, inbound int, subnet string) *engine.Info {
	return &engine.Info{ID: id, InboundID: inbound, Tag: "inbound-" + id, ListenPort: 51820 + inbound, PublicKey: key(0x55),
		IPv4: netip.MustParsePrefix(subnet), Params: map[string]string{"jc": "4"}}
}

// testView is a healthy panel with the default engine (inbound 1).
func testView() *engine.View {
	return &engine.View{
		Engines:     map[string]*engine.Info{engine.DefaultID: engineInfoFor(engine.DefaultID, 1, "10.8.0.0/24")},
		XrayRunning: true, XrayUptime: 100,
	}
}

func pbPeer(id string, gen uint64, engineID string) *agentv1.Peer {
	return &agentv1.Peer{PeerId: id, PublicKey: key(byte(gen) + 1), AllowedIps: []string{"10.8.0.10/32"}, Generation: gen, EngineId: engineID}
}

func ensureCmd(cmdID string, p *agentv1.Peer) *agentv1.ConnectResponse {
	return &agentv1.ConnectResponse{CommandId: cmdID, Command: &agentv1.ConnectResponse_EnsurePeer{EnsurePeer: &agentv1.EnsurePeer{Peer: p}}}
}

func revokeCmd(cmdID, peerID string, gen uint64) *agentv1.ConnectResponse {
	return &agentv1.ConnectResponse{CommandId: cmdID, Command: &agentv1.ConnectResponse_RevokePeer{RevokePeer: &agentv1.RevokePeer{PeerId: peerID, Generation: gen}}}
}

func reconcileCmd(cmdID string, desired ...*agentv1.Peer) *agentv1.ConnectResponse {
	return &agentv1.ConnectResponse{CommandId: cmdID, Command: &agentv1.ConnectResponse_Reconcile{Reconcile: &agentv1.Reconcile{Desired: desired, SnapshotId: "snap-1"}}}
}

// fakeEngine implements Engine. Unset functions succeed with nothing to do.
type fakeEngine struct {
	mu         sync.Mutex
	inspect    func() (*engine.View, error)
	ensure     func(engine.Peer) (bool, error)
	remove     func(string) (bool, error)
	reconcile  func([]engine.Peer) (*engine.Outcome, error)
	apply      func([]engine.Peer, []string) (*engine.Outcome, error)
	clients    func() (map[string]*engine.Current, error)
	owners     func() map[string]string // Clients' key owners; unset, none
	handshakes func() ([]engine.Handshake, error)
	devices    func() map[int]engine.DeviceEvent
	setEngine  func(e *engine.Info, private []byte, params map[string]string) error
	privateKey func(e *engine.Info) ([]byte, error)

	// running overrides an inspected engine's key and parameters after a
	// successful SetEngine, as the panel would report them.
	running  map[string]runningEngine
	setCalls []setEngineCall

	inspects   int
	ensured    []engine.Peer
	removed    []string
	reconciled [][]engine.Peer
	applies    []applyCall
}

type runningEngine struct {
	public []byte
	params map[string]string
}

// setEngineCall is one SetEngine call of the fake engine.
type setEngineCall struct {
	engine  string
	private []byte
	params  map[string]string
}

// applyCall is one Apply call of the fake engine.
type applyCall struct {
	ensure []engine.Peer
	remove []string
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{inspect: func() (*engine.View, error) { return testView(), nil }}
}

func (f *fakeEngine) setInspect(fn func() (*engine.View, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inspect = fn
}

func (f *fakeEngine) Inspect(context.Context) (*engine.View, error) {
	f.mu.Lock()
	f.inspects++
	fn := f.inspect
	running := maps.Clone(f.running)
	f.mu.Unlock()
	v, err := fn()
	if v != nil {
		for id, r := range running {
			if e := v.Engines[id]; e != nil {
				c := *e
				c.PublicKey, c.Params = r.public, maps.Clone(r.params)
				v.Engines[id] = &c
			}
		}
	}
	return v, err
}

// SetEngine records the call; unset, it succeeds and the engine then
// runs the settings.
func (f *fakeEngine) SetEngine(_ context.Context, e *engine.Info, private []byte, params map[string]string) error {
	f.mu.Lock()
	f.setCalls = append(f.setCalls, setEngineCall{engine: e.ID, private: append([]byte(nil), private...), params: maps.Clone(params)})
	fn := f.setEngine
	f.mu.Unlock()
	if fn != nil {
		if err := fn(e, private, params); err != nil {
			return err
		}
	}
	public, err := engine.PublicKey(private)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running == nil {
		f.running = map[string]runningEngine{}
	}
	f.running[e.ID] = runningEngine{public: public, params: maps.Clone(params)}
	return nil
}

func (f *fakeEngine) PrivateKey(_ context.Context, e *engine.Info) ([]byte, error) {
	f.mu.Lock()
	fn := f.privateKey
	f.mu.Unlock()
	if fn == nil {
		return nil, fmt.Errorf("%w: no private key in the fake", engine.ErrPrecondition)
	}
	return fn(e)
}

func (f *fakeEngine) setEngineCalls() []setEngineCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]setEngineCall(nil), f.setCalls...)
}

func (f *fakeEngine) Ensure(_ context.Context, _ *engine.View, p engine.Peer) (bool, error) {
	f.mu.Lock()
	f.ensured = append(f.ensured, p)
	fn := f.ensure
	f.mu.Unlock()
	if fn == nil {
		return false, nil
	}
	return fn(p)
}

func (f *fakeEngine) Remove(_ context.Context, id string) (bool, error) {
	f.mu.Lock()
	f.removed = append(f.removed, id)
	fn := f.remove
	f.mu.Unlock()
	if fn == nil {
		return true, nil
	}
	return fn(id)
}

func (f *fakeEngine) Reconcile(_ context.Context, _ *engine.View, desired []engine.Peer) (*engine.Outcome, error) {
	f.mu.Lock()
	f.reconciled = append(f.reconciled, desired)
	fn := f.reconcile
	f.mu.Unlock()
	if fn == nil {
		out := &engine.Outcome{Applied: map[string]uint64{}, Failed: map[string]error{}}
		for _, p := range desired {
			out.Applied[p.ID] = p.Generation
		}
		return out, nil
	}
	return fn(desired)
}

// Apply records the call; unset, it applies every peer and removes every
// listed one.
func (f *fakeEngine) Apply(_ context.Context, _ *engine.View, ensure []engine.Peer, remove []string) (*engine.Outcome, error) {
	f.mu.Lock()
	f.applies = append(f.applies, applyCall{ensure: append([]engine.Peer(nil), ensure...), remove: append([]string(nil), remove...)})
	fn := f.apply
	f.mu.Unlock()
	if fn != nil {
		return fn(ensure, remove)
	}
	out := &engine.Outcome{Applied: map[string]uint64{}, Failed: map[string]error{}, RemovedIDs: append([]string(nil), remove...), Removed: len(remove)}
	for _, p := range ensure {
		out.Applied[p.ID] = p.Generation
		out.Recreated = append(out.Recreated, p.ID)
		out.Created++
	}
	return out, nil
}

func (f *fakeEngine) Clients(context.Context) (map[string]*engine.Current, map[string]string, error) {
	f.mu.Lock()
	fn, ofn := f.clients, f.owners
	f.mu.Unlock()
	owners := map[string]string{}
	if ofn != nil {
		owners = ofn()
	}
	if fn == nil {
		return map[string]*engine.Current{}, owners, nil
	}
	m, err := fn()
	return m, owners, err
}

func (f *fakeEngine) Handshakes(context.Context, *engine.View) ([]engine.Handshake, map[int]engine.DeviceEvent, error) {
	f.mu.Lock()
	fn, dfn := f.handshakes, f.devices
	f.mu.Unlock()
	var devices map[int]engine.DeviceEvent
	if dfn != nil {
		devices = dfn()
	}
	if fn == nil {
		return nil, devices, nil
	}
	hs, err := fn()
	return hs, devices, err
}

func (f *fakeEngine) ensureCalls() []engine.Peer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]engine.Peer(nil), f.ensured...)
}

func (f *fakeEngine) removeCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.removed...)
}

func (f *fakeEngine) inspectCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inspects
}

// sleepRecorder replaces Agent.sleep: it records each wait and lets the
// loop run rounds rounds, then ends it. It never really sleeps.
type sleepRecorder struct {
	mu     sync.Mutex
	rounds int
	waits  []time.Duration
}

func (s *sleepRecorder) sleep(ctx context.Context, d time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waits = append(s.waits, d)
	if ctx.Err() != nil || len(s.waits) > s.rounds {
		return false
	}
	return true
}

func (s *sleepRecorder) Waits() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.waits...)
}

// fastSleep sleeps for real, but at most 5 ms, and records each wait.
type fastSleep struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (s *fastSleep) sleep(ctx context.Context, d time.Duration) bool {
	s.mu.Lock()
	s.waits = append(s.waits, d)
	s.mu.Unlock()
	return sleep(ctx, min(d, 5*time.Millisecond))
}

func (s *fastSleep) Waits() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.waits...)
}

type agentOpts struct {
	eng     Engine
	st      *store.Store
	clock   *fakeClock
	log     *slog.Logger
	cfg     *config.Config
	id      *identity.Identity
	sealing *sealing.Key
}

// newTestAgent builds an Agent with fakes; a.send is left nil.
func newTestAgent(t *testing.T, o agentOpts) *Agent {
	t.Helper()
	if o.eng == nil {
		o.eng = newFakeEngine()
	}
	if o.st == nil {
		o.st = newStore(t)
	}
	if o.clock == nil {
		o.clock = newClock()
	}
	if o.log == nil {
		o.log = discardLog()
	}
	if o.cfg == nil {
		o.cfg = &config.Config{StateDir: t.TempDir(), HandshakeInterval: time.Hour, UsageInterval: time.Hour, DriftInterval: time.Hour}
	}
	if o.id == nil {
		o.id = &identity.Identity{}
	}
	return New(Options{Config: o.cfg, Node: &identity.Node{NodeID: "node-1"}, Identity: o.id, Store: o.st, Engine: o.eng, Sealing: o.sealing,
		Sampler: sysinfo.NewAt(t.TempDir()), Log: o.log, Version: "9.9.9-test", Now: o.clock.Now})
}

// setView sets the Agent's current engine view.
func (a *Agent) setView(v *engine.View, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.view, a.viewErr = v, err
}

// openSend gives the Agent a stream queue the test reads.
func (a *Agent) openSend(n int) chan *agentv1.ConnectRequest {
	ch := make(chan *agentv1.ConnectRequest, n)
	a.mu.Lock()
	a.send = ch
	a.mu.Unlock()
	return ch
}

func drain(ch chan *agentv1.ConnectRequest) []*agentv1.ConnectRequest {
	var out []*agentv1.ConnectRequest
	for {
		select {
		case m := <-ch:
			out = append(out, m)
		default:
			return out
		}
	}
}

// reset forgets the recorded calls.
func (f *fakeEngine) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inspects, f.ensured, f.removed, f.reconciled, f.applies = 0, nil, nil, nil, nil
}
