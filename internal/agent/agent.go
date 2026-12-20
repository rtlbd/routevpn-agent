// Package agent is the RouteVPN Agent: it keeps the node enrolled and
// healthy at the Core, applies the Core's peer commands to the engine, and
// reports handshakes, usage and drift. Design: docs/architecture.md.
package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/gateway"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
	"github.com/rtlbd/routevpn-agent/internal/store"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

// Capabilities.
const (
	CapPeers   = "peers.v1"
	CapEngines = "engines.v1"
	// CapFleetAddress says the node can serve fleet installations (the
	// Core's ADR-0048 Phase 3): devices keep one address from the fleet
	// range on every fleet node. Advertised only by an awg Agent with
	// revision sync and exactly one engine, called "default", whose IPv4
	// subnet is the whole fleet range (fleetNode).
	CapFleetAddress = "fleet_address.v1"
)

// Options configures an Agent.
type Options struct {
	Config   *config.Config
	Node     *identity.Node
	Identity *identity.Identity
	Roots    *x509.CertPool
	Store    *store.Store
	// Sealing is the Agent's sealing key (the Core's ADR-0035). With it
	// the Agent advertises engine_settings.v1; nil leaves the engines
	// unmanaged.
	Sealing *sealing.Key
	Engine  Engine
	// Local is the direct AmneziaWG engine's restore interface; required
	// with ENGINE_BACKEND=awg (the same value as Engine), nil otherwise.
	Local   LocalEngine
	Sampler *sysinfo.Sampler
	Log     *slog.Logger
	Version string
	// Dial connects to the gateway (tests replace it).
	Dial func() (*gateway.Conn, error)
	Now  func() time.Time
}

// Agent runs the node side of the protocol.
type Agent struct {
	o    Options
	log  *slog.Logger
	now  func() time.Time
	proc *processor
	// sleep waits between loop rounds (tests replace it).
	sleep func(context.Context, time.Duration) bool

	mu           sync.Mutex
	view         *engine.View
	viewErr      error
	viewAt       time.Time
	interval     time.Duration
	renewAfter   time.Time
	clockOffset  time.Duration                // the Core's clock minus this node's
	send         chan *agentv1.ConnectRequest // nil while no stream is open
	activePeers  uint32
	counterEpoch string
	xrayStart    int64 // Unix time Xray last started, as last observed
	xrayUp       bool
	haveView     bool
	stopped      bool // the Core refused the certificate
	lastFatal    string
	// devices is the AmneziaWG device state by inbound (devices.go).
	devices       map[int]*deviceState
	devicesPrimed bool

	// awg is set with ENGINE_BACKEND=awg (local.go); the fields below are
	// used only then.
	awg bool
	// L1/L2: the first refusal (when, on which connection), the current
	// connection's generation, and whether a refusal is persisted.
	suspectAt        time.Time
	suspectGen       uint64
	connGen          uint64
	refusedPersisted bool
	// L4: the highest Core time seen, when (node clock, monotonic), and
	// what was last persisted.
	floor, floorAt time.Time
	savedFloor     time.Time
	savedOffset    time.Duration
	// instances and engineRetry belong to startLocal and the watch loop.
	instances   map[string]string
	engineRetry map[string]*retryState
	// holdUntil is set at a start with a sync cursor: until then, or the
	// first sync contact, nothing is restored or applied from agent.db
	// (local.go restoreHeld). Zero once released.
	holdUntil time.Time
	// awgVersion reads AWG_VERSION_FILE for the heartbeat (awgversion.go).
	awgVersion *awgVersionFile
	// fleet: the configuration makes this a fleet node (fleetNode).
	fleet bool
}

// New returns an Agent.
func New(o Options) *Agent {
	if o.Now == nil {
		o.Now = time.Now
	}
	a := &Agent{o: o, log: o.Log, now: o.Now, sleep: sleep, interval: 15 * time.Second}
	a.proc = newProcessor(o.Engine, o.Store, o.Log, a.coreNow)
	a.proc.flush = a.reportUsageLocked
	if o.Sealing != nil && o.Node != nil {
		a.proc.seal, a.proc.nodeID = o.Sealing, o.Node.NodeID
	}
	a.proc.onEngineChange = func(ctx context.Context) { a.refreshView(ctx) }
	a.proc.clock, a.proc.jitter = o.Now, randomJitter
	if o.Config != nil && o.Config.EngineBackend == config.BackendAWG {
		a.awg, a.proc.awg, a.proc.local = true, true, o.Local
		a.awgVersion = &awgVersionFile{path: o.Config.AWG.VersionFile, log: o.Log}
		a.fleet = fleetNode(o.Config)
		if o.Node != nil && o.Node.NodeID != "" {
			a.proc.sync = newSyncer(o.Store, o.Log, o.Node.NodeID, o.Now)
		}
	}
	return a
}

// Run runs until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	if a.awg {
		// The engines serve their peers again before the Core is reached
		// (local.go).
		if err := a.startLocal(ctx); err != nil {
			return err
		}
	}
	conn, err := a.o.Dial()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	a.refreshView(ctx)

	var wg sync.WaitGroup
	loops := []func(context.Context, *gateway.Conn){
		a.heartbeatLoop, a.streamLoop, a.monitorLoop, a.handshakeLoop, a.usageLoop, a.driftLoop, a.renewLoop, a.housekeeping,
	}
	if a.awg {
		loops = append(loops, a.engineWatchLoop, a.retryLoop)
	}
	if a.proc.sync != nil {
		loops = append(loops, a.syncLoop)
	}
	for _, f := range loops {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f(ctx, conn)
		}()
	}
	<-ctx.Done()
	wg.Wait()
	return nil
}

// backoff grows from 1 s to max with ±20 % jitter.
func backoff(prev, maxD time.Duration) time.Duration {
	next := prev * 2
	if next < time.Second {
		next = time.Second
	}
	if next > maxD {
		next = maxD
	}
	j := time.Duration(float64(next) * (0.8 + 0.4*rand.Float64())) //nolint:gosec // jitter, not security
	return j
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// refreshView inspects the engine and remembers the result.
func (a *Agent) refreshView(ctx context.Context) *engine.View {
	v, err := a.o.Engine.Inspect(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.view, a.viewErr, a.viewAt = v, err, a.now()
	if err != nil {
		a.log.Warn("engine unavailable", slog.String("error", err.Error()))
		return nil
	}
	if v.Fatal != "" && v.Fatal != a.lastFatal {
		a.log.Error("refusing to manage 3x-ui", slog.String("reason", v.Fatal))
	}
	if v.Fatal == "" && a.lastFatal != "" {
		a.log.Info("3x-ui is manageable again")
	}
	a.lastFatal = v.Fatal
	return v
}

func (a *Agent) currentView() (*engine.View, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.view, a.viewErr
}

// resendUsage marks every applied peer's usage as unreported, so the next
// usage round sends it.
func (a *Agent) resendUsage() {
	applied, err := a.o.Store.AllApplied()
	if err == nil {
		ids := make([]string, 0, len(applied))
		for id := range applied {
			ids = append(ids, id)
		}
		err = a.o.Store.UnreportUsage(ids)
	}
	if err != nil {
		a.log.Warn("usage bookkeeping failed", slog.String("error", err.Error()))
	}
}

// coreNow is the Core's time as far as the heartbeats tell.
func (a *Agent) coreNow() time.Time {
	a.mu.Lock()
	off := a.clockOffset
	a.mu.Unlock()
	return a.now().Add(off)
}

// trySend queues an event on the open stream; false when there is none or
// it is full.
func (a *Agent) trySend(ctx context.Context, msg *agentv1.ConnectRequest) bool {
	a.mu.Lock()
	ch := a.send
	a.mu.Unlock()
	if ch == nil {
		return false
	}
	select {
	case ch <- msg:
		return true
	case <-ctx.Done():
		return false
	case <-time.After(5 * time.Second):
		return false
	}
}

// capabilities are fixed: this Agent always honours Peer.engine_id. They
// must not depend on the panel's current state: the Core leaves the peers
// of non-default engines out of a reconciliation for an Agent without
// engines.v1, and the Agent would then remove them. engine_settings.v1
// depends only on the sealing key, which is loaded at start; peersync.v1
// only on ENGINE_BACKEND=awg (never with 3x-ui); fleet_address.v1 only on
// the configuration read at start (fleetNode) and on peersync.v1. None of
// them changes while the process runs (an engine that is down does not
// withdraw one), so the Agent never makes a capability flap; only a
// restart with another configuration or binary changes them.
func (a *Agent) capabilities(*engine.View) []string {
	caps := []string{CapPeers, CapEngines}
	if a.proc.seal != nil {
		caps = append(caps, CapEngineSettings)
	}
	if a.proc.sync != nil {
		caps = append(caps, CapPeerSync)
		if a.fleet {
			caps = append(caps, CapFleetAddress)
		}
	}
	return caps
}

// fleetNode reports whether cfg makes a fleet node (ADR-0048 Phase 3):
// ENGINE_BACKEND=awg, exactly one engine, that engine called "default",
// and its IPv4 subnet exactly the fleet range 10.200.0.0/16
// (config.AWGFleetIPv4), so every fleet address the Core hands out fits
// it. The Core installs fleet peers and the node's probe peer (whose
// address, 10.200.255.254, it never gives a device) on the engine named
// "default"; an engine with another ID would take neither. The engine
// subnets come from the per-engine files (config.LoadAWGEngines, before
// New).
func fleetNode(cfg *config.Config) bool {
	return cfg != nil && cfg.EngineBackend == config.BackendAWG && len(cfg.AWG.Engines) == 1 &&
		cfg.AWG.Engines[0].ID == engine.DefaultID && cfg.AWG.Engines[0].IPv4 == config.AWGFleetIPv4 &&
		// ADR-0048 decision 33: fleet installations are IPv4-only until IPv6
		// is verified on the nodes, and a dual-stack engine needs a /128 on
		// every peer (checkAddresses), so such an engine is not a fleet engine.
		!cfg.AWG.Engines[0].IPv6.IsValid()
}

// needsEngines: one engine called "default" is reported the old way
// (HeartbeatRequest.engine), understood by every Core; anything else
// needs the engines list and its capability.
func needsEngines(v *engine.View) bool {
	if len(v.Engines) == 1 {
		_, ok := v.Engines[engine.DefaultID]
		return !ok
	}
	return len(v.Engines) > 1
}

func engineInfo(e *engine.Info, withID bool) *agentv1.EngineInfo {
	info := &agentv1.EngineInfo{Kind: engine.Kind, ServerPublicKey: e.PublicKey, ListenPort: uint32(e.ListenPort), //nolint:gosec // 1..65535
		Params: e.Params, Ipv4Subnet: e.IPv4.String()}
	if e.HasIPv6() {
		info.Ipv6Subnet = e.IPv6.String()
	}
	if withID {
		info.EngineId = e.ID
	}
	return info
}

func firstLine(s []string) string {
	if len(s) == 0 {
		return ""
	}
	if len(s) == 1 {
		return s[0]
	}
	return fmt.Sprintf("%s (and %d more)", s[0], len(s)-1)
}

// printable replaces control characters (Xray's error is often several log
// lines) and invalid UTF-8 with spaces: the Core refuses a heartbeat whose
// engine_message has either.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
}

// heartbeatRequest builds a heartbeat from the latest view and metrics.
func (a *Agent) heartbeatRequest() *agentv1.HeartbeatRequest {
	v, err := a.currentView()
	req := &agentv1.HeartbeatRequest{AgentVersion: a.o.Version, Capabilities: a.capabilities(v)}
	if a.proc.seal != nil {
		// Required with engine_settings.v1: the Core seals server keys to it.
		req.SealingPublicKey = a.proc.seal.Public()
	}
	var down []string
	if err == nil && v != nil {
		down = a.devicesDown(v)
	}
	name := "3x-ui"
	if a.awg {
		name = "AmneziaWG engine"
	}
	switch {
	case err != nil:
		req.EngineStatus, req.EngineMessage = agentv1.EngineStatus_ENGINE_STATUS_DOWN, name+" unreachable: "+err.Error()
	case v == nil:
		req.EngineStatus, req.EngineMessage = agentv1.EngineStatus_ENGINE_STATUS_DOWN, name+" not read yet"
	case v.Fatal != "":
		req.EngineStatus, req.EngineMessage = agentv1.EngineStatus_ENGINE_STATUS_DOWN, v.Fatal
	case len(v.Engines) == 0:
		req.EngineStatus, req.EngineMessage = agentv1.EngineStatus_ENGINE_STATUS_DOWN, "no usable engine: "+firstLine(v.Problems)
	case len(down) == len(v.Engines):
		req.EngineStatus, req.EngineMessage = agentv1.EngineStatus_ENGINE_STATUS_DOWN, firstLine(down)
	case len(down) > 0:
		// The Core would place new peers on a reported engine whose device
		// cannot take them: the whole node leaves scheduling until it is up.
		req.EngineStatus, req.EngineMessage = agentv1.EngineStatus_ENGINE_STATUS_DEGRADED, firstLine(down)
	case !v.XrayRunning:
		req.EngineStatus, req.EngineMessage = agentv1.EngineStatus_ENGINE_STATUS_DEGRADED, firstLine(v.Problems)
	default:
		// Left-out extra engines are reported in the message only: a
		// degraded status would take the whole node out of scheduling.
		req.EngineStatus, req.EngineMessage = agentv1.EngineStatus_ENGINE_STATUS_OK, firstLine(v.Problems)
	}
	req.EngineMessage = truncate(printable(req.EngineMessage), 200)
	if err == nil && v != nil && v.Fatal == "" && len(v.Engines) > 0 {
		if needsEngines(v) {
			for _, e := range v.EngineList() {
				req.Engines = append(req.Engines, engineInfo(e, true))
			}
		} else {
			req.Engine = engineInfo(v.Engines[engine.DefaultID], false)
		}
	}
	m, merr := a.o.Sampler.Sample(a.now())
	if merr != nil {
		a.log.Debug("host metrics incomplete", slog.String("error", merr.Error()))
	}
	a.mu.Lock()
	active := a.activePeers
	a.mu.Unlock()
	req.Metrics = &agentv1.NodeMetrics{CpuPercent: m.CPUPercent, MemoryUsedBytes: m.MemoryUsedBytes, MemoryTotalBytes: m.MemoryTotalBytes,
		RxBytesPerSecond: m.RxBytesPerSecond, TxBytesPerSecond: m.TxBytesPerSecond, ActivePeers: active, UptimeSeconds: m.UptimeSeconds}
	if req.Metrics.MemoryTotalBytes == 0 {
		// The Core requires a total; never report 0 used of 0.
		req.Metrics.MemoryTotalBytes, req.Metrics.MemoryUsedBytes = 1, 0
	}
	if h := m.Host; h != nil && h.DiskTotalBytes > 0 && h.DiskUsedBytes <= h.DiskTotalBytes && h.SwapUsedBytes <= h.SwapTotalBytes {
		req.Metrics.Host = &agentv1.HostMetrics{Load_1M: h.Load1, Load_5M: h.Load5, Load_15M: h.Load15,
			SwapUsedBytes: h.SwapUsedBytes, SwapTotalBytes: h.SwapTotalBytes, DiskUsedBytes: h.DiskUsedBytes, DiskTotalBytes: h.DiskTotalBytes}
	}
	req.HostInfo = a.hostInfo(v)
	req.Sync = a.syncHeartbeat()
	return req
}

// hostInfo describes the host for the Core's node page: what the sampler
// reads, the panel's versions when the panel was read, and the engine
// backend (always, also while the engine is down) with, for "awg", the
// pinned amneziawg-go release from AWG_VERSION_FILE ("" when unknown).
// Texts are made printable and cut to the Core's limit.
func (a *Agent) hostInfo(v *engine.View) *agentv1.HostInfo {
	i := a.o.Sampler.Info()
	text := func(s string) string { return strings.TrimSpace(truncate(strings.TrimSpace(printable(s)), 200)) }
	h := &agentv1.HostInfo{OsName: text(i.OSName), KernelRelease: text(i.KernelRelease), Architecture: text(i.Architecture),
		CpuModel: text(i.CPUModel), CpuCores: min(i.CPUCores, 4096), EngineBackend: config.BackendXUI}
	if v != nil {
		h.PanelVersion, h.XrayVersion = text(v.PanelVersion), text(v.XrayVersion)
	}
	if a.awg {
		h.EngineBackend, h.AwgVersion = config.BackendAWG, text(a.awgVersion.get())
	}
	return h
}

func (a *Agent) refused(err error) bool {
	if status.Code(err) != codes.Unauthenticated {
		return false
	}
	a.mu.Lock()
	first := !a.stopped
	a.stopped = true
	a.mu.Unlock()
	if first {
		a.log.Error("the Core refused this node's certificate (revoked, expired or unknown): enrol the node again with a new token",
			slog.String("error", err.Error()))
	}
	return true
}

// maxRoundTrip bounds the heartbeat round trip the Agent reports (the
// Core rejects longer ones).
const maxRoundTrip = 60 * time.Second

func (a *Agent) heartbeatLoop(ctx context.Context, conn *gateway.Conn) {
	wait := time.Duration(0)
	// The previous call's round trip, sent with the next heartbeat: the
	// node's latency to the Core. None after a failed call.
	var rtt *durationpb.Duration
	for a.sleep(ctx, wait) {
		req := a.heartbeatRequest()
		req.PreviousRoundTrip = rtt
		start := a.now()
		gen := a.connGeneration()
		resp, err := conn.Heartbeat(ctx, req)
		rtt = nil
		if took := a.now().Sub(start); err == nil && took >= 0 && took <= maxRoundTrip {
			rtt = durationpb.New(took)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if refused, w := a.refusal(ctx, conn, err, gen); refused {
				wait = w
				continue
			}
			a.log.Warn("heartbeat failed", slog.String("error", err.Error()))
			wait = backoff(wait, time.Minute)
			continue
		}
		a.mu.Lock()
		a.stopped = false
		if d := resp.GetHeartbeatInterval().AsDuration(); d >= time.Second && d <= 10*time.Minute {
			a.interval = d
		}
		// The Core answers for the certificate this connection presented;
		// a time before the current certificate was issued belongs to an
		// older one (renewed, not yet presented) and is ignored.
		if t := resp.GetCertificateRenewAfter(); t != nil {
			if leaf := a.o.Identity.Leaf(); leaf == nil || t.AsTime().After(leaf.NotBefore) {
				a.renewAfter = t.AsTime()
			}
		}
		if st := resp.GetServerTime(); st != nil {
			// Command deadlines are the Core's clock; measure the offset
			// so a node whose clock is wrong still applies commands.
			off := st.AsTime().Sub(a.now())
			if d := off - a.clockOffset; (d > 10*time.Second || d < -10*time.Second) && (off > 10*time.Second || off < -10*time.Second) {
				a.log.Warn("the node's clock differs from the Core's; fix NTP", slog.Duration("offset", off.Round(time.Second)))
			}
			a.clockOffset = off
		}
		wait = a.interval
		off := a.clockOffset
		a.mu.Unlock()
		if a.awg {
			a.accepted()
			if st := resp.GetServerTime(); st != nil {
				a.recordCoreTime(st.AsTime(), off)
			}
		}
		if st := resp.GetAdminState(); st != agentv1.AdminState_ADMIN_STATE_ENABLED {
			a.log.Debug("node administrative state", slog.String("state", st.String()))
		}
	}
}

// streamLoop keeps the Connect stream open and processes its commands.
func (a *Agent) streamLoop(ctx context.Context, conn *gateway.Conn) {
	wait := time.Duration(0)
	for a.sleep(ctx, wait) {
		if a.awg && a.refusedNow() {
			// L2: no stream until a heartbeat is accepted again.
			wait = refusedPoll
			continue
		}
		start := a.now()
		gen := a.connGeneration()
		err := a.runStream(ctx, conn)
		if ctx.Err() != nil {
			return
		}
		if refused, w := a.refusal(ctx, conn, err, gen); refused {
			wait = w
			continue
		}
		if a.now().Sub(start) > time.Minute {
			wait = 0 // a stream that lived a while: reconnect at once
		}
		a.log.Info("command stream closed; reconnecting", slog.String("error", errString(err)))
		wait = backoff(wait, time.Minute)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (a *Agent) runStream(ctx context.Context, conn *gateway.Conn) error {
	sctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stream, err := conn.Connect(sctx)
	if err != nil {
		return err
	}
	send := make(chan *agentv1.ConnectRequest, 64)
	cmds := make(chan *agentv1.ConnectResponse, 64)
	if a.proc.sync != nil {
		// The cursor goes first, before any other message (the gateway
		// resumes revision sync from it).
		for _, m := range a.proc.sync.openMessages() {
			send <- m
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // the only sender on the stream
		defer wg.Done()
		for {
			select {
			case <-sctx.Done():
				return
			case m := <-send:
				if err := stream.Send(m); err != nil {
					cancel(err)
					return
				}
			}
		}
	}()
	go func() { // commands in order; peer commands that arrive together are applied together
		defer wg.Done()
		var next *agentv1.ConnectResponse
		for {
			c := next
			if c == nil {
				select {
				case <-sctx.Done():
					return
				case c = <-cmds:
				}
			}
			var batch []*agentv1.ConnectResponse
			batch, next = a.gather(sctx, c, cmds)
			var results []*agentv1.CommandResult
			if len(batch) == 1 {
				results = []*agentv1.CommandResult{a.proc.handle(sctx, batch[0])}
			} else {
				results = a.proc.handleBatch(sctx, batch)
			}
			out := make([]*agentv1.ConnectRequest, 0, len(results))
			for _, res := range results {
				out = append(out, &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Result{Result: res}})
			}
			if a.proc.sync != nil {
				out = append(out, a.proc.sync.afterResult()...)
			}
			for _, m := range out {
				select {
				case send <- m:
				case <-sctx.Done():
					return
				}
			}
		}
	}()
	a.mu.Lock()
	a.send = send
	a.mu.Unlock()
	a.log.Info("command stream open")
	// Usage queued on a previous stream may never have left the node: send
	// every peer's current counters again. The Core counts a repeated
	// reading as a zero delta, so nothing is counted twice.
	a.resendUsage()
	if a.proc.sync != nil {
		// Outcomes queued on an earlier stream may never have left.
		a.resendSync()
	}
	defer func() {
		a.mu.Lock()
		if a.send == send {
			a.send = nil
		}
		a.mu.Unlock()
		cancel(nil)
		wg.Wait()
	}()
	for {
		msg, err := stream.Recv()
		if err != nil {
			if c := context.Cause(sctx); c != nil && !errors.Is(c, context.Canceled) {
				return c
			}
			return err
		}
		select {
		case cmds <- msg:
		case <-sctx.Done():
			return context.Cause(sctx)
		}
	}
}

// gather collects the peer commands (EnsurePeer, RevokePeer) that arrive
// within BATCH_WINDOW of first, to be applied in one 3x-ui change: every
// change of an inbound's clients resets the sessions of all of them. It
// stops early at a command that cannot join (a Reconcile, or a second
// command for a peer already in the batch), which it returns as next, to
// be handled after the batch: commands keep their order.
func (a *Agent) gather(ctx context.Context, first *agentv1.ConnectResponse, cmds <-chan *agentv1.ConnectResponse) (batch []*agentv1.ConnectResponse, next *agentv1.ConnectResponse) {
	batch = []*agentv1.ConnectResponse{first}
	pid, ok := batchable(first)
	window := a.o.Config.BatchWindow
	if ok && window <= 0 && a.awg {
		return a.drain(batch, pid, cmds)
	}
	if !ok || window <= 0 {
		return batch, nil
	}
	peers := map[string]bool{pid: true}
	timer := time.NewTimer(window)
	defer timer.Stop()
	for len(batch) < maxBatchCommands {
		select {
		case <-ctx.Done():
			return batch, nil
		case <-timer.C:
			return batch, nil
		case c := <-cmds:
			pid, ok := batchable(c)
			if !ok || peers[pid] {
				return batch, c
			}
			peers[pid] = true
			batch = append(batch, c)
		}
	}
	return batch, nil
}

// drain is gather without a window (awg, BATCH_WINDOW=0): the peer
// commands already queued join the batch, nothing is waited for.
func (a *Agent) drain(batch []*agentv1.ConnectResponse, pid string, cmds <-chan *agentv1.ConnectResponse) ([]*agentv1.ConnectResponse, *agentv1.ConnectResponse) {
	peers := map[string]bool{pid: true}
	for len(batch) < maxBatchCommands {
		select {
		case c := <-cmds:
			pid, ok := batchable(c)
			if !ok || peers[pid] {
				return batch, c
			}
			peers[pid] = true
			batch = append(batch, c)
		default:
			return batch, nil
		}
	}
	return batch, nil
}

// restartSlack absorbs the rounding of uptimes to whole seconds and the
// time between the panel computing its status and the Agent reading it.
const restartSlack = 5

// observeRestart records v and tells whether the panel's data plane
// restarted since the last view: Xray started later than before or came
// back up. 3x-ui restarts Xray with its service and also to apply client
// and inbound changes (within its 30 s check; verified with v3.10.0 and
// v3.12.0), the Agent's own included, so a restart is also reported after
// changes; the Core's reconciliation is idempotent. Comparing start times,
// not uptimes, also catches a restart while the panel was unreachable for
// longer than Xray's old uptime. (3x-ui's embedded AmneziaWG interfaces
// are no signal: one runs only while its inbound has an enabled client.)
// It returns Xray's start time (Unix seconds). a.mu must be held.
func (a *Agent) observeRestart(v *engine.View) (bool, int64) {
	start := a.now().Unix() - int64(v.XrayUptime) //nolint:gosec // an uptime is far below 2^63
	restarted := a.haveView && ((v.XrayRunning && a.xrayUp && start > a.xrayStart+restartSlack) ||
		(v.XrayRunning && !a.xrayUp))
	if !v.XrayRunning {
		start = a.xrayStart
	}
	a.haveView, a.xrayUp = true, v.XrayRunning
	if v.XrayRunning {
		a.xrayStart = start
	}
	return restarted, start
}

// monitorLoop refreshes the engine view and reports engine restarts.
func (a *Agent) monitorLoop(ctx context.Context, _ *gateway.Conn) {
	for a.sleep(ctx, 30*time.Second) {
		v := a.refreshView(ctx)
		if v == nil || v.Fatal != "" {
			continue
		}
		// An engine changed by hand gets the Core's settings back.
		a.proc.restoreEngines(ctx, v)
		a.mu.Lock()
		restarted, start := a.observeRestart(v)
		if restarted || a.counterEpoch == "" {
			a.counterEpoch = strconv.FormatInt(start, 10)
		}
		epoch := a.counterEpoch
		a.mu.Unlock()
		if restarted {
			a.log.Info("engine restarted; asking the Core to reconcile", slog.Int64("xray_started", start))
			// Peers may be missing after a restart, and a change by hand
			// also makes 3x-ui restart Xray: name what differs first, so it
			// is reported as drift whichever loop sees it.
			a.reportDrift(ctx)
			a.trySend(ctx, &agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Event{Event: &agentv1.Event{
				Event: &agentv1.Event_EngineRestarted{EngineRestarted: &agentv1.EngineRestarted{CounterEpoch: epoch}}}}})
		}
	}
}

// renewLoop renews the certificate at renew_after with a new key.
func (a *Agent) renewLoop(ctx context.Context, conn *gateway.Conn) {
	wait := time.Minute
	for a.sleep(ctx, wait) {
		leaf := a.o.Identity.Leaf()
		if leaf == nil {
			wait = time.Minute
			continue
		}
		a.mu.Lock()
		at := a.renewAfter
		a.mu.Unlock()
		if at.IsZero() {
			at = leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 2 / 3)
		}
		if a.now().Before(at) {
			wait = min(at.Sub(a.now())+time.Second, time.Hour)
			continue
		}
		if err := a.renew(ctx, conn); err != nil {
			a.log.Warn("certificate renewal failed", slog.String("error", err.Error()))
			wait = 10 * time.Minute
			if status.Code(err) == codes.FailedPrecondition {
				wait = time.Hour
			}
			continue
		}
		wait = time.Minute
	}
}

func (a *Agent) renew(ctx context.Context, conn *gateway.Conn) error {
	key, err := identity.NewKey()
	if err != nil {
		return err
	}
	csr, err := identity.CSR(key)
	if err != nil {
		return err
	}
	resp, err := conn.Renew(ctx, csr)
	if err != nil {
		return err
	}
	ic := resp.GetCertificate()
	cert, err := identity.Build(key, ic.GetCertificateDer(), ic.GetChainDer())
	if err != nil {
		return err
	}
	if err := identity.Save(a.o.Config.StateDir, cert); err != nil {
		return fmt.Errorf("saving the renewed certificate: %w", err)
	}
	a.o.Identity.Set(cert)
	a.mu.Lock()
	if t := ic.GetRenewAfter(); t != nil {
		a.renewAfter = t.AsTime()
	}
	a.mu.Unlock()
	a.log.Info("certificate renewed", slog.Time("not_after", cert.Leaf.NotAfter))
	// Present the new certificate from now on (an open TLS connection
	// keeps the old one); the stream reconnects on the new connection.
	a.mu.Lock()
	a.connGen++
	a.mu.Unlock()
	if err := conn.Reconnect(); err != nil {
		a.log.Warn("reconnecting after the renewal failed", slog.String("error", err.Error()))
	}
	return nil
}

// housekeeping prunes old tombstones daily.
func (a *Agent) housekeeping(ctx context.Context, _ *gateway.Conn) {
	for a.sleep(ctx, time.Hour) {
		at := a.now()
		if a.awg {
			at = a.pruneTime() // L4
		}
		if n, err := a.o.Store.PruneTombstones(at); err != nil {
			a.log.Warn("pruning tombstones failed", slog.String("error", err.Error()))
		} else if n > 0 {
			a.log.Info("old tombstones pruned", slog.Int("count", n))
		}
	}
}

func ts(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }
