package awg

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// MaxPeers is the most peers one engine holds ("too many peers",
// device/constants.go:40, device/peer.go:75-78).
const MaxPeers = 1 << 16

// Defaults and bounds of Options.
const (
	DefaultBatchSize = 256
	MaxBatchSize     = 1000
	DefaultTimeout   = 30 * time.Second
	DefaultStateTTL  = 2 * time.Second
	maxBatchBytes    = 1 << 20
	maxEngines       = 16
	// onlineWindow: a peer is online while its last handshake is younger
	// (WireGuard rejects a session after 180 s without one).
	onlineWindow = 180 * time.Second
)

// InterfacePattern is the form of an engine interface name.
var InterfacePattern = regexp.MustCompile(`^rvawg[0-9]{1,2}$`)

// EngineConfig is one configured engine.
type EngineConfig struct {
	ID         string // engine ID (config.EngineIDPattern)
	Interface  string // rvawgN
	InboundID  int    // synthetic, stable 1..16 in AWG_ENGINES order
	ListenPort int
	IPv4, IPv6 netip.Prefix // IPv6 zero value when absent
}

// Directory maps peer IDs to the desired peer (from the Agent's store); UAPI
// has no names.
type Directory interface {
	Peer(peerID string) (engine.Peer, bool, error)
	Peers() (map[string]engine.Peer, error)
}

// Options configure New.
type Options struct {
	Engines   []EngineConfig
	SocketDir string
	EngineUID uint32 // resolved routevpn-awg uid; SO_PEERCRED must equal it, never 0
	UAPIGID   uint32
	BatchSize int           // default 256, 1..1000
	Timeout   time.Duration // per operation, default 30s
	StateTTL  time.Duration // get cache, default 2s
	Directory Directory
	Log       *slog.Logger
	Now       func() time.Time
}

// Engine drives the configured amneziawg-go engines over UAPI. It
// implements the Agent's engine interface (internal/agent/commands.go) and
// is safe for concurrent use; changes are serialised.
type Engine struct {
	o    Options
	cfgs []*EngineConfig
	byID map[string]*EngineConfig
	sys  sysOps
	proc string // procfs root for the host check

	wmu sync.Mutex // serialises changes (Apply, Remove, SetEngine, Wipe)

	mu     sync.Mutex
	cache  map[string]cachedState  // engine ID -> last get
	seen   map[string]seenInstance // engine ID -> current instance and when first seen
	usable []string                // engines usable at the last Inspect, in order
	looked bool                    // Inspect ran at least once
	// learned is the key each peer ID last held on an engine while the
	// Directory named it: when the Core gives a peer a new key, the old one
	// is removed with it (key rotation; the Directory already holds the new
	// key then). It is a hint: lost on restart, rebuilt by reads.
	learned map[string]learnedKey
}

type cachedState struct {
	st   *devState
	inst instance
	at   time.Time
}

type seenInstance struct {
	inst instance
	at   time.Time
}

type learnedKey struct {
	engine string
	key    [32]byte
}

// New checks the options and returns the engine adapter. Nothing is
// contacted.
func New(o Options) (*Engine, error) {
	return newEngine(o, newSys(), "/proc")
}

func newEngine(o Options, sys sysOps, proc string) (*Engine, error) {
	if len(o.Engines) == 0 || len(o.Engines) > maxEngines {
		return nil, invalid("between 1 and %d AmneziaWG engines must be configured, got %d", maxEngines, len(o.Engines))
	}
	if o.EngineUID == 0 {
		return nil, invalid("the engine user must not be root")
	}
	if o.UAPIGID == 0 {
		return nil, invalid("the UAPI group must not be root's group")
	}
	if o.SocketDir == "" || !filepath.IsAbs(o.SocketDir) {
		return nil, invalid("the socket directory must be an absolute path")
	}
	switch {
	case o.BatchSize == 0:
		o.BatchSize = DefaultBatchSize
	case o.BatchSize < 1 || o.BatchSize > MaxBatchSize:
		return nil, invalid("the batch size must be 1..%d, got %d", MaxBatchSize, o.BatchSize)
	}
	switch {
	case o.Timeout == 0:
		o.Timeout = DefaultTimeout
	case o.Timeout < 0:
		return nil, invalid("the UAPI timeout must be positive")
	}
	switch {
	case o.StateTTL == 0:
		o.StateTTL = DefaultStateTTL
	case o.StateTTL < 0:
		return nil, invalid("the state cache TTL must not be negative")
	}
	if o.Directory == nil {
		return nil, invalid("a peer directory is required")
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	e := &Engine{o: o, byID: map[string]*EngineConfig{}, sys: sys, proc: proc,
		cache: map[string]cachedState{}, seen: map[string]seenInstance{}, learned: map[string]learnedKey{}}
	ifaces, inbounds, ports := map[string]bool{}, map[int]bool{}, map[int]bool{}
	for i := range o.Engines {
		ec := o.Engines[i]
		switch {
		case ec.ID == "" || len(ec.ID) > 64:
			return nil, invalid("engine %d has no valid ID", i+1)
		case e.byID[ec.ID] != nil:
			return nil, invalid("engine %q is configured twice", ec.ID)
		case !InterfacePattern.MatchString(ec.Interface) || ifaces[ec.Interface]:
			return nil, invalid("engine %q: interface %q is not a unique rvawgN name", ec.ID, ec.Interface)
		case ec.InboundID < 1 || ec.InboundID > maxEngines || inbounds[ec.InboundID]:
			return nil, invalid("engine %q: inbound ID %d is not unique in 1..%d", ec.ID, ec.InboundID, maxEngines)
		case ec.ListenPort < 1 || ec.ListenPort > 65535 || ports[ec.ListenPort]:
			return nil, invalid("engine %q: listen port %d is not a unique port", ec.ID, ec.ListenPort)
		case !ec.IPv4.IsValid() || !ec.IPv4.Addr().Is4() || ec.IPv4.Masked() != ec.IPv4 || ec.IPv4.Bits() > 30:
			return nil, invalid("engine %q: IPv4 subnet %s is not an IPv4 network of at most /30", ec.ID, ec.IPv4)
		case ec.IPv6.IsValid() && (!ec.IPv6.Addr().Is6() || ec.IPv6.Addr().Is4In6() || ec.IPv6.Masked() != ec.IPv6 || ec.IPv6.Bits() > 120):
			return nil, invalid("engine %q: IPv6 subnet %s is not an IPv6 network of at most /120", ec.ID, ec.IPv6)
		}
		ifaces[ec.Interface], inbounds[ec.InboundID], ports[ec.ListenPort] = true, true, true
		e.cfgs = append(e.cfgs, &ec)
		e.byID[ec.ID] = &ec
	}
	return e, nil
}

func (e *Engine) config(id string) (*EngineConfig, error) {
	if ec := e.byID[id]; ec != nil {
		return ec, nil
	}
	return nil, precondition("engine %q is not configured on this node", id)
}

// state returns an engine's state: the cached one if it is at most
// StateTTL old and the engine's PID is unchanged, else a fresh get.
func (e *Engine) state(ctx context.Context, ec *EngineConfig) (*devState, instance, error) {
	e.mu.Lock()
	c, ok := e.cache[ec.ID]
	e.mu.Unlock()
	if ok && e.o.Now().Sub(c.at) <= e.o.StateTTL {
		inst, err := e.instance(ctx, ec)
		if err != nil {
			return nil, instance{}, err
		}
		if inst == c.inst {
			return c.st, c.inst, nil
		}
	}
	return e.fresh(ctx, ec)
}

// fresh reads an engine's state now and caches it.
func (e *Engine) fresh(ctx context.Context, ec *EngineConfig) (*devState, instance, error) {
	st, inst, err := e.get(ctx, ec, parseOpts{})
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		delete(e.cache, ec.ID)
		return nil, instance{}, err
	}
	e.cache[ec.ID] = cachedState{st: st, inst: inst, at: e.o.Now()}
	return st, inst, nil
}

func (e *Engine) invalidate(id string) {
	e.mu.Lock()
	delete(e.cache, id)
	e.mu.Unlock()
}

// instance connects, checks the socket and its peer, and returns the
// engine instance without sending anything.
func (e *Engine) instance(ctx context.Context, ec *EngineConfig) (instance, error) {
	u, err := e.open(ctx, ec)
	if err != nil {
		return instance{}, err
	}
	u.close()
	return u.inst, nil
}

// InstanceID identifies the running engine process (its PID, from
// SO_PEERCRED, and its socket's inode and bind time): a new value means
// the engine restarted and lost its peers. Nothing is sent to the engine.
func (e *Engine) InstanceID(ctx context.Context, engineID string) (string, error) {
	ec, err := e.config(engineID)
	if err != nil {
		return "", err
	}
	inst, err := e.instance(ctx, ec)
	if err != nil {
		return "", err
	}
	return inst.String(), nil
}

// Configured returns the configured engines' static facts (no key, no
// parameters), in configuration order: what the Agent needs to give a
// fresh engine its settings, which Inspect leaves out until it has a key.
func (e *Engine) Configured() []*engine.Info {
	out := make([]*engine.Info, 0, len(e.cfgs))
	for _, ec := range e.cfgs {
		out = append(out, staticInfo(ec))
	}
	return out
}

func staticInfo(ec *EngineConfig) *engine.Info {
	return &engine.Info{ID: ec.ID, InboundID: ec.InboundID, Tag: ec.Interface, ListenPort: ec.ListenPort, IPv4: ec.IPv4, IPv6: ec.IPv6}
}

// firstSeen records an engine instance and returns when it was first seen.
func (e *Engine) firstSeen(id string, inst instance) time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	s, ok := e.seen[id]
	if !ok || s.inst != inst {
		s = seenInstance{inst: inst, at: e.o.Now()}
		e.seen[id] = s
	}
	return s.at
}

// Inspect reads every configured engine. Usable engines are in Engines;
// an engine that is down, refused (socket ownership), without a key, on
// the wrong port, with parameters the Core would reject, or overlapping a
// host network is in Problems instead. XrayRunning is true when every
// engine is reachable and keyed; XrayUptime counts from when the newest
// current engine instance was first seen, so a restarted engine makes the Agent
// report EngineRestarted (internal/agent/agent.go observeRestart).
func (e *Engine) Inspect(ctx context.Context) (*engine.View, error) {
	if err := ctx.Err(); err != nil {
		return nil, unavailable("%v", err)
	}
	v := &engine.View{Engines: map[string]*engine.Info{}, XrayRunning: true}
	host, hostErr := readHostNets(e.proc)
	var newest time.Time
	var usable []string
	for _, ec := range e.cfgs {
		st, inst, err := e.state(ctx, ec)
		if err != nil {
			v.XrayRunning = false
			v.Problems = append(v.Problems, fmt.Sprintf("engine %q (%s) is left out: %v", ec.ID, ec.Interface, err))
			continue
		}
		if at := e.firstSeen(ec.ID, inst); at.After(newest) {
			newest = at
		}
		if !st.hasKey {
			v.XrayRunning = false
		}
		info, problem := buildInfo(ec, st, e.port(ec, st))
		if problem == "" {
			problem = hostOverlap(ec, host, hostErr)
		}
		if problem != "" {
			v.Problems = append(v.Problems, fmt.Sprintf("engine %q (%s) is left out: %s", ec.ID, ec.Interface, problem))
			continue
		}
		v.Engines[ec.ID] = info
		usable = append(usable, ec.ID)
	}
	if !newest.IsZero() {
		if up := e.o.Now().Sub(newest); up > 0 {
			v.XrayUptime = uint64(up / time.Second)
		}
	}
	e.mu.Lock()
	e.usable, e.looked = usable, true
	e.mu.Unlock()
	return v, nil
}

// port is the UDP port the engine listens on: what get reports, or, when
// it reports none, the configured port if a socket of the engine user is
// bound to it (udpBound: the engine reports 0 on hosts without IPv6).
func (e *Engine) port(ec *EngineConfig, st *devState) int {
	if st.listenPort == 0 && udpBound(e.proc, ec.ListenPort, e.o.EngineUID) {
		return ec.ListenPort
	}
	return st.listenPort
}

// buildInfo checks a keyed engine's state, listening on port, against its
// configuration.
func buildInfo(ec *EngineConfig, st *devState, port int) (*engine.Info, string) {
	if !st.hasKey {
		return nil, "it has no server key yet"
	}
	if port != ec.ListenPort {
		return nil, fmt.Sprintf("it listens on UDP port %d, not the configured %d", port, ec.ListenPort)
	}
	params, err := paramsFromDevice(st.params)
	if err != nil {
		return nil, "its obfuscation parameters are not accepted by the Core: " + err.Error()
	}
	info := staticInfo(ec)
	info.PublicKey = append([]byte(nil), st.public[:]...)
	info.Params = params
	return info, ""
}

// usableConfigs are the engines usable at the last Inspect (one is run if
// none ran yet).
func (e *Engine) usableConfigs(ctx context.Context) ([]*EngineConfig, error) {
	e.mu.Lock()
	looked, ids := e.looked, slices.Clone(e.usable)
	e.mu.Unlock()
	if !looked {
		v, err := e.Inspect(ctx)
		if err != nil {
			return nil, err
		}
		ids = ids[:0]
		for _, ec := range e.cfgs {
			if v.Engines[ec.ID] != nil {
				ids = append(ids, ec.ID)
			}
		}
	}
	out := make([]*EngineConfig, 0, len(ids))
	for _, id := range ids {
		out = append(out, e.byID[id])
	}
	return out, nil
}

// keyIndex maps public keys to the Directory's peer IDs.
func keyIndex(dir map[string]engine.Peer) map[[32]byte]string {
	out := make(map[[32]byte]string, len(dir))
	for id, p := range dir {
		if len(p.PublicKey) == 32 {
			out[[32]byte(p.PublicKey)] = id
		}
	}
	return out
}

func (e *Engine) directory() (map[string]engine.Peer, map[[32]byte]string, error) {
	dir, err := e.o.Directory.Peers()
	if err != nil {
		return nil, nil, unavailable("reading the desired peers: %v", err)
	}
	return dir, keyIndex(dir), nil
}

// learn records which key each named peer holds on which engine.
func (e *Engine) learn(engineID string, st *devState, byKey map[[32]byte]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range st.peers {
		if id, ok := byKey[st.peers[i].key]; ok {
			e.learned[id] = learnedKey{engine: engineID, key: st.peers[i].key}
		}
	}
}

// sortIPs orders addresses IPv4 first, then IPv6, each ascending.
func sortIPs(ips []netip.Prefix) []netip.Prefix {
	out := slices.Clone(ips)
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if a.Addr().Is4() != b.Addr().Is4() {
			if a.Addr().Is4() {
				return -1
			}
			return 1
		}
		return a.Addr().Compare(b.Addr())
	})
	return out
}

// sameIPSet compares two address lists as sets.
func sameIPSet(a, b []netip.Prefix) bool {
	return len(a) == len(b) && slices.Equal(sortIPs(a), sortIPs(b))
}

// Clients reads the peers of the engines usable at the last Inspect: those
// the Directory names by peer ID, and the owner of every key (the peer's
// engine.Email, "" for a key no desired peer has). Extras is true when a
// peer has a preshared key, a keepalive, or addresses other than the
// desired ones. Rx/Tx are the engine's counters, which restart when a peer
// is created again or the engine restarts.
func (e *Engine) Clients(ctx context.Context) (map[string]*engine.Current, map[string]string, error) {
	cfgs, err := e.usableConfigs(ctx)
	if err != nil {
		return nil, nil, err
	}
	dir, byKey, err := e.directory()
	if err != nil {
		return nil, nil, err
	}
	managed := map[string]*engine.Current{}
	owners := map[string]string{}
	for _, ec := range cfgs {
		st, _, err := e.state(ctx, ec)
		if err != nil {
			return nil, nil, err
		}
		e.learn(ec.ID, st, byKey)
		for i := range st.peers {
			p := &st.peers[i]
			k := engine.KeyString(p.key[:])
			id, ok := byKey[p.key]
			if !ok {
				owners[k] = ""
				continue
			}
			owners[k] = engine.Email(id)
			ips := sortIPs(p.ips)
			extras := p.hasPSK || p.keepalive || !sameIPSet(p.ips, dir[id].AllowedIPs)
			if cur := managed[id]; cur != nil {
				// The same peer on two engines: reported, so drift sees it.
				cur.InboundIDs = append(cur.InboundIDs, ec.InboundID)
				cur.Extras = cur.Extras || extras
				cur.Rx += p.rx
				cur.Tx += p.tx
				continue
			}
			managed[id] = &engine.Current{Email: engine.Email(id), InboundIDs: []int{ec.InboundID}, PublicKey: k,
				IPs: ips, IPsOK: true, Enable: true, Unlimited: true, Extras: extras, Rx: p.rx, Tx: p.tx}
		}
	}
	return managed, owners, nil
}

// Handshakes reads the latest handshake, counters and address of every named
// peer on the view's engines. Online means a handshake within the last 180 s.
// There are no device events on this engine (nil map).
func (e *Engine) Handshakes(ctx context.Context, v *engine.View) ([]engine.Handshake, map[int]engine.DeviceEvent, error) {
	_, byKey, err := e.directory()
	if err != nil {
		return nil, nil, err
	}
	now := e.o.Now()
	var out []engine.Handshake
	for _, ec := range e.cfgs {
		if v == nil || v.Engines[ec.ID] == nil {
			continue
		}
		st, _, err := e.state(ctx, ec)
		if err != nil {
			return nil, nil, err
		}
		for i := range st.peers {
			p := &st.peers[i]
			id, ok := byKey[p.key]
			if !ok {
				continue
			}
			h := engine.Handshake{PeerID: id, InboundID: ec.InboundID, Rx: p.rx, Tx: p.tx}
			if p.hsSec > 0 || p.hsNsec > 0 {
				at := time.Unix(p.hsSec, p.hsNsec)
				h.UnixMilli = at.UnixMilli()
				h.Online = now.Sub(at) < onlineWindow
			}
			if p.endpoint != nil {
				h.EndpointIP = *p.endpoint
			}
			out = append(out, h)
		}
	}
	return out, nil, nil
}
