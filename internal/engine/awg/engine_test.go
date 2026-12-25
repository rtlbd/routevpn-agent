package awg

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

func TestNewValidates(t *testing.T) {
	good := func() Options {
		return Options{Engines: []EngineConfig{{ID: "a", Interface: "rvawg0", InboundID: 1, ListenPort: 41000,
			IPv4: netip.MustParsePrefix("10.200.0.0/24")}}, SocketDir: "/run/amneziawg", EngineUID: 990, UAPIGID: 991, Directory: &memDir{}}
	}
	if e, err := New(good()); err != nil || e.o.BatchSize != DefaultBatchSize || e.o.Timeout != DefaultTimeout || e.o.StateTTL != DefaultStateTTL {
		t.Fatalf("defaults: %v", err)
	}
	for name, f := range map[string]func(*Options){
		"no engines":     func(o *Options) { o.Engines = nil },
		"root uid":       func(o *Options) { o.EngineUID = 0 },
		"root gid":       func(o *Options) { o.UAPIGID = 0 },
		"relative dir":   func(o *Options) { o.SocketDir = "run" },
		"batch 1001":     func(o *Options) { o.BatchSize = 1001 },
		"batch -1":       func(o *Options) { o.BatchSize = -1 },
		"no directory":   func(o *Options) { o.Directory = nil },
		"bad iface":      func(o *Options) { o.Engines[0].Interface = "wg0" },
		"iface 3 digits": func(o *Options) { o.Engines[0].Interface = "rvawg100" },
		"inbound 0":      func(o *Options) { o.Engines[0].InboundID = 0 },
		"port 0":         func(o *Options) { o.Engines[0].ListenPort = 0 },
		"host bits":      func(o *Options) { o.Engines[0].IPv4 = netip.MustParsePrefix("10.200.0.1/24") },
		"v6 as v4":       func(o *Options) { o.Engines[0].IPv4 = netip.MustParsePrefix("fd00::/64") },
		"dup engine": func(o *Options) {
			d := o.Engines[0]
			d.Interface, d.InboundID, d.ListenPort = "rvawg1", 2, 41001
			o.Engines = append(o.Engines, d)
		},
		"dup port": func(o *Options) {
			d := o.Engines[0]
			d.ID, d.Interface, d.InboundID = "b", "rvawg1", 2
			o.Engines = append(o.Engines, d)
		},
	} {
		o := good()
		f(&o)
		if _, err := New(o); !errors.Is(err, engine.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestInspect(t *testing.T) {
	h := newHarness(t, 3)
	v := h.view()
	if len(v.Engines) != 3 || len(v.Problems) != 0 || !v.XrayRunning || v.Fatal != "" {
		t.Fatalf("view %+v", v)
	}
	e1 := v.Engines["e1"]
	pub := pubOf(serverKey(1))
	if e1.InboundID != 2 || e1.Tag != "rvawg1" || e1.ListenPort != 41001 || string(e1.PublicKey) != string(pub[:]) ||
		e1.IPv4.String() != "10.200.1.0/24" || e1.Params["H1"] != "100000-100100" || v.PanelVersion != "" || v.XrayVersion != "" {
		t.Fatalf("info %+v", e1)
	}
	if want, err := engine.CheckParams(testParams()); err != nil || !engine.Runs(e1, pub[:], want) {
		t.Fatalf("params %v vs %v", e1.Params, want)
	}
	// Problems: no key, wrong port, bad parameters; another engine down.
	h.fake[0].with(func(d *fakeDev) { d.priv, d.pub = [32]byte{}, [32]byte{} })
	h.fake[1].with(func(d *fakeDev) { d.port = 1 })
	h.fake[2].kill()
	h.tick(time.Minute)
	v = h.view()
	if len(v.Engines) != 0 || len(v.Problems) != 3 || v.XrayRunning {
		t.Fatalf("view %+v", v)
	}
	for i, want := range []string{"no server key", "not the configured 41001", "not running"} {
		if !strings.Contains(v.Problems[i], want) {
			t.Errorf("problem %d: %q", i, v.Problems[i])
		}
	}
	h.fake[1].with(func(d *fakeDev) { d.port = 41001; d.jmin = 100 })
	h.tick(time.Minute)
	if v = h.view(); !strings.Contains(strings.Join(v.Problems, "|"), "not accepted by the Core") {
		t.Fatalf("problems %q", v.Problems)
	}
}

// A restarted engine (new PID) shows as a later start, which the Agent
// reports as EngineRestarted.
func TestInspectUptimeAndRestart(t *testing.T) {
	h := newHarness(t, 2)
	v := h.view()
	if v.XrayUptime != 0 {
		t.Fatalf("uptime %d", v.XrayUptime)
	}
	h.tick(100 * time.Second)
	if v = h.view(); v.XrayUptime != 100 {
		t.Fatalf("uptime %d", v.XrayUptime)
	}
	h.fake[1].restart()
	configure(h.fake[1], 1, 41001)
	if v = h.view(); v.XrayUptime != 0 || !v.XrayRunning {
		t.Fatalf("after restart: %+v", v)
	}
}

// The state cache: within StateTTL and the same PID no new get; a new PID
// or an older cache reads again.
func TestStateCache(t *testing.T) {
	h := newHarness(t, 1)
	h.view()
	gets := h.fake[0].getCount()
	h.view()
	if _, _, err := h.e.Clients(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h.fake[0].getCount() != gets {
		t.Fatal("cache not used")
	}
	h.tick(3 * time.Second)
	h.view()
	if h.fake[0].getCount() != gets+1 {
		t.Fatal("stale cache used")
	}
	h.fake[0].restart()
	h.view()
	if h.fake[0].getCount() != gets+2 {
		t.Fatal("a new PID must read again")
	}
}

func TestClientsAndHandshakes(t *testing.T) {
	h := newHarness(t, 2)
	a, b, c := mkPeer(1, 0), mkPeer(2, 0), mkPeer(3, 1)
	h.apply(h.desire(a, b, c))
	foreign := peerKey(70)
	now := h.Now()
	h.fake[0].with(func(d *fakeDev) {
		pa := d.peers[[32]byte(a.PublicKey)]
		pa.rx, pa.tx = 100, 200
		pa.hsSec, pa.hsNsec = now.Add(-10*time.Second).Unix(), 0
		pa.endpoint = "[::ffff:192.0.2.77]:5000"
		pb := d.peers[[32]byte(b.PublicKey)]
		pb.psk[3] = 1
		pb.hsSec = now.Add(-200 * time.Second).Unix()
		d.addPeer(foreign)
	})
	h.tick(3 * time.Second)
	v := h.view()
	managed, owners, err := h.e.Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(managed) != 3 || owners[engine.KeyString(foreign[:])] != "" || owners[engine.KeyString(a.PublicKey)] != engine.Email(a.ID) {
		t.Fatalf("managed %v owners %v", managed, owners)
	}
	ca := managed[a.ID]
	if ca.Rx != 100 || ca.Tx != 200 || ca.Extras || !ca.Enable || !ca.Unlimited || ca.InboundIDs[0] != 1 || ca.Email != engine.Email(a.ID) {
		t.Fatalf("a %+v", ca)
	}
	if !managed[b.ID].Extras || managed[c.ID].InboundIDs[0] != 2 {
		t.Fatalf("b %+v c %+v", managed[b.ID], managed[c.ID])
	}
	hs, events, err := h.e.Handshakes(context.Background(), v)
	if err != nil || events != nil || len(hs) != 3 {
		t.Fatalf("handshakes %v %v %v", hs, events, err)
	}
	for _, x := range hs {
		switch x.PeerID {
		case a.ID:
			if !x.Online || x.Rx != 100 || x.UnixMilli != now.Add(-10*time.Second).UnixMilli() || x.InboundID != 1 ||
				x.EndpointIP.Reveal() != "192.0.2.77" {
				t.Fatalf("a %+v", x)
			}
		case b.ID:
			if x.Online || x.EndpointIP.Known() {
				t.Fatal("b is 200 s old and has no endpoint")
			}
		case c.ID:
			if x.Online || x.UnixMilli != 0 {
				t.Fatalf("c %+v", x)
			}
		}
	}
}

// An Agent in another PID namespace (a container) reads the engine's PID
// as 0: a restart still shows, by the new socket, in InstanceID, in the
// state cache and in the uptime the Agent reports EngineRestarted from.
func TestRestartWithoutPID(t *testing.T) {
	h := newHarness(t, 1)
	h.sys.mu.Lock()
	h.sys.foreignPIDs = true
	h.sys.mu.Unlock()
	id1, err := h.e.InstanceID(context.Background(), "e0")
	if err != nil || !strings.HasPrefix(id1, "0-") {
		t.Fatalf("%q %v", id1, err)
	}
	h.view()
	h.tick(100 * time.Second)
	if v := h.view(); v.XrayUptime != 100 {
		t.Fatalf("uptime %d", v.XrayUptime)
	}
	gets := h.fake[0].getCount()
	h.fake[0].restart()
	configure(h.fake[0], 0, 41000)
	id2, err := h.e.InstanceID(context.Background(), "e0")
	if err != nil || id2 == id1 || !strings.HasPrefix(id2, "0-") {
		t.Fatalf("%q %q %v", id1, id2, err)
	}
	v := h.view()
	if v.XrayUptime != 0 || !v.XrayRunning {
		t.Fatalf("after restart: %+v", v)
	}
	if h.fake[0].getCount() == gets {
		t.Fatal("the cached state of the old engine was used")
	}
}

func TestConfiguredAndInstanceID(t *testing.T) {
	h := newHarness(t, 2)
	cs := h.e.Configured()
	if len(cs) != 2 || cs[1].ID != "e1" || cs[1].Tag != "rvawg1" || cs[1].InboundID != 2 || cs[1].PublicKey != nil || cs[1].Params != nil {
		t.Fatalf("configured %+v", cs)
	}
	id1, err := h.e.InstanceID(context.Background(), "e0")
	if err != nil || id1 == "" {
		t.Fatal(err)
	}
	h.fake[0].restart()
	id2, err := h.e.InstanceID(context.Background(), "e0")
	if err != nil || id2 == id1 {
		t.Fatalf("%s %s %v", id1, id2, err)
	}
	if h.fake[0].getCount() != 0 {
		t.Fatal("InstanceID sent a get")
	}
}
