package agent

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
)

// seqBytes returns 32 bytes counting up from first (keys are built at run
// time, never kept in the sources).
func seqBytes(first byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

// testSealing is a sealing key in a fresh state directory.
func testSealing(t *testing.T) *sealing.Key {
	t.Helper()
	k, _, err := sealing.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sealFor seals a server key as the Core does (engines.SealToAgent).
func sealFor(t *testing.T, to []byte, nodeID, engineID string, private []byte) []byte {
	t.Helper()
	pub, err := ecdh.X25519().NewPublicKey(to)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("routevpn engine key v1 core-to-agent\x00" + nodeID + "\x00" + engineID)
	out, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, private)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func coreParams() map[string]string {
	return map[string]string{"Jc": "5", "Jmin": "50", "Jmax": "900", "S1": "30", "S2": "40", "H1": "100", "H2": "200", "H3": "300", "H4": "400"}
}

func ensureEngineCmd(cmdID string, engineID string, sealed []byte, params map[string]string, gen uint64) *agentv1.ConnectResponse {
	return &agentv1.ConnectResponse{CommandId: cmdID, Command: &agentv1.ConnectResponse_EnsureEngine{EnsureEngine: &agentv1.EnsureEngine{
		EngineId: engineID, SealedPrivateKey: sealed, Params: params, SettingsGeneration: gen}}}
}

func exportCmd(cmdID, engineID string, recipient []byte) *agentv1.ConnectResponse {
	return &agentv1.ConnectResponse{CommandId: cmdID, Command: &agentv1.ConnectResponse_ExportEngineKey{ExportEngineKey: &agentv1.ExportEngineKey{
		EngineId: engineID, RecipientPublicKey: recipient}}}
}

// sealedProc is a processor with a sealing key, as node "node-1".
func sealedProc(t *testing.T) (*procFixture, *sealing.Key) {
	t.Helper()
	f := newProc(t)
	k := testSealing(t)
	f.p.seal, f.p.nodeID = k, "node-1"
	return f, k
}

func TestEnsureEngineApplies(t *testing.T) {
	f, k := sealedProc(t)
	refreshed := 0
	f.p.onEngineChange = func(context.Context) { refreshed++ }
	server := seqBytes(1)
	sealed := sealFor(t, k.Public(), "node-1", "default", server)
	res := f.p.handle(context.Background(), ensureEngineCmd("c1", "default", sealed, coreParams(), 3))
	if res.GetStatus() != stOK || res.GetEnsureEngine().GetSettingsGeneration() != 3 {
		t.Fatalf("%v", res)
	}
	calls := f.eng.setEngineCalls()
	if len(calls) != 1 || calls[0].engine != "default" || !bytes.Equal(calls[0].private, server) || !maps.Equal(calls[0].params, coreParams()) {
		t.Fatalf("%+v", calls)
	}
	if refreshed != 1 {
		t.Fatalf("view refreshed %d times", refreshed)
	}
	rec, err := f.st.EngineSettings("default")
	if err != nil || rec == nil || rec.Generation != 3 || !bytes.Equal(rec.SealedKey, sealed) || !maps.Equal(rec.Params, coreParams()) {
		t.Fatalf("%+v %v", rec, err)
	}
	if bytes.Contains(rec.SealedKey, server) {
		t.Fatal("the key is stored in clear")
	}

	// The same settings again (a retry with a new command ID, or the next
	// generation with equal values): nothing is written to the panel.
	res = f.p.handle(context.Background(), ensureEngineCmd("c2", "default", sealFor(t, k.Public(), "node-1", "default", server), coreParams(), 4))
	if res.GetStatus() != stOK || res.GetEnsureEngine().GetSettingsGeneration() != 4 || len(f.eng.setEngineCalls()) != 1 || refreshed != 1 {
		t.Fatalf("%v, %d calls", res, len(f.eng.setEngineCalls()))
	}
	if rec, _ := f.st.EngineSettings("default"); rec.Generation != 4 {
		t.Fatalf("generation %d", rec.Generation)
	}

	// An older generation is answered with the applied one.
	res = f.p.handle(context.Background(), ensureEngineCmd("c3", "default", sealFor(t, k.Public(), "node-1", "default", seqBytes(9)), coreParams(), 2))
	if res.GetStatus() != stOK || res.GetEnsureEngine().GetSettingsGeneration() != 4 || len(f.eng.setEngineCalls()) != 1 {
		t.Fatalf("%v", res)
	}
}

func TestEnsureEngineRefusals(t *testing.T) {
	server := seqBytes(1)
	cases := map[string]struct {
		cmd     func(k *sealing.Key) *agentv1.ConnectResponse
		setup   func(f *procFixture)
		want    agentv1.CommandStatus
		msg     string
		inspect bool // the panel was read
	}{
		"sealed for another node": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				return ensureEngineCmd("c", "default", sealFor(t, k.Public(), "node-2", "default", server), coreParams(), 1)
			},
			want: stPrecond, msg: "could not be opened", inspect: true,
		},
		"sealed for another engine": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				return ensureEngineCmd("c", "default", sealFor(t, k.Public(), "node-1", "edge", server), coreParams(), 1)
			},
			want: stPrecond, msg: "could not be opened", inspect: true,
		},
		"sealed to another key": {
			cmd: func(*sealing.Key) *agentv1.ConnectResponse {
				other := testSealing(t)
				return ensureEngineCmd("c", "default", sealFor(t, other.Public(), "node-1", "default", server), coreParams(), 1)
			},
			want: stPrecond, msg: "could not be opened", inspect: true,
		},
		"unknown engine": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				return ensureEngineCmd("c", "edge", sealFor(t, k.Public(), "node-1", "edge", server), coreParams(), 1)
			},
			want: stPrecond, msg: `engine "edge" is not usable`, inspect: true,
		},
		"bad params": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				p := coreParams()
				p["Jc"] = "129"
				return ensureEngineCmd("c", "default", sealFor(t, k.Public(), "node-1", "default", server), p, 1)
			},
			want: stInvalid, msg: "Jc must be between 0 and 128",
		},
		"unknown param": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				p := coreParams()
				p["PrivateKey"] = "x"
				return ensureEngineCmd("c", "default", sealFor(t, k.Public(), "node-1", "default", server), p, 1)
			},
			want: stInvalid, msg: "unsupported parameter PrivateKey",
		},
		"short sealed key": {
			cmd: func(*sealing.Key) *agentv1.ConnectResponse {
				return ensureEngineCmd("c", "default", server, coreParams(), 1)
			},
			want: stInvalid, msg: "sealed_private_key must be 80 bytes",
		},
		"generation 0": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				return ensureEngineCmd("c", "default", sealFor(t, k.Public(), "node-1", "default", server), coreParams(), 0)
			},
			want: stInvalid, msg: "settings_generation must be at least 1",
		},
		"bad engine ID": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				return ensureEngineCmd("c", "Edge!", sealFor(t, k.Public(), "node-1", "Edge!", server), coreParams(), 1)
			},
			want: stInvalid, msg: "not a valid engine ID",
		},
		"panel refuses": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				return ensureEngineCmd("c", "default", sealFor(t, k.Public(), "node-1", "default", server), coreParams(), 1)
			},
			setup: func(f *procFixture) {
				f.eng.setEngine = func(*engine.Info, []byte, map[string]string) error {
					return fmt.Errorf("%w: 3x-ui refused the settings: no", engine.ErrPrecondition)
				}
			},
			want: stPrecond, msg: "3x-ui refused", inspect: true,
		},
		"panel down": {
			cmd: func(k *sealing.Key) *agentv1.ConnectResponse {
				return ensureEngineCmd("c", "default", sealFor(t, k.Public(), "node-1", "default", server), coreParams(), 1)
			},
			setup: func(f *procFixture) {
				f.eng.setInspect(func() (*engine.View, error) { return nil, fmt.Errorf("%w: down", engine.ErrUnavailable) })
			},
			want: stUnavail, msg: "down", inspect: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, k := sealedProc(t)
			if tc.setup != nil {
				tc.setup(f)
			}
			res := f.p.handle(context.Background(), tc.cmd(k))
			if res.GetStatus() != tc.want || !strings.Contains(res.GetMessage(), tc.msg) {
				t.Fatalf("%v %q, want %v %q", res.GetStatus(), res.GetMessage(), tc.want, tc.msg)
			}
			if got := f.eng.inspectCount() > 0; got != tc.inspect {
				t.Fatalf("panel read: %v", got)
			}
			if rec, _ := f.st.EngineSettings("default"); rec != nil {
				t.Fatalf("recorded %+v", rec)
			}
			if bytes.Contains([]byte(res.GetMessage()), server) {
				t.Fatal("key material in the message")
			}
		})
	}
}

func TestEngineCommandsWithoutSealingKey(t *testing.T) {
	f := newProc(t)
	k := testSealing(t)
	res := f.p.handle(context.Background(), ensureEngineCmd("c", "default", sealFor(t, k.Public(), "node-1", "default", seqBytes(1)), coreParams(), 1))
	if res.GetStatus() != stPrecond || !strings.Contains(res.GetMessage(), "no sealing key") {
		t.Fatalf("%v", res)
	}
}

func TestExportEngineKey(t *testing.T) {
	f, _ := sealedProc(t)
	server := seqBytes(1)
	f.eng.privateKey = func(e *engine.Info) ([]byte, error) {
		if e.ID != "default" {
			return nil, errors.New("wrong engine")
		}
		return bytes.Clone(server), nil
	}
	core, err := ecdh.X25519().NewPrivateKey(seqBytes(60))
	if err != nil {
		t.Fatal(err)
	}
	res := f.p.handle(context.Background(), exportCmd("c1", "default", core.PublicKey().Bytes()))
	if res.GetStatus() != stOK {
		t.Fatalf("%v", res)
	}
	sealed := res.GetExportEngineKey().GetSealedPrivateKey()
	if len(sealed) != sealing.SealedSize || bytes.Contains(sealed, server) {
		t.Fatalf("%d bytes", len(sealed))
	}
	sk, _ := hpke.NewDHKEMPrivateKey(core)
	info := []byte("routevpn engine key v1 agent-to-core\x00node-1\x00default")
	got, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, sealed)
	if err != nil || !bytes.Equal(got, server) {
		t.Fatalf("%v", err)
	}

	for name, tc := range map[string]struct {
		cmd  *agentv1.ConnectResponse
		want agentv1.CommandStatus
		msg  string
	}{
		"short recipient": {exportCmd("c2", "default", seqBytes(1)[:16]), stInvalid, "recipient_public_key must be 32 bytes"},
		"unknown engine":  {exportCmd("c3", "edge", core.PublicKey().Bytes()), stPrecond, `engine "edge" is not usable`},
	} {
		t.Run(name, func(t *testing.T) {
			res := f.p.handle(context.Background(), tc.cmd)
			if res.GetStatus() != tc.want || !strings.Contains(res.GetMessage(), tc.msg) {
				t.Fatalf("%v", res)
			}
		})
	}
	t.Run("panel key unusable", func(t *testing.T) {
		f.eng.privateKey = func(*engine.Info) ([]byte, error) {
			return nil, fmt.Errorf("%w: the inbound's private key does not match its public key", engine.ErrPrecondition)
		}
		res := f.p.handle(context.Background(), exportCmd("c4", "default", core.PublicKey().Bytes()))
		if res.GetStatus() != stPrecond {
			t.Fatalf("%v", res)
		}
	})
}

func TestRestoreEngines(t *testing.T) {
	f, k := sealedProc(t)
	server := seqBytes(1)
	res := f.p.handle(context.Background(), ensureEngineCmd("c1", "default", sealFor(t, k.Public(), "node-1", "default", server), coreParams(), 2))
	if res.GetStatus() != stOK {
		t.Fatalf("%v", res)
	}
	refreshed := 0
	f.p.onEngineChange = func(context.Context) { refreshed++ }

	// Still running the settings: nothing to do.
	f.p.restoreEngines(context.Background(), nil)
	if n := len(f.eng.setEngineCalls()); n != 1 || refreshed != 0 {
		t.Fatalf("%d calls", n)
	}

	// Changed by hand: the settings are put back.
	f.eng.mu.Lock()
	f.eng.running = nil
	f.eng.mu.Unlock()
	f.p.restoreEngines(context.Background(), nil)
	calls := f.eng.setEngineCalls()
	if len(calls) != 2 || !bytes.Equal(calls[1].private, server) || !maps.Equal(calls[1].params, coreParams()) || refreshed != 1 {
		t.Fatalf("%+v", calls)
	}

	// A failed restore waits before the next try.
	f.eng.mu.Lock()
	f.eng.running = nil
	f.eng.setEngine = func(*engine.Info, []byte, map[string]string) error {
		return errors.New("3x-ui did not store the settings")
	}
	f.eng.mu.Unlock()
	f.p.restoreEngines(context.Background(), nil)
	f.p.restoreEngines(context.Background(), nil)
	if n := len(f.eng.setEngineCalls()); n != 3 {
		t.Fatalf("%d calls, want 3 (one failed try)", n)
	}
	f.clock.Advance(restoreRetry + time.Second)
	f.p.restoreEngines(context.Background(), nil)
	if n := len(f.eng.setEngineCalls()); n != 4 {
		t.Fatalf("%d calls after the wait", n)
	}
}

func TestRestoreSkipsUnusableEngine(t *testing.T) {
	f, k := sealedProc(t)
	res := f.p.handle(context.Background(), ensureEngineCmd("c1", "default", sealFor(t, k.Public(), "node-1", "default", seqBytes(1)), coreParams(), 1))
	if res.GetStatus() != stOK {
		t.Fatalf("%v", res)
	}
	f.eng.setInspect(func() (*engine.View, error) { return &engine.View{Engines: map[string]*engine.Info{}}, nil })
	f.p.restoreEngines(context.Background(), nil)
	if n := len(f.eng.setEngineCalls()); n != 1 {
		t.Fatalf("%d calls", n)
	}
}

func TestHeartbeatSealingKey(t *testing.T) {
	a := newTestAgent(t, agentOpts{})
	a.setView(testView(), nil)
	req := a.heartbeatRequest()
	if slices.Contains(req.GetCapabilities(), CapEngineSettings) || req.GetSealingPublicKey() != nil {
		t.Fatalf("without a sealing key: %v", req.GetCapabilities())
	}
	k := testSealing(t)
	a = newTestAgent(t, agentOpts{sealing: k})
	a.setView(testView(), nil)
	req = a.heartbeatRequest()
	if !slices.Equal(req.GetCapabilities(), []string{CapPeers, CapEngines, CapEngineSettings}) || !bytes.Equal(req.GetSealingPublicKey(), k.Public()) {
		t.Fatalf("%v %x", req.GetCapabilities(), req.GetSealingPublicKey())
	}
	// Reported even while the panel cannot be read: the Core refuses a
	// heartbeat with the capability and no key.
	a.setView(nil, errors.New("down"))
	if req := a.heartbeatRequest(); len(req.GetSealingPublicKey()) != 32 {
		t.Fatal("no key while the panel is down")
	}
}

func TestRestoreUsesTheHint(t *testing.T) {
	f, k := sealedProc(t)
	res := f.p.handle(context.Background(), ensureEngineCmd("c1", "default", sealFor(t, k.Public(), "node-1", "default", seqBytes(1)), coreParams(), 1))
	if res.GetStatus() != stOK {
		t.Fatalf("%v", res)
	}
	view, err := f.eng.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f.eng.reset()
	// The monitor's view shows the settings: the panel is not read again.
	f.p.restoreEngines(context.Background(), view)
	if n := f.eng.inspectCount(); n != 0 || len(f.eng.setEngineCalls()) != 1 {
		t.Fatalf("%d inspections, %d calls", n, len(f.eng.setEngineCalls()))
	}
	// It shows other values: the panel is read under the lock and fixed.
	view.Engines["default"].Params = map[string]string{"Jc": "1"}
	f.eng.mu.Lock()
	f.eng.running = nil
	f.eng.mu.Unlock()
	f.p.restoreEngines(context.Background(), view)
	if n := f.eng.inspectCount(); n != 1 || len(f.eng.setEngineCalls()) != 2 {
		t.Fatalf("%d inspections, %d calls", n, len(f.eng.setEngineCalls()))
	}
}
