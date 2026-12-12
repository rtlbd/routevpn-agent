package engine

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"maps"
	"strings"
	"testing"
)

// serverPair is an X25519 server key pair built at run time.
func serverPair(t *testing.T, first byte) (private, public []byte) {
	t.Helper()
	private = make([]byte, 32)
	for i := range private {
		private[i] = first + byte(i)
	}
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return private, k.PublicKey().Bytes()
}

// settingsPanel is a panel with one AmneziaWG inbound (the default engine)
// that has a client, a signature packet and fields the Agent never sets.
func settingsPanel(t *testing.T) (*fakePanel, *XUI, *Info) {
	t.Helper()
	f, c := newFakePanel(t)
	in := awgInbound(3, 51820, "10.8.1.0/24", "")
	s := serverOf(in)
	s["i1"], s["mtu"], s["primaryDns"] = "<r 16>", 1380, "9.9.9.9"
	in["streamSettings"] = map[string]any{"custom": "kept"}
	in["settings"].(map[string]any)["clients"] = []any{map[string]any{"email": "rv-x", "publicKey": "k"}}
	f.inbounds = []map[string]any{in}
	x := NewXUI(c, nil)
	v, err := x.Inspect(context.Background())
	if err != nil || v.Engines[DefaultID] == nil {
		t.Fatalf("%+v %v", v, err)
	}
	return f, x, v.Engines[DefaultID]
}

// params31 is a full parameter set with every AmneziaWG 3.1 field.
func params31() map[string]string {
	return map[string]string{"Jc": "5", "Jmin": "50", "Jmax": "900", "S1": "30", "S2": "40", "S3": "50", "S4": "16",
		"H1": "100-200", "H2": "300", "H3": "400-500", "H4": "600",
		"HeaderProtectionKey": testHPK(), "ContentPaddingAddition": "12-40",
		"RekeyAfterTime": "110-130", "RekeyTimeout": "4-6", "RejectAfterTime": "170-220",
		"KeepaliveTimeout": "9-14", "MaxHandshakeAttempts": "18", "RandomTrailers": "on", "DisableCookies": "on"}
}

func TestSetEngineWritesExactlyTheSettings(t *testing.T) {
	f, x, e := settingsPanel(t)
	private, public := serverPair(t, 1)
	params, err := CheckParams(params31())
	if err != nil {
		t.Fatal(err)
	}
	if err := x.SetEngine(context.Background(), e, private, params); err != nil {
		t.Fatal(err)
	}
	if len(f.updatedInbounds) != 1 {
		t.Fatalf("%d updates", len(f.updatedInbounds))
	}
	body := f.updatedInbounds[0]
	server := body["settings"].(map[string]any)["server"].(map[string]any)
	if server["privateKey"] != base64.StdEncoding.EncodeToString(private) || server["publicKey"] != base64.StdEncoding.EncodeToString(public) {
		t.Fatal("key not sent as the pair")
	}
	// I1 was set and is not in the parameters: it is cleared, not kept.
	if server["i1"] != "" || server["jc"] != float64(5) || server["s4"] != float64(16) || server["randomTrailers"] != true ||
		server["headerProtectionKey"] != testHPK() || server["maxHandshakeAttempts"] != "18" {
		t.Fatalf("server block %v", server)
	}
	// Fields the Agent does not manage are sent back unchanged.
	if server["mtu"] != float64(1380) || server["primaryDns"] != "9.9.9.9" || server["subnetIp"] != "10.8.1.0" ||
		body["remark"] != "awg-51820" || body["streamSettings"].(map[string]any)["custom"] != "kept" ||
		len(body["settings"].(map[string]any)["clients"].([]any)) != 1 {
		t.Fatalf("body %v", body)
	}
	v, err := x.Inspect(context.Background())
	if err != nil || !Runs(v.Engines[DefaultID], public, params) {
		t.Fatalf("after: %+v %v", v.Engines[DefaultID], err)
	}
}

func TestSetEngineClearsTo1xSet(t *testing.T) {
	f, x, e := settingsPanel(t)
	private, public := serverPair(t, 1)
	full, _ := CheckParams(params31())
	if err := x.SetEngine(context.Background(), e, private, full); err != nil {
		t.Fatal(err)
	}
	v, _ := x.Inspect(context.Background())
	small := map[string]string{"Jc": "3", "Jmin": "40", "Jmax": "70", "S1": "15", "S2": "35"}
	if err := x.SetEngine(context.Background(), v.Engines[DefaultID], private, small); err != nil {
		t.Fatal(err)
	}
	v, _ = x.Inspect(context.Background())
	if got := v.Engines[DefaultID]; !Runs(got, public, small) {
		t.Fatalf("%v", got.Params)
	}
	if n := len(f.updatedInbounds); n != 2 {
		t.Fatalf("%d updates", n)
	}
}

func TestSetEngineFailures(t *testing.T) {
	private, _ := serverPair(t, 1)
	params := map[string]string{"Jc": "3", "Jmin": "40", "Jmax": "70", "S1": "15", "S2": "35"}
	t.Run("panel refuses", func(t *testing.T) {
		f, x, e := settingsPanel(t)
		f.failOn["/panel/api/inbounds/update/3"] = "amneziawg: invalid S1"
		err := x.SetEngine(context.Background(), e, private, params)
		if !errors.Is(err, ErrPrecondition) || !strings.Contains(err.Error(), "3x-ui refused the settings: amneziawg: invalid S1") {
			t.Fatal(err)
		}
	})
	t.Run("panel ignores", func(t *testing.T) {
		f, x, e := settingsPanel(t)
		f.ignoreInboundUpdates = true
		if err := x.SetEngine(context.Background(), e, private, params); err == nil || !strings.Contains(err.Error(), "did not store the settings") {
			t.Fatal(err)
		}
	})
	t.Run("inbound changed meanwhile", func(t *testing.T) {
		f, x, e := settingsPanel(t)
		f.inbounds[0]["port"] = 51821
		err := x.SetEngine(context.Background(), e, private, params)
		if !errors.Is(err, ErrUnavailable) || len(f.updatedInbounds) != 0 {
			t.Fatalf("%v, %d updates", err, len(f.updatedInbounds))
		}
	})
	t.Run("panel down", func(t *testing.T) {
		f, x, e := settingsPanel(t)
		f.status["/panel/api/inbounds/update/3"] = 502
		if err := x.SetEngine(context.Background(), e, private, params); !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
	})
	t.Run("short key", func(t *testing.T) {
		f, x, e := settingsPanel(t)
		if err := x.SetEngine(context.Background(), e, private[:31], params); !errors.Is(err, ErrInvalid) || len(f.updatedInbounds) != 0 {
			t.Fatal(err)
		}
	})
}

func TestPrivateKey(t *testing.T) {
	t.Run("matching pair", func(t *testing.T) {
		f, x, _ := settingsPanel(t)
		private, public := serverPair(t, 9)
		s := serverOf(f.inbounds[0])
		s["privateKey"], s["publicKey"] = base64.StdEncoding.EncodeToString(private), base64.StdEncoding.EncodeToString(public)
		v, _ := x.Inspect(context.Background())
		got, err := x.PrivateKey(context.Background(), v.Engines[DefaultID])
		if err != nil || !bytes.Equal(got, private) {
			t.Fatalf("%v", err)
		}
	})
	for name, mut := range map[string]func(s map[string]any){
		"not the public key's": func(s map[string]any) {}, // the fixture's private key is unrelated
		"missing":              func(s map[string]any) { delete(s, "privateKey") },
		"not base64":           func(s map[string]any) { s["privateKey"] = "not a key" },
		"short":                func(s map[string]any) { s["privateKey"] = base64.StdEncoding.EncodeToString(make([]byte, 16)) },
	} {
		t.Run(name, func(t *testing.T) {
			f, x, e := settingsPanel(t)
			mut(serverOf(f.inbounds[0]))
			got, err := x.PrivateKey(context.Background(), e)
			if !errors.Is(err, ErrPrecondition) || got != nil {
				t.Fatalf("%v %v", got, err)
			}
			if strings.Contains(err.Error(), "AAAA") {
				t.Fatal("key material in the error")
			}
		})
	}
}

func TestRuns(t *testing.T) {
	_, public := serverPair(t, 1)
	e := &Info{PublicKey: public, Params: map[string]string{"Jc": "3"}}
	if !Runs(e, public, map[string]string{"Jc": "3"}) {
		t.Fatal("same settings")
	}
	_, other := serverPair(t, 2)
	if Runs(e, other, e.Params) || Runs(e, public, map[string]string{"Jc": "4"}) || Runs(e, public, maps.Clone(map[string]string{})) {
		t.Fatal("different settings")
	}
}
