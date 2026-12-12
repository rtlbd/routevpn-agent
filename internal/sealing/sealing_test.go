package sealing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const (
	testNode   = "3f1c2b4a-0000-4000-8000-000000000001"
	testEngine = "default"
)

// seq returns n bytes counting up from first (test keys are built at run
// time, never kept in the sources).
func seq(first byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

func keyFrom(t *testing.T, seed []byte) *Key {
	t.Helper()
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{priv: priv}
}

// coreVector was sealed by routevpn-core's engines.SealToAgent to the
// sealing key seq(1, 32), for node testNode and engine "default"; the
// sealed server key is seq(101, 32). Opening it shows that both sides use
// the same suite and info string.
const coreVector = "b5126acb5474cc855ae1248bb8572ff933a4a8eeee64cd4eda7e20623e18a375" +
	"ddb5ac4312ad2adcf86aff99feb8cad03e2d5d499468f706f7424bfa6e603a49" +
	"901bea1d24fc5b89932df9d76af62c4e"

func TestOpenCoreVector(t *testing.T) {
	sealed, err := hex.DecodeString(coreVector)
	if err != nil || len(sealed) != SealedSize {
		t.Fatalf("vector: %d bytes, %v", len(sealed), err)
	}
	k := keyFrom(t, seq(1, 32))
	got, err := k.Open(sealed, testNode, testEngine)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, seq(101, 32)) {
		t.Fatal("opened another key")
	}
	// The info binds node, engine and direction.
	for name, open := range map[string]func() ([]byte, error){
		"other node":   func() ([]byte, error) { return k.Open(sealed, "3f1c2b4a-0000-4000-8000-000000000002", testEngine) },
		"other engine": func() ([]byte, error) { return k.Open(sealed, testNode, "edge") },
		"other key":    func() ([]byte, error) { return keyFrom(t, seq(2, 32)).Open(sealed, testNode, testEngine) },
		"truncated":    func() ([]byte, error) { return k.Open(sealed[:len(sealed)-1], testNode, testEngine) },
		"flipped bit": func() ([]byte, error) {
			c := bytes.Clone(sealed)
			c[40] ^= 1
			return k.Open(c, testNode, testEngine)
		},
	} {
		if out, err := open(); !errors.Is(err, ErrOpen) || out != nil {
			t.Errorf("%s: %v %v", name, out, err)
		}
	}
}

func TestSealToCore(t *testing.T) {
	core := keyFrom(t, seq(50, 32))
	server := seq(101, 32)
	sealed, err := SealToCore(core.Public(), testNode, testEngine, server)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != SealedSize {
		t.Fatalf("%d bytes", len(sealed))
	}
	// Opened as the Core does (engines.Keys.OpenFromAgent).
	sk, err := hpke.NewDHKEMPrivateKey(core.priv)
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("routevpn engine key v1 agent-to-core\x00" + testNode + "\x00" + testEngine)
	got, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, sealed)
	if err != nil || !bytes.Equal(got, server) {
		t.Fatalf("%v %v", got, err)
	}
	// Never the other direction: the Agent's own Open refuses it.
	if _, err := core.Open(sealed, testNode, testEngine); !errors.Is(err, ErrOpen) {
		t.Fatalf("opened as core-to-agent: %v", err)
	}
	for _, bad := range [][]byte{nil, seq(1, 31), seq(1, 33)} {
		if _, err := SealToCore(bad, testNode, testEngine, server); !errors.Is(err, ErrRecipient) {
			t.Errorf("recipient of %d bytes: %v", len(bad), err)
		}
	}
}

func TestLoadOrCreate(t *testing.T) {
	dir := t.TempDir()
	k, created, err := LoadOrCreate(dir)
	if err != nil || !created {
		t.Fatalf("%v %v", created, err)
	}
	st, err := os.Stat(filepath.Join(dir, File))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	again, created, err := LoadOrCreate(dir)
	if err != nil || created || !bytes.Equal(again.Public(), k.Public()) {
		t.Fatalf("reload: %v %v", created, err)
	}
	if len(k.Public()) != 32 {
		t.Fatalf("public key of %d bytes", len(k.Public()))
	}
}

func TestLoadOrCreateRefusesABrokenFile(t *testing.T) {
	for name, content := range map[string]string{
		"not base64": "not a key\n",
		"short":      "AAEC\n",
		"empty":      "",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, File)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := LoadOrCreate(dir); err == nil {
				t.Fatal("accepted")
			}
			// The file is left as it was: a new key would make every key the
			// Core sealed to the old one unreadable.
			if raw, _ := os.ReadFile(path); string(raw) != content {
				t.Fatal("the file was replaced")
			}
		})
	}
}
