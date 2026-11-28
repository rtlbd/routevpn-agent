package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testCA is a throwaway CA generated for the test.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
}

var serial int64

func newCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, der: der}
}

// issue signs pub as a leaf; dns non-empty makes it a server certificate.
func (ca *testCA) issue(t *testing.T, pub any, cn string, dns ...string) []byte {
	t.Helper()
	serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:     dns,
	}
	if len(dns) > 0 {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (ca *testCA) pemFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// nodeCert enrols a fresh key with ca, the way the Core would: from the CSR.
func nodeCert(t *testing.T, ca *testCA, inter ...[]byte) *tls.Certificate {
	t.Helper()
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := CSR(key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Build(key, ca.issue(t, csr.PublicKey, "node-1"), inter)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewKeyAndCSR(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve != elliptic.P256() {
		t.Fatalf("curve = %v, want P-256", key.Curve.Params().Name)
	}
	other, _ := NewKey()
	if key.Equal(other) {
		t.Fatal("two NewKey calls returned the same key")
	}
	der, err := CSR(key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature: %v", err)
	}
	if csr.Subject.CommonName != "routevpn-agent" {
		t.Fatalf("CN = %q", csr.Subject.CommonName)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(key.Public()) {
		t.Fatal("CSR is not for the key")
	}
}

func TestBuild(t *testing.T) {
	ca := newCA(t, "root")
	inter := []byte("intermediate-der-placeholder")
	c := nodeCert(t, ca, inter)
	if len(c.Certificate) != 2 || string(c.Certificate[1]) != string(inter) {
		t.Fatalf("chain = %d certificates", len(c.Certificate))
	}
	if c.Leaf == nil || c.Leaf.Subject.CommonName != "node-1" {
		t.Fatalf("leaf = %v", c.Leaf)
	}
	if string(c.Leaf.Raw) != string(c.Certificate[0]) {
		t.Fatal("Leaf does not match Certificate[0]")
	}
}

func TestBuildRejects(t *testing.T) {
	ca := newCA(t, "root")
	key, _ := NewKey()
	otherKey, _ := NewKey()
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)

	tests := []struct {
		name string
		leaf []byte
		want string
	}{
		{"other key", ca.issue(t, otherKey.Public(), "x"), "not for this key"},
		{"non-ECDSA key", ca.issue(t, edPub, "x"), "not for this key"},
		{"garbage", []byte("not a certificate"), "identity: issued certificate:"},
		{"empty", nil, "identity: issued certificate:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Build(key, tt.leaf, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) || c != nil {
				t.Fatalf("Build = %v, %v; want error containing %q", c, err, tt.want)
			}
		})
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t, "root")
	c := nodeCert(t, ca, ca.der)
	if err := Save(dir, c); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "identity.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", fi.Mode().Perm())
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Certificate) != 2 || string(got.Certificate[0]) != string(c.Certificate[0]) || string(got.Certificate[1]) != string(ca.der) {
		t.Fatal("chain did not round-trip")
	}
	if !got.PrivateKey.(*ecdsa.PrivateKey).Equal(c.PrivateKey) {
		t.Fatal("key did not round-trip")
	}
	if got.Leaf == nil || !got.Leaf.Equal(c.Leaf) {
		t.Fatal("leaf not set on load")
	}

	// A renewal replaces the file atomically and leaves no temporary files.
	c2 := nodeCert(t, ca)
	if err := Save(dir, c2); err != nil {
		t.Fatal(err)
	}
	got, err = Load(dir)
	if err != nil || len(got.Certificate) != 1 || string(got.Certificate[0]) != string(c2.Certificate[0]) {
		t.Fatalf("after renewal: %v", err)
	}
	assertOnlyFiles(t, dir, "identity.pem")
}

func assertOnlyFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != strings.Join(names, ",") {
		t.Fatalf("files in %s = %v, want %v", dir, got, names)
	}
}

func TestSaveRejectsNonECDSA(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	if err := Save(dir, &tls.Certificate{PrivateKey: edKey}); err == nil || !strings.Contains(err.Error(), "unsupported key type") {
		t.Fatalf("Save = %v", err)
	}
	assertOnlyFiles(t, dir)
}

func TestSaveMissingDir(t *testing.T) {
	ca := newCA(t, "root")
	if err := Save(filepath.Join(t.TempDir(), "missing"), nodeCert(t, ca)); err == nil {
		t.Fatal("Save into a missing directory succeeded")
	}
}

func writeIdentity(t *testing.T, blocks ...*pem.Block) string {
	t.Helper()
	dir := t.TempDir()
	var b []byte
	for _, blk := range blocks {
		b = append(b, pem.EncodeToMemory(blk)...)
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.pem"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadErrors(t *testing.T) {
	ca := newCA(t, "root")
	key, _ := NewKey()
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	other, _ := NewKey()
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edKey)
	leaf := ca.issue(t, key.Public(), "n")

	if _, err := Load(t.TempDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load(empty dir) = %v", err)
	}
	tests := []struct {
		name   string
		blocks []*pem.Block
		want   string
	}{
		{"empty file", nil, "incomplete identity file"},
		{"key only", []*pem.Block{{Type: "PRIVATE KEY", Bytes: keyDER}}, "incomplete identity file"},
		{"cert only", []*pem.Block{{Type: "CERTIFICATE", Bytes: leaf}}, "incomplete identity file"},
		{"bad key", []*pem.Block{{Type: "PRIVATE KEY", Bytes: []byte("junk")}, {Type: "CERTIFICATE", Bytes: leaf}}, "identity: key:"},
		{"ed25519 key", []*pem.Block{{Type: "PRIVATE KEY", Bytes: edDER}, {Type: "CERTIFICATE", Bytes: leaf}}, "unsupported key type"},
		{"mismatched cert", []*pem.Block{{Type: "PRIVATE KEY", Bytes: keyDER}, {Type: "CERTIFICATE", Bytes: ca.issue(t, other.Public(), "n")}}, "not for this key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeIdentity(t, tt.blocks...))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load = %v, want containing %q", err, tt.want)
			}
		})
	}

	// Other PEM blocks are ignored; the first certificate is the leaf.
	dir := writeIdentity(t,
		&pem.Block{Type: "CERTIFICATE", Bytes: leaf},
		&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{1}},
		&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER},
		&pem.Block{Type: "CERTIFICATE", Bytes: ca.der},
	)
	c, err := Load(dir)
	if err != nil || len(c.Certificate) != 2 || c.Leaf.Subject.CommonName != "n" {
		t.Fatalf("Load(mixed order) = %v, %v", c, err)
	}
}

func TestSaveLoadNode(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadNode(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadNode before enrolment = %v, want ErrNotExist", err)
	}
	n := Node{NodeID: "node-123", CoreAddr: "core.example.net:9443", EnrolledAt: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}
	if err := SaveNode(dir, n); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "node.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("node.json: %v, %v", fi, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "node.json"))
	if !strings.Contains(string(raw), `"node_id": "node-123"`) || !strings.HasSuffix(string(raw), "}\n") {
		t.Fatalf("node.json = %s", raw)
	}
	got, err := LoadNode(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.NodeID != n.NodeID || got.CoreAddr != n.CoreAddr || !got.EnrolledAt.Equal(n.EnrolledAt) {
		t.Fatalf("LoadNode = %+v, want %+v", got, n)
	}
	assertOnlyFiles(t, dir, "node.json")
}

func TestLoadNodeErrors(t *testing.T) {
	for name, content := range map[string]string{
		"invalid json": "{",
		"no node_id":   `{"core_addr":"x:1"}`,
		"empty id":     `{"node_id":""}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "node.json"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadNode(dir); err == nil || !strings.Contains(err.Error(), "node.json") {
				t.Fatalf("LoadNode = %v", err)
			}
		})
	}
}

func TestLoadRoots(t *testing.T) {
	ca := newCA(t, "root")
	pool, err := LoadRoots(ca.pemFile(t))
	if err != nil {
		t.Fatal(err)
	}
	if !pool.Equal(func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(ca.cert); return p }()) {
		t.Fatal("pool does not hold exactly the CA")
	}

	if _, err := LoadRoots(filepath.Join(t.TempDir(), "missing.pem")); err == nil || !errors.Is(err, os.ErrNotExist) || !strings.HasPrefix(err.Error(), "core CA: ") {
		t.Fatalf("LoadRoots(missing) = %v", err)
	}
	p := filepath.Join(t.TempDir(), "junk.pem")
	_ = os.WriteFile(p, []byte("not pem"), 0o600)
	if _, err := LoadRoots(p); err == nil || !strings.Contains(err.Error(), "no PEM certificates") {
		t.Fatalf("LoadRoots(junk) = %v", err)
	}
}

func TestIdentitySetGet(t *testing.T) {
	var id Identity
	if id.Certificate() != nil || id.Leaf() != nil {
		t.Fatal("zero Identity is not empty")
	}
	ca := newCA(t, "root")
	c := nodeCert(t, ca)
	id.Set(c)
	if id.Certificate() != c || id.Leaf() != c.Leaf {
		t.Fatal("Set did not take")
	}
}

func TestTLSConfigFields(t *testing.T) {
	pool := x509.NewCertPool()
	cfg := TLSConfig(pool, "gw.example.net", nil)
	if cfg.MinVersion != tls.VersionTLS13 || cfg.RootCAs != pool || cfg.ServerName != "gw.example.net" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify set")
	}
	if cfg.GetClientCertificate != nil || len(cfg.Certificates) != 0 {
		t.Fatal("client certificate configured without an identity")
	}

	var id Identity
	cfg = TLSConfig(pool, "gw.example.net", &id)
	c, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil || c == nil || len(c.Certificate) != 0 {
		t.Fatalf("GetClientCertificate with no identity = %v, %v; want an empty certificate", c, err)
	}
	ca := newCA(t, "root")
	first, second := nodeCert(t, ca), nodeCert(t, ca)
	id.Set(first)
	if c, _ := cfg.GetClientCertificate(nil); c != first {
		t.Fatal("GetClientCertificate did not return the current certificate")
	}
	id.Set(second) // renewal: the same config serves the new certificate
	if c, _ := cfg.GetClientCertificate(nil); c != second {
		t.Fatal("GetClientCertificate did not follow Identity.Set")
	}
}

// handshake runs a TLS handshake over an in-memory pipe and returns the
// client's error and the client certificate the server saw (if any).
func handshake(t *testing.T, client *tls.Config, server *tls.Config) ([]*x509.Certificate, error) {
	t.Helper()
	// A loopback TCP connection, not net.Pipe: its writes are buffered, so a
	// failing handshake cannot leave both sides blocked writing alerts.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var peer []*x509.Certificate
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc, err := ln.Accept()
		if err != nil {
			return
		}
		s := tls.Server(sc, server)
		if s.HandshakeContext(ctx) == nil {
			peer = s.ConnectionState().PeerCertificates
		}
		_ = s.Close()
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(cc, client)
	err = c.HandshakeContext(ctx)
	if err == nil && c.ConnectionState().Version != tls.VersionTLS13 {
		t.Errorf("negotiated version %x, want TLS 1.3", c.ConnectionState().Version)
	}
	_ = c.Close()
	wg.Wait()
	return peer, err
}

func serverConfig(t *testing.T, ca *testCA, clientCAs *x509.CertPool, maxVersion uint16, names ...string) *tls.Config {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := ca.issue(t, key.Public(), "gateway", names...)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MaxVersion:   maxVersion,
	}
	if clientCAs != nil {
		cfg.ClientCAs = clientCAs
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg
}

func TestTLSConfigHandshake(t *testing.T) {
	ca := newCA(t, "RouteVPN root")
	roots, err := LoadRoots(ca.pemFile(t))
	if err != nil {
		t.Fatal(err)
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(ca.cert)

	t.Run("mutual TLS with the current certificate", func(t *testing.T) {
		var id Identity
		first := nodeCert(t, ca)
		id.Set(first)
		cfg := TLSConfig(roots, "gw.example.net", &id)
		srv := serverConfig(t, ca, clientCAs, 0, "gw.example.net")
		peer, err := handshake(t, cfg, srv)
		if err != nil {
			t.Fatal(err)
		}
		if len(peer) == 0 || !peer[0].Equal(first.Leaf) {
			t.Fatal("server did not see the node certificate")
		}
		second := nodeCert(t, ca)
		id.Set(second)
		peer, err = handshake(t, cfg, srv)
		if err != nil || len(peer) == 0 || !peer[0].Equal(second.Leaf) {
			t.Fatalf("after renewal: %v", err)
		}
	})

	t.Run("enrolment without a client certificate", func(t *testing.T) {
		if _, err := handshake(t, TLSConfig(roots, "gw.example.net", nil), serverConfig(t, ca, nil, 0, "gw.example.net")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("no identity yet sends no certificate", func(t *testing.T) {
		var id Identity
		// In TLS 1.3 the client may finish before the server rejects it, so
		// only the server's view is checked: peer is set only when the
		// server's handshake (which requires a certificate) succeeded.
		peer, _ := handshake(t, TLSConfig(roots, "gw.example.net", &id), serverConfig(t, ca, clientCAs, 0, "gw.example.net"))
		if peer != nil {
			t.Fatal("server accepted a client certificate that was never set")
		}
	})

	t.Run("server name is checked", func(t *testing.T) {
		_, err := handshake(t, TLSConfig(roots, "gw.example.net", nil), serverConfig(t, ca, nil, 0, "other.example.net"))
		var hErr x509.HostnameError
		if !errors.As(err, &hErr) {
			t.Fatalf("err = %v, want a hostname error", err)
		}
	})

	t.Run("only the pinned roots are trusted", func(t *testing.T) {
		other := newCA(t, "someone else")
		_, err := handshake(t, TLSConfig(roots, "gw.example.net", nil), serverConfig(t, other, nil, 0, "gw.example.net"))
		var uErr x509.UnknownAuthorityError
		if !errors.As(err, &uErr) {
			t.Fatalf("err = %v, want an unknown authority error", err)
		}
	})

	t.Run("TLS 1.2 is refused", func(t *testing.T) {
		_, err := handshake(t, TLSConfig(roots, "gw.example.net", nil), serverConfig(t, ca, nil, tls.VersionTLS12, "gw.example.net"))
		if err == nil || !strings.Contains(err.Error(), "protocol version") {
			t.Fatalf("err = %v, want a protocol version error", err)
		}
	})
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	for _, mode := range []os.FileMode{0o600, 0o644, 0o400} {
		if err := WriteFileAtomic(p, []byte("data-"+mode.String()), mode); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("mode = %v, %v; want %o", fi, err, mode)
		}
		if raw, _ := os.ReadFile(p); string(raw) != "data-"+mode.String() {
			t.Fatalf("content = %q", raw)
		}
	}
	assertOnlyFiles(t, dir, "f")

	// Renaming onto a directory fails; the temporary file is removed.
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "d"), []byte("x"), 0o600); err == nil {
		t.Fatal("WriteFileAtomic over a directory succeeded")
	}
	assertOnlyFiles(t, dir, "d", "f")
}
