package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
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
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/agent"
	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/sealing"
)

const (
	gatewayName = "gateway.routevpn.test"
	testToken   = "rvn_enrol_test-token-not-a-secret"
	testNodeID  = "0190c0de-0000-7000-8000-0000000000aa"
	helperEnv   = "ROUTEVPN_AGENT_TEST_HELPER"
)

// TestHelperProcess runs main() with the arguments after "--" when the
// test binary is started by runMain.
func TestHelperProcess(t *testing.T) {
	if os.Getenv(helperEnv) != "1" {
		t.Skip("helper process")
	}
	i := slices.Index(os.Args, "--")
	os.Args = append([]string{"routevpn-agent"}, os.Args[i+1:]...)
	main()
	os.Exit(0)
}

func runMain(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), helperEnv+"=1")
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

// --- a fake node gateway (enrolment only) ---------------------------------------

type fakeCore struct {
	agentv1.UnimplementedAgentServiceServer
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caFile string
	addr   string
	nodeID string // answered instead of testNodeID when set

	mu       sync.Mutex
	requests []*agentv1.RegisterNodeRequest
	withCert []bool
}

func startCore(t *testing.T) *fakeCore {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "RouteVPN Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	c := &fakeCore{caCert: ca, caKey: k, caFile: filepath.Join(t.TempDir(), "core-ca.pem")}
	if err := os.WriteFile(c.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sder := c.sign(t, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{gatewayName},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &sk.PublicKey)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{sder}, PrivateKey: sk}},
		ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool, NextProtos: []string{"h2"}}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)))
	agentv1.RegisterAgentServiceServer(srv, c)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c.addr = ln.Addr().String()
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return c
}

func (c *fakeCore) sign(t *testing.T, tmpl *x509.Certificate, pub any) []byte {
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.caCert, pub, c.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (c *fakeCore) RegisterNode(ctx context.Context, req *agentv1.RegisterNodeRequest) (*agentv1.RegisterNodeResponse, error) {
	hasCert := false
	if p, ok := peer.FromContext(ctx); ok {
		if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			hasCert = len(ti.State.PeerCertificates) > 0
		}
	}
	c.mu.Lock()
	c.requests = append(c.requests, req)
	c.withCert = append(c.withCert, hasCert)
	c.mu.Unlock()
	if req.GetEnrolmentToken() != testToken {
		return nil, status.Error(codes.Unauthenticated, "invalid or expired enrolment token")
	}
	csr, err := x509.ParseCertificateRequest(req.GetCsrDer())
	if err != nil || csr.CheckSignature() != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid csr")
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{CommonName: testNodeID}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, c.caCert, csr.PublicKey, c.caKey)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	nodeID := testNodeID
	if c.nodeID != "" {
		nodeID = c.nodeID
	}
	return &agentv1.RegisterNodeResponse{NodeId: nodeID, Certificate: &agentv1.IssuedCertificate{CertificateDer: der,
		ChainDer: [][]byte{c.caCert.Raw}, NotAfter: timestamppb.New(time.Now().Add(30 * 24 * time.Hour))}}, nil
}

func (c *fakeCore) Requests() []*agentv1.RegisterNodeRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*agentv1.RegisterNodeRequest(nil), c.requests...)
}

// --- fixtures ---------------------------------------------------------------------

type fixture struct {
	core  *fakeCore
	cfg   string
	state string
	dir   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{core: startCore(t), dir: t.TempDir()}
	f.state = filepath.Join(f.dir, "state")
	f.cfg = filepath.Join(f.dir, "agent.conf")
	conf := "CORE_ADDR=" + f.core.addr + "\nCORE_SERVER_NAME=" + gatewayName + "\nCORE_CA_FILE=" + f.core.caFile +
		"\nXUI_URL=http://127.0.0.1:1/panel\nXUI_TOKEN_FILE=" + filepath.Join(f.dir, "no-xui-token") + "\nSTATE_DIR=" + f.state + "\n"
	if err := os.WriteFile(f.cfg, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) tokenFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(f.dir, "token")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// capture replaces os.Stdout (and os.Stdin with stdin) while fn runs.
func capture(t *testing.T, stdin string, fn func()) string {
	t.Helper()
	dir := t.TempDir()
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "stdin")
	if err := os.WriteFile(in, []byte(stdin), 0o600); err != nil {
		t.Fatal(err)
	}
	inF, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldIn, oldErr := os.Stdout, os.Stdin, os.Stderr
	os.Stdout, os.Stdin, os.Stderr = out, inF, out
	defer func() {
		os.Stdout, os.Stdin, os.Stderr = oldOut, oldIn, oldErr
		_ = inF.Close()
	}()
	fn()
	_ = out.Close()
	raw, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (f *fixture) checkEnrolled(t *testing.T) {
	t.Helper()
	n, err := identity.LoadNode(f.state)
	if err != nil {
		t.Fatal(err)
	}
	if n.NodeID != testNodeID || n.CoreAddr != f.core.addr || n.EnrolledAt.IsZero() {
		t.Errorf("node = %+v", n)
	}
	cert, err := identity.Load(f.state)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.core.caCert)
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("saved certificate does not verify: %v", err)
	}
	for _, name := range []string{"identity.pem", "node.json"} {
		fi, err := os.Stat(filepath.Join(f.state, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v mode %v", name, err, fi.Mode())
		}
	}
	if fi, err := os.Stat(f.state); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode: %v", err)
	}
}

// --- tests ---------------------------------------------------------------------------

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "--version", "-v"} {
		out, errOut, code := runMain(t, "", arg)
		if code != 0 || out != version+"\n" || errOut != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", arg, code, out, errOut)
		}
	}
	if version != "0.1.0" {
		t.Errorf("default version = %q", version)
	}
}

func TestUsageAndUnknownCommand(t *testing.T) {
	if out, _, code := runMain(t, "", "help"); code != 0 || !strings.Contains(out, "usage: routevpn-agent") {
		t.Errorf("help: exit %d, %q", code, out)
	}
	if _, errOut, code := runMain(t, ""); code != 2 || !strings.Contains(errOut, "usage:") {
		t.Errorf("no command: exit %d, %q", code, errOut)
	}
	if _, errOut, code := runMain(t, "", "frobnicate"); code != 2 || !strings.Contains(errOut, `unknown command "frobnicate"`) {
		t.Errorf("unknown command: exit %d, %q", code, errOut)
	}
}

func TestEnrollFromFile(t *testing.T) {
	f := newFixture(t)
	var err error
	out := capture(t, "", func() {
		err = enroll([]string{"--config", f.cfg, "--token-file", f.tokenFile(t, "  "+testToken+"\n")})
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if !strings.Contains(out, "Enrolled as node "+testNodeID) {
		t.Errorf("output = %q", out)
	}
	f.checkEnrolled(t)
	reqs := f.core.Requests()
	if len(reqs) != 1 {
		t.Fatalf("Register calls = %d", len(reqs))
	}
	r := reqs[0]
	if r.GetEnrolmentToken() != testToken || r.GetAgentVersion() != version || !slices.Equal(r.GetCapabilities(), []string{agent.CapPeers}) {
		t.Errorf("request = %v", r)
	}
	if f.core.withCert[0] {
		t.Error("a client certificate was presented for enrolment")
	}
	// The private key never left the node: the CSR holds only the public key.
	csr, err := x509.ParseCertificateRequest(r.GetCsrDer())
	if err != nil {
		t.Fatal(err)
	}
	saved, _ := identity.Load(f.state)
	if !saved.PrivateKey.(*ecdsa.PrivateKey).PublicKey.Equal(csr.PublicKey) {
		t.Error("the certificate is not for the CSR's key")
	}
}

func TestEnrollFromStdin(t *testing.T) {
	f := newFixture(t)
	var err error
	out := capture(t, testToken+"\n", func() { err = enroll([]string{"--config", f.cfg}) })
	if err != nil {
		t.Fatalf("enroll: %v (%s)", err, out)
	}
	// Piped (not a terminal): no prompt, and the token is never echoed.
	if strings.Contains(out, "Enrolment token") || strings.Contains(out, testToken) {
		t.Errorf("prompt or token in the output: %q", out)
	}
	f.checkEnrolled(t)

	// Without a trailing newline (EOF) too.
	f2 := newFixture(t)
	capture(t, testToken, func() { err = enroll([]string{"--config", f2.cfg}) })
	if err != nil {
		t.Fatalf("enroll without a newline: %v", err)
	}
	f2.checkEnrolled(t)
}

func TestEnrollRefusesNonToken(t *testing.T) {
	f := newFixture(t)
	for _, tok := range []string{"hunter2", "", "rvn_session_abc", "RVN_ENROL_abc"} {
		var err error
		capture(t, "", func() { err = enroll([]string{"--config", f.cfg, "--token-file", f.tokenFile(t, tok)}) })
		if err == nil || !strings.Contains(err.Error(), "start with rvn_enrol_") {
			t.Errorf("token %q from a file: %v", tok, err)
		}
		capture(t, tok+"\n", func() { err = enroll([]string{"--config", f.cfg}) })
		if err == nil || !strings.Contains(err.Error(), "start with rvn_enrol_") {
			t.Errorf("token %q from stdin: %v", tok, err)
		}
	}
	if n := len(f.core.Requests()); n != 0 {
		t.Errorf("the Core was contacted %d times", n)
	}
	if _, err := os.Stat(f.state); !os.IsNotExist(err) {
		t.Errorf("state written: %v", err)
	}
}

func TestEnrollRefusesTokenOnCommandLine(t *testing.T) {
	f := newFixture(t)
	// As an argument: refused, and standard input is not read instead.
	var err error
	capture(t, testToken+"\n", func() { err = enroll([]string{"--config", f.cfg, testToken}) })
	if err == nil || !strings.Contains(err.Error(), "command line") {
		t.Errorf("token as an argument: %v", err)
	}
	// As a flag: there is no such flag.
	for _, args := range [][]string{{"--token", testToken}, {"--token=" + testToken}, {"-token", testToken}} {
		_, errOut, code := runMain(t, testToken+"\n", append([]string{"enroll", "--config", f.cfg}, args...)...)
		if code == 0 || !strings.Contains(errOut, "flag provided but not defined") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut)
		}
	}
	if n := len(f.core.Requests()); n != 0 {
		t.Errorf("the Core was contacted %d times", n)
	}
	if _, err := identity.LoadNode(f.state); err == nil {
		t.Error("enrolled with a token from the command line")
	}
}

func TestEnrollRefusesReenrolmentWithoutForce(t *testing.T) {
	f := newFixture(t)
	if err := os.MkdirAll(f.state, 0o700); err != nil {
		t.Fatal(err)
	}
	prev := identity.Node{NodeID: "old-node", CoreAddr: "old:9443", EnrolledAt: time.Now().Add(-time.Hour).UTC()}
	if err := identity.SaveNode(f.state, prev); err != nil {
		t.Fatal(err)
	}
	var err error
	capture(t, testToken+"\n", func() {
		err = enroll([]string{"--config", f.cfg, "--token-file", f.tokenFile(t, testToken)})
	})
	if err == nil || !strings.Contains(err.Error(), "already enrolled") || !strings.Contains(err.Error(), "--force") {
		t.Errorf("re-enrolment without --force: %v", err)
	}
	if n, _ := identity.LoadNode(f.state); n.NodeID != "old-node" {
		t.Error("the enrolment was replaced")
	}
	if len(f.core.Requests()) != 0 {
		t.Error("the Core was contacted")
	}

	capture(t, "", func() {
		err = enroll([]string{"--config", f.cfg, "--force", "--token-file", f.tokenFile(t, testToken)})
	})
	if err != nil {
		t.Fatalf("re-enrolment with --force: %v", err)
	}
	f.checkEnrolled(t)
}

func TestEnrollRefusedByCore(t *testing.T) {
	f := newFixture(t)
	var err error
	capture(t, "", func() {
		err = enroll([]string{"--config", f.cfg, "--token-file", f.tokenFile(t, "rvn_enrol_expired")})
	})
	if err == nil || !strings.Contains(err.Error(), "enrolment refused by the Core") || status.Code(errors.Unwrap(err)) != codes.Unauthenticated {
		t.Errorf("enroll = %v", err)
	}
	if _, err := identity.LoadNode(f.state); err == nil {
		t.Error("node.json written after a refusal")
	}
	if _, err := identity.Load(f.state); err == nil {
		t.Error("identity written after a refusal")
	}
}

func TestEnrollConfigErrors(t *testing.T) {
	var err error
	capture(t, "", func() { err = enroll([]string{"--config", filepath.Join(t.TempDir(), "missing.conf")}) })
	if err == nil || !strings.Contains(err.Error(), "config") {
		t.Errorf("missing config: %v", err)
	}
	f := newFixture(t)
	if err := os.WriteFile(f.core.caFile, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	capture(t, "", func() { err = enroll([]string{"--config", f.cfg, "--token-file", f.tokenFile(t, testToken)}) })
	if err == nil || !strings.Contains(err.Error(), "no PEM certificates") {
		t.Errorf("bad CA bundle: %v", err)
	}
}

func TestStatus(t *testing.T) {
	f := newFixture(t)
	var err error
	out := capture(t, "", func() { err = statusCmd([]string{"--config", f.cfg}) })
	if err != nil || out != "Not enrolled.\n" {
		t.Errorf("status before enrolment: %v %q", err, out)
	}
	capture(t, "", func() { err = enroll([]string{"--config", f.cfg, "--token-file", f.tokenFile(t, testToken)}) })
	if err != nil {
		t.Fatal(err)
	}
	out = capture(t, "", func() { err = statusCmd([]string{"--config", f.cfg}) })
	if err != nil || !strings.Contains(out, "Node:        "+testNodeID) || !strings.Contains(out, "Certificate: valid until") ||
		!strings.Contains(out, "Sealing key: none yet") {
		t.Errorf("status: %v %q", err, out)
	}
	if _, _, err := sealing.LoadOrCreate(f.state); err != nil {
		t.Fatal(err)
	}
	out = capture(t, "", func() { err = statusCmd([]string{"--config", f.cfg}) })
	if err != nil || !strings.Contains(out, "Sealing key: present") {
		t.Errorf("status with a sealing key: %v %q", err, out)
	}
}

func TestRunNotEnrolled(t *testing.T) {
	f := newFixture(t)
	var err error
	capture(t, "", func() { err = run([]string{"--config", f.cfg}) })
	if err == nil || !strings.Contains(err.Error(), "not enrolled") {
		t.Errorf("run = %v", err)
	}
}

func TestEnrollRefusesAnInvalidNodeID(t *testing.T) {
	f := newFixture(t)
	f.core.nodeID = "\x1b]0;owned\x07not-a-uuid"
	err := enroll([]string{"--config", f.cfg, "--token-file", f.tokenFile(t, testToken)})
	if err == nil || !strings.Contains(err.Error(), "invalid node ID") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.state, "node.json")); err == nil {
		t.Fatal("node.json written for an invalid node ID")
	}
}

func TestCleanRemovesTerminalControls(t *testing.T) {
	for in, want := range map[string]string{
		"plain text":                   "plain text",
		"red \x1b[31mtext\x1b[0m":      "red  [31mtext [0m",
		"title \x1b]0;owned\x07 bell":  "title  ]0;owned  bell",
		"two\nlines\r":                 "two lines ",
		"bad \xff utf8":                "bad   utf8",
		"unicode ok: Привет, 你好, café": "unicode ok: Привет, 你好, café",
	} {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
}

// create-inbound checks its arguments before it reads the configuration or
// talks to 3x-ui.
func TestCreateInboundArguments(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.conf")
	for _, tc := range []struct {
		args []string
		err  string
	}{
		{[]string{"--subnet", "10.70.0.0/16"}, "--port must be 1-65535"},
		{[]string{"--port", "70000", "--subnet", "10.70.0.0/16"}, "--port must be 1-65535"},
		{[]string{"--port", "51820"}, "--subnet: subnet \"\" is not a CIDR prefix"},
		{[]string{"--port", "51820", "--subnet", "8.8.8.0/24"}, "must be inside 10.0.0.0/8"},
		{[]string{"--port", "51820", "--subnet", "10.70.0.1/16"}, "use the network address 10.70.0.0/16"},
		{[]string{"--port", "51820", "--subnet", "10.70.0.0/30"}, "/16 to /29"},
		{[]string{"--port", "51820", "--subnet", "10.70.0.0/16", "extra"}, "unexpected arguments"},
		{[]string{"--port", "51820", "--subnet", "10.70.0.0/16"}, "missing.conf"},
	} {
		_, errOut, code := runMain(t, "", append([]string{"create-inbound", "--config", missing}, tc.args...)...)
		if code != 1 || !strings.Contains(errOut, tc.err) {
			t.Errorf("%v: exit %d, %q; want %q", tc.args, code, errOut, tc.err)
		}
	}
	if out, _, _ := runMain(t, "", "help"); !strings.Contains(out, "create-inbound --port N --subnet CIDR") {
		t.Errorf("usage does not list create-inbound: %q", out)
	}
}

func TestEnginesHint(t *testing.T) {
	for _, tc := range []struct {
		engines map[string]int
		awg     int
		want    string
	}{
		{nil, 1, ""},
		{nil, 2, "3x-ui has 2 AmneziaWG inbounds: list the RouteVPN ones in ENGINES in agent.conf (for example ENGINES=default=51820)"},
		{map[string]int{"default": 51820}, 2, ""},
		{map[string]int{"default": 51820, "alt": 51821}, 3, ""},
		{map[string]int{"default": 51821}, 2, "ENGINES in agent.conf does not list port 51820 (default=51821)"},
	} {
		got := enginesHint(&config.Config{Engines: tc.engines}, "agent.conf", 51820, tc.awg)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%v, %d: %q, want %q", tc.engines, tc.awg, got, tc.want)
		}
	}
}
