package gateway_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
	"github.com/rtlbd/routevpn-agent/internal/gateway"
	"github.com/rtlbd/routevpn-agent/internal/identity"
)

const (
	serverName = "gateway.routevpn.test"
	goodToken  = "rvn_enrol_test-token-not-a-secret"
	nodeID     = "0190c0de-0000-7000-8000-000000000001"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool

	mu     sync.Mutex
	serial int64
}

func newCA(t *testing.T, name string) *testCA {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: k, pool: pool, serial: 1}
}

func (ca *testCA) sign(t *testing.T, tmpl *x509.Certificate, pub any) []byte {
	t.Helper()
	ca.mu.Lock()
	ca.serial++
	tmpl.SerialNumber = big.NewInt(ca.serial)
	ca.mu.Unlock()
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour)
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (ca *testCA) serverCert(t *testing.T) tls.Certificate {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := ca.sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: serverName}, DNSNames: []string{serverName},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &k.PublicKey)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func (ca *testCA) clientFromCSR(t *testing.T, csrDER []byte) ([]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	return ca.sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: nodeID},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, csr.PublicKey), nil
}

type call struct {
	method   string
	serial   string // "" without a verified client certificate
	version  uint16
	deadline time.Duration // time left when the call arrived; 0 without a deadline
}

// server is a fake node gateway with the Core's rules: TLS 1.3, a client
// certificate verified when given, required for everything but
// RegisterNode.
type server struct {
	agentv1.UnimplementedAgentServiceServer
	t    *testing.T
	ca   *testCA
	addr string

	mu      sync.Mutex
	calls   []call
	streams chan grpc.BidiStreamingServer[agentv1.ConnectRequest, agentv1.ConnectResponse]
	release chan struct{}
}

func start(t *testing.T, ca *testCA, mutate func(*tls.Config)) *server {
	t.Helper()
	s := &server{t: t, ca: ca, streams: make(chan grpc.BidiStreamingServer[agentv1.ConnectRequest, agentv1.ConnectResponse], 4),
		release: make(chan struct{})}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.serverCert(t)},
		ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: ca.pool, NextProtos: []string{"h2"}}
	if mutate != nil {
		mutate(cfg)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)), grpc.ChainUnaryInterceptor(s.unary), grpc.ChainStreamInterceptor(s.stream))
	agentv1.RegisterAgentServiceServer(srv, s)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		close(s.release)
		srv.Stop()
	})
	return s
}

func (s *server) record(ctx context.Context, method string) call {
	c := call{method: method}
	if p, ok := peer.FromContext(ctx); ok {
		if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			c.version = ti.State.Version
			if len(ti.State.VerifiedChains) > 0 {
				c.serial = ti.State.VerifiedChains[0][0].SerialNumber.String()
			}
		}
	}
	if d, ok := ctx.Deadline(); ok {
		c.deadline = time.Until(d)
	}
	s.mu.Lock()
	s.calls = append(s.calls, c)
	s.mu.Unlock()
	return c
}

func (s *server) Calls() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]call(nil), s.calls...)
}

func (s *server) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	c := s.record(ctx, info.FullMethod)
	if info.FullMethod != agentv1.AgentService_RegisterNode_FullMethodName && c.serial == "" {
		return nil, status.Error(codes.Unauthenticated, "a client certificate is required")
	}
	return h(ctx, req)
}

func (s *server) stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
	if c := s.record(ss.Context(), info.FullMethod); c.serial == "" {
		return status.Error(codes.Unauthenticated, "a client certificate is required")
	}
	return h(srv, ss)
}

func (s *server) issue(csr []byte) (*agentv1.IssuedCertificate, error) {
	der, err := s.ca.clientFromCSR(s.t, csr)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid csr")
	}
	return &agentv1.IssuedCertificate{CertificateDer: der, ChainDer: [][]byte{s.ca.cert.Raw},
		NotAfter: timestamppb.New(time.Now().Add(24 * time.Hour)), RenewAfter: timestamppb.New(time.Now().Add(16 * time.Hour))}, nil
}

func (s *server) RegisterNode(_ context.Context, req *agentv1.RegisterNodeRequest) (*agentv1.RegisterNodeResponse, error) {
	if req.GetEnrolmentToken() != goodToken {
		return nil, status.Error(codes.Unauthenticated, "invalid or expired enrolment token")
	}
	ic, err := s.issue(req.GetCsrDer())
	if err != nil {
		return nil, err
	}
	return &agentv1.RegisterNodeResponse{NodeId: nodeID, Certificate: ic, HeartbeatInterval: durationpb.New(15 * time.Second)}, nil
}

func (s *server) RenewCertificate(_ context.Context, req *agentv1.RenewCertificateRequest) (*agentv1.RenewCertificateResponse, error) {
	ic, err := s.issue(req.GetCsrDer())
	if err != nil {
		return nil, err
	}
	return &agentv1.RenewCertificateResponse{Certificate: ic}, nil
}

func (s *server) Heartbeat(_ context.Context, req *agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
	if req.GetAgentVersion() == "hang" {
		<-s.release
	}
	return &agentv1.HeartbeatResponse{ServerTime: timestamppb.Now(), HeartbeatInterval: durationpb.New(20 * time.Second)}, nil
}

func (s *server) Connect(stream grpc.BidiStreamingServer[agentv1.ConnectRequest, agentv1.ConnectResponse]) error {
	s.streams <- stream
	if err := stream.Send(&agentv1.ConnectResponse{CommandId: "cmd-1", Command: &agentv1.ConnectResponse_RevokePeer{
		RevokePeer: &agentv1.RevokePeer{PeerId: "p", Generation: 1}}}); err != nil {
		return err
	}
	m, err := stream.Recv()
	if err != nil {
		return err
	}
	if m.GetResult().GetCommandId() != "cmd-1" {
		return status.Error(codes.InvalidArgument, "unexpected result")
	}
	return status.Error(codes.Aborted, "replaced by a newer stream")
}

func dial(t *testing.T, s *server, roots *x509.CertPool, name string, id *identity.Identity) *gateway.Conn {
	t.Helper()
	c, err := gateway.Dial(s.addr, identity.TLSConfig(roots, name, id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// enrol registers over an anonymous connection and returns the identity.
func enrol(t *testing.T, s *server) *identity.Identity {
	t.Helper()
	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := identity.CSR(key)
	if err != nil {
		t.Fatal(err)
	}
	c := dial(t, s, s.ca.pool, serverName, nil)
	resp, err := c.Register(context.Background(), &agentv1.RegisterNodeRequest{EnrolmentToken: goodToken, CsrDer: csr, AgentVersion: "0.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetNodeId() != nodeID {
		t.Errorf("node_id = %q", resp.GetNodeId())
	}
	cert, err := identity.Build(key, resp.GetCertificate().GetCertificateDer(), resp.GetCertificate().GetChainDer())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := identity.Save(dir, cert); err != nil {
		t.Fatal(err)
	}
	loaded, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := &identity.Identity{}
	id.Set(loaded)
	return id
}

func hbReq() *agentv1.HeartbeatRequest {
	return &agentv1.HeartbeatRequest{AgentVersion: "0.1.0", EngineStatus: agentv1.EngineStatus_ENGINE_STATUS_OK,
		Metrics: &agentv1.NodeMetrics{MemoryTotalBytes: 1}}
}

func TestRegisterWithoutClientCertificate(t *testing.T) {
	s := start(t, newCA(t, "root"), nil)
	id := enrol(t, s)
	if id.Leaf() == nil {
		t.Fatal("no identity")
	}
	calls := s.Calls()
	if len(calls) != 1 || calls[0].method != agentv1.AgentService_RegisterNode_FullMethodName || calls[0].serial != "" ||
		calls[0].version != tls.VersionTLS13 {
		t.Errorf("calls = %+v", calls)
	}
	// Unary calls carry the Agent's own deadline (the gateway's is 10 s).
	if d := calls[0].deadline; d <= 0 || d > gateway.CallTimeout {
		t.Errorf("deadline left = %s, want within %s", d, gateway.CallTimeout)
	}

	c := dial(t, s, s.ca.pool, serverName, nil)
	_, err := c.Register(context.Background(), &agentv1.RegisterNodeRequest{EnrolmentToken: "rvn_enrol_wrong", CsrDer: []byte{1}})
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("Register with a wrong token = %v", err)
	}
}

func TestHeartbeatNeedsClientCertificate(t *testing.T) {
	s := start(t, newCA(t, "root"), nil)
	anon := dial(t, s, s.ca.pool, serverName, nil)
	if _, err := anon.Heartbeat(context.Background(), hbReq()); status.Code(err) != codes.Unauthenticated {
		t.Errorf("Heartbeat without a certificate = %v", err)
	}
	stream, err := anon.Connect(context.Background())
	if err == nil {
		_, err = stream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("Connect without a certificate = %v", err)
	}
	if _, err := anon.Renew(context.Background(), []byte{1}); status.Code(err) != codes.Unauthenticated {
		t.Errorf("Renew without a certificate = %v", err)
	}

	// An identity that holds no certificate yet presents none.
	empty := dial(t, s, s.ca.pool, serverName, &identity.Identity{})
	if _, err := empty.Heartbeat(context.Background(), hbReq()); status.Code(err) != codes.Unauthenticated {
		t.Errorf("Heartbeat with an empty identity = %v", err)
	}

	id := enrol(t, s)
	c := dial(t, s, s.ca.pool, serverName, id)
	resp, err := c.Heartbeat(context.Background(), hbReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetHeartbeatInterval().AsDuration() != 20*time.Second {
		t.Errorf("response = %v", resp)
	}
	calls := s.Calls()
	last := calls[len(calls)-1]
	if last.serial != id.Leaf().SerialNumber.String() || last.version != tls.VersionTLS13 {
		t.Errorf("heartbeat call = %+v", last)
	}
}

func TestHeartbeatTimeout(t *testing.T) {
	s := start(t, newCA(t, "root"), nil)
	c := dial(t, s, s.ca.pool, serverName, enrol(t, s))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req := hbReq()
	req.AgentVersion = "hang"
	if _, err := c.Heartbeat(ctx, req); status.Code(err) != codes.DeadlineExceeded {
		t.Errorf("Heartbeat = %v, want DEADLINE_EXCEEDED", err)
	}
}

func TestConnectStream(t *testing.T) {
	s := start(t, newCA(t, "root"), nil)
	c := dial(t, s, s.ca.pool, serverName, enrol(t, s))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := c.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if cmd.GetCommandId() != "cmd-1" || cmd.GetRevokePeer() == nil {
		t.Fatalf("command = %v", cmd)
	}
	if err := stream.Send(&agentv1.ConnectRequest{Body: &agentv1.ConnectRequest_Result{Result: &agentv1.CommandResult{
		CommandId: "cmd-1", Status: agentv1.CommandStatus_COMMAND_STATUS_OK}}}); err != nil {
		t.Fatal(err)
	}
	// The stream ends with the server's status.
	if _, err := stream.Recv(); status.Code(err) != codes.Aborted {
		t.Errorf("Recv after the server closed = %v", err)
	}
	// It is not bounded by the unary call timeout.
	if calls := s.Calls(); calls[len(calls)-1].deadline != 0 {
		t.Errorf("the stream has a deadline: %+v", calls[len(calls)-1])
	}
}

func TestRenewedIdentityUsedOnNextConnection(t *testing.T) {
	s := start(t, newCA(t, "root"), nil)
	id := enrol(t, s)
	oldSerial := id.Leaf().SerialNumber.String()
	c1 := dial(t, s, s.ca.pool, serverName, id)
	if _, err := c1.Heartbeat(context.Background(), hbReq()); err != nil {
		t.Fatal(err)
	}

	key, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := identity.CSR(key)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c1.Renew(context.Background(), csr)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.Build(key, resp.GetCertificate().GetCertificateDer(), resp.GetCertificate().GetChainDer())
	if err != nil {
		t.Fatal(err)
	}
	id.Set(cert)
	newSerial := cert.Leaf.SerialNumber.String()
	calls := s.Calls()
	if renew := calls[len(calls)-1]; renew.method != agentv1.AgentService_RenewCertificate_FullMethodName || renew.serial != oldSerial {
		t.Errorf("renewal call = %+v", renew)
	}

	c2 := dial(t, s, s.ca.pool, serverName, id)
	if _, err := c2.Heartbeat(context.Background(), hbReq()); err != nil {
		t.Fatal(err)
	}
	calls = s.Calls()
	if got := calls[len(calls)-1].serial; got != newSerial || got == oldSerial {
		t.Errorf("new connection presented %s, want %s", got, newSerial)
	}
}

// The same Conn keeps presenting the old certificate (TLS is not
// renegotiated) until Reconnect.
func TestReconnectPresentsTheRenewedCertificate(t *testing.T) {
	s := start(t, newCA(t, "root"), nil)
	id := enrol(t, s)
	oldSerial := id.Leaf().SerialNumber.String()
	c := dial(t, s, s.ca.pool, serverName, id)
	last := func() string {
		if _, err := c.Heartbeat(context.Background(), hbReq()); err != nil {
			t.Fatal(err)
		}
		calls := s.Calls()
		return calls[len(calls)-1].serial
	}
	if got := last(); got != oldSerial {
		t.Fatalf("presented %s, want %s", got, oldSerial)
	}
	key, _ := identity.NewKey()
	csr, _ := identity.CSR(key)
	resp, err := c.Renew(context.Background(), csr)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.Build(key, resp.GetCertificate().GetCertificateDer(), resp.GetCertificate().GetChainDer())
	if err != nil {
		t.Fatal(err)
	}
	id.Set(cert)
	if got := last(); got != oldSerial {
		t.Fatalf("before Reconnect the open connection presented %s; the test premise is wrong", got)
	}
	if err := c.Reconnect(); err != nil {
		t.Fatal(err)
	}
	if got := last(); got != cert.Leaf.SerialNumber.String() {
		t.Fatalf("after Reconnect presented %s, want the renewed %s", got, cert.Leaf.SerialNumber)
	}
}

func TestServerVerified(t *testing.T) {
	s := start(t, newCA(t, "root"), nil)
	cases := map[string]*gateway.Conn{
		"wrong name":      dial(t, s, s.ca.pool, "other.routevpn.test", nil),
		"untrusted roots": dial(t, s, newCA(t, "another root").pool, serverName, nil),
	}
	for name, c := range cases {
		_, err := c.Register(context.Background(), &agentv1.RegisterNodeRequest{EnrolmentToken: goodToken})
		if status.Code(err) != codes.Unavailable {
			t.Errorf("%s: Register = %v, want UNAVAILABLE (handshake refused)", name, err)
		}
	}
	if len(s.Calls()) != 0 {
		t.Error("a call reached an unverified gateway")
	}
}

func TestTLS12Refused(t *testing.T) {
	s := start(t, newCA(t, "root"), func(c *tls.Config) {
		c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	})
	c := dial(t, s, s.ca.pool, serverName, nil)
	if _, err := c.Register(context.Background(), &agentv1.RegisterNodeRequest{EnrolmentToken: goodToken}); status.Code(err) != codes.Unavailable {
		t.Errorf("Register over TLS 1.2 = %v, want refused", err)
	}
	if len(s.Calls()) != 0 {
		t.Error("a call went through over TLS 1.2")
	}
}

func TestClientCertificateFromAnotherCA(t *testing.T) {
	s := start(t, newCA(t, "root"), nil)
	other := start(t, newCA(t, "other root"), nil)
	foreign := enrol(t, other) // issued by a CA the gateway does not trust
	c := dial(t, s, s.ca.pool, serverName, foreign)
	if _, err := c.Heartbeat(context.Background(), hbReq()); err == nil {
		t.Error("a certificate from another CA was accepted")
	}
	for _, cl := range s.Calls() {
		if cl.serial != "" {
			t.Errorf("verified a foreign certificate: %+v", cl)
		}
	}
}
