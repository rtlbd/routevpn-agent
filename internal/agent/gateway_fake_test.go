package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/url"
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

// gatewayName is the name in the fake gateway's server certificate.
const gatewayName = "gateway.routevpn.test"

// testCA is a throwaway CA for the gateway's server certificate and node
// client certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool

	mu     sync.Mutex
	serial int64
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "RouteVPN Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: k, pool: pool, serial: 1}
}

func (ca *testCA) sign(tmpl *x509.Certificate, pub any) ([]byte, error) {
	ca.mu.Lock()
	ca.serial++
	tmpl.SerialNumber = big.NewInt(ca.serial)
	ca.mu.Unlock()
	return x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
}

func (ca *testCA) serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.sign(&x509.Certificate{Subject: pkix.Name{CommonName: gatewayName}, DNSNames: []string{gatewayName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// clientDER issues a node client certificate for pub.
func (ca *testCA) clientDER(pub any, nodeID string, notBefore, notAfter time.Time) ([]byte, error) {
	u, _ := url.Parse("urn:routevpn:node:" + nodeID)
	return ca.sign(&x509.Certificate{Subject: pkix.Name{CommonName: nodeID}, URIs: []*url.URL{u},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, pub)
}

// fromCSR issues a client certificate for a CSR (its signature checked).
func (ca *testCA) fromCSR(csrDER []byte, nodeID string, notBefore, notAfter time.Time) ([]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	return ca.clientDER(csr.PublicKey, nodeID, notBefore, notAfter)
}

// identityCert makes a node key and certificate as enrolment would.
func (ca *testCA) identityCert(t *testing.T, nodeID string, notBefore, notAfter time.Time) *tls.Certificate {
	t.Helper()
	k, err := identity.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.clientDER(&k.PublicKey, nodeID, notBefore, notAfter)
	if err != nil {
		t.Fatal(err)
	}
	c, err := identity.Build(k, der, [][]byte{ca.cert.Raw})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func serialOf(c *tls.Certificate) string { return c.Leaf.SerialNumber.String() }

// gwSession is one open Connect stream on the fake gateway.
type gwSession struct {
	serial string
	send   chan *agentv1.ConnectResponse
	recv   chan *agentv1.ConnectRequest
	end    chan error
}

type hbRecord struct {
	req     *agentv1.HeartbeatRequest
	serial  string
	version uint16
}

// fakeGateway is an in-process node gateway: TLS 1.3, a client certificate
// verified when given and required for every call but RegisterNode, as the
// Core's nodegw does.
type fakeGateway struct {
	agentv1.UnimplementedAgentServiceServer
	ca         *testCA
	addr       string
	renewAfter time.Time
	interval   time.Duration

	mu         sync.Mutex
	revoked    map[string]bool
	heartbeats []hbRecord
	renewals   []string // serial that asked
	sessions   chan *gwSession
}

type serialKey struct{}

func startGateway(t *testing.T, ca *testCA) *fakeGateway {
	t.Helper()
	g := &fakeGateway{ca: ca, revoked: map[string]bool{}, sessions: make(chan *gwSession, 16),
		renewAfter: time.Now().Add(48 * time.Hour).Truncate(time.Second), interval: 15 * time.Second}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.serverCert(t)},
		ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: ca.pool, NextProtos: []string{"h2"}}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)),
		grpc.ChainUnaryInterceptor(g.unary), grpc.ChainStreamInterceptor(g.stream))
	agentv1.RegisterAgentServiceServer(srv, g)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g.addr = ln.Addr().String()
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return g
}

func tlsState(ctx context.Context) (tls.ConnectionState, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return tls.ConnectionState{}, false
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	return ti.State, ok
}

// authenticate returns the verified client certificate's serial.
func (g *fakeGateway) authenticate(ctx context.Context) (string, error) {
	st, ok := tlsState(ctx)
	if !ok || len(st.VerifiedChains) == 0 || len(st.VerifiedChains[0]) == 0 {
		return "", status.Error(codes.Unauthenticated, "a client certificate is required")
	}
	serial := st.VerifiedChains[0][0].SerialNumber.String()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.revoked[serial] {
		return "", status.Error(codes.Unauthenticated, "client certificate not accepted")
	}
	return serial, nil
}

func (g *fakeGateway) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	if info.FullMethod == agentv1.AgentService_RegisterNode_FullMethodName {
		return h(ctx, req)
	}
	serial, err := g.authenticate(ctx)
	if err != nil {
		return nil, err
	}
	return h(context.WithValue(ctx, serialKey{}, serial), req)
}

type authedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (a *authedStream) Context() context.Context { return a.ctx }

func (g *fakeGateway) stream(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
	serial, err := g.authenticate(ss.Context())
	if err != nil {
		return err
	}
	return h(srv, &authedStream{ServerStream: ss, ctx: context.WithValue(ss.Context(), serialKey{}, serial)})
}

func (g *fakeGateway) revoke(serial string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.revoked[serial] = true
}

func (g *fakeGateway) Heartbeat(ctx context.Context, req *agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
	st, _ := tlsState(ctx)
	g.mu.Lock()
	g.heartbeats = append(g.heartbeats, hbRecord{req: req, serial: ctx.Value(serialKey{}).(string), version: st.Version})
	g.mu.Unlock()
	return &agentv1.HeartbeatResponse{ServerTime: timestamppb.Now(), HeartbeatInterval: durationpb.New(g.interval),
		AdminState: agentv1.AdminState_ADMIN_STATE_ENABLED, CertificateRenewAfter: timestamppb.New(g.renewAfter)}, nil
}

func (g *fakeGateway) Heartbeats() []hbRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]hbRecord(nil), g.heartbeats...)
}

func (g *fakeGateway) RenewCertificate(ctx context.Context, req *agentv1.RenewCertificateRequest) (*agentv1.RenewCertificateResponse, error) {
	g.mu.Lock()
	g.renewals = append(g.renewals, ctx.Value(serialKey{}).(string))
	g.mu.Unlock()
	now := time.Now()
	der, err := g.ca.fromCSR(req.GetCsrDer(), "node-1", now.Add(-time.Minute), now.Add(72*time.Hour))
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return &agentv1.RenewCertificateResponse{Certificate: &agentv1.IssuedCertificate{CertificateDer: der,
		ChainDer: [][]byte{g.ca.cert.Raw}, NotAfter: timestamppb.New(now.Add(72 * time.Hour)), RenewAfter: timestamppb.New(g.renewAfter)}}, nil
}

func (g *fakeGateway) Connect(stream grpc.BidiStreamingServer[agentv1.ConnectRequest, agentv1.ConnectResponse]) error {
	ctx := stream.Context()
	s := &gwSession{serial: ctx.Value(serialKey{}).(string), send: make(chan *agentv1.ConnectResponse, 16),
		recv: make(chan *agentv1.ConnectRequest, 256), end: make(chan error, 1)}
	g.sessions <- s
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				return
			}
			select {
			case s.recv <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		select {
		case m := <-s.send:
			if err := stream.Send(m); err != nil {
				return err
			}
		case err := <-s.end:
			return err
		case <-ctx.Done():
			return nil
		}
	}
}

const waitFor = 10 * time.Second

func (g *fakeGateway) nextSession(t *testing.T) *gwSession {
	t.Helper()
	select {
	case s := <-g.sessions:
		return s
	case <-time.After(waitFor):
		t.Fatal("no Connect stream opened")
		return nil
	}
}

// next returns the next message the Agent sent on the stream.
func (s *gwSession) next(t *testing.T) *agentv1.ConnectRequest {
	t.Helper()
	select {
	case m := <-s.recv:
		return m
	case <-time.After(waitFor):
		t.Fatal("no message from the Agent")
		return nil
	}
}

// nextResult skips events until a command result arrives.
func (s *gwSession) nextResult(t *testing.T) *agentv1.CommandResult {
	t.Helper()
	for {
		if r := s.next(t).GetResult(); r != nil {
			return r
		}
	}
}

// dial connects to the gateway as the Agent does.
func (g *fakeGateway) dial(t *testing.T, id *identity.Identity) *gateway.Conn {
	t.Helper()
	conn, err := gateway.Dial(g.addr, identity.TLSConfig(g.ca.pool, gatewayName, id))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// fakeClient is an in-memory AgentServiceClient for loop tests.
type fakeClient struct {
	mu        sync.Mutex
	heartbeat func(*agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error)
	renew     func([]byte) (*agentv1.RenewCertificateResponse, error)
	connect   func() (agentv1.AgentService_ConnectClient, error)
	hbReqs    []*agentv1.HeartbeatRequest
}

func (f *fakeClient) RegisterNode(context.Context, *agentv1.RegisterNodeRequest, ...grpc.CallOption) (*agentv1.RegisterNodeResponse, error) {
	return nil, errors.New("not used")
}

func (f *fakeClient) RenewCertificate(_ context.Context, in *agentv1.RenewCertificateRequest, _ ...grpc.CallOption) (*agentv1.RenewCertificateResponse, error) {
	return f.renew(in.GetCsrDer())
}

func (f *fakeClient) Heartbeat(_ context.Context, in *agentv1.HeartbeatRequest, _ ...grpc.CallOption) (*agentv1.HeartbeatResponse, error) {
	f.mu.Lock()
	f.hbReqs = append(f.hbReqs, in)
	f.mu.Unlock()
	return f.heartbeat(in)
}

func (f *fakeClient) Connect(context.Context, ...grpc.CallOption) (agentv1.AgentService_ConnectClient, error) {
	return f.connect()
}

func fakeConn(c *fakeClient) *gateway.Conn { return &gateway.Conn{Client: c} }
