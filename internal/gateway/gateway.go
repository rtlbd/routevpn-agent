// Package gateway connects to the RouteVPN Core node gateway (gRPC, TLS
// 1.3, mutual TLS once enrolled). Protocol: docs/protocol.md and the
// Core's docs/grpc/agent-protocol.md.
package gateway

import (
	"context"
	"crypto/tls"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	agentv1 "github.com/rtlbd/routevpn-agent/api/gen/go/routevpn/agent/v1"
)

// CallTimeout bounds every unary call (the gateway's own deadline is 10 s).
const CallTimeout = 10 * time.Second

// maxMessage is the gateway's message limit (4 MiB).
const maxMessage = 4 << 20

// Conn is a connection to the gateway. Reconnect replaces the underlying
// connection, so a renewed client certificate is presented at once.
type Conn struct {
	addr   string
	tlsCfg *tls.Config

	mu     sync.RWMutex
	cc     *grpc.ClientConn
	client agentv1.AgentServiceClient
}

// Dial prepares a connection (it connects lazily). tlsCfg decides whether
// a client certificate is presented.
func Dial(addr string, tlsCfg *tls.Config) (*Conn, error) {
	c := &Conn{addr: addr, tlsCfg: tlsCfg}
	cc, err := c.dial()
	if err != nil {
		return nil, err
	}
	c.cc, c.client = cc, agentv1.NewAgentServiceClient(cc)
	return c, nil
}

// FromClient wraps a client (tests use it with a fake gateway client);
// Reconnect and Close do nothing on it.
func FromClient(client agentv1.AgentServiceClient) *Conn { return &Conn{client: client} }

func (c *Conn) dial() (*grpc.ClientConn, error) {
	return grpc.NewClient(c.addr,
		grpc.WithTransportCredentials(credentials.NewTLS(c.tlsCfg)),
		// The gateway refuses client pings more often than every 10 s.
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 60 * time.Second, Timeout: 20 * time.Second, PermitWithoutStream: true}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage), grpc.MaxCallSendMsgSize(maxMessage)),
	)
}

// Reconnect replaces the connection with a new one (TLS is not
// renegotiated on an open connection, so this is how a renewed certificate
// takes effect). Calls and streams on the old connection end.
func (c *Conn) Reconnect() error {
	if c.addr == "" {
		return nil
	}
	cc, err := c.dial()
	if err != nil {
		return err
	}
	c.mu.Lock()
	old := c.cc
	c.cc, c.client = cc, agentv1.NewAgentServiceClient(cc)
	c.mu.Unlock()
	return old.Close()
}

func (c *Conn) current() agentv1.AgentServiceClient {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.client
}

// Close closes the connection.
func (c *Conn) Close() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.cc == nil {
		return nil
	}
	return c.cc.Close()
}

// Register enrols the node with a one-time token.
func (c *Conn) Register(ctx context.Context, req *agentv1.RegisterNodeRequest) (*agentv1.RegisterNodeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return c.current().RegisterNode(ctx, req)
}

// Heartbeat reports the node's state.
func (c *Conn) Heartbeat(ctx context.Context, req *agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return c.current().Heartbeat(ctx, req)
}

// Renew obtains a certificate for a new key.
func (c *Conn) Renew(ctx context.Context, csr []byte) (*agentv1.RenewCertificateResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return c.current().RenewCertificate(ctx, &agentv1.RenewCertificateRequest{CsrDer: csr})
}

// Connect opens the command stream; it lives until ctx ends or the stream
// fails.
func (c *Conn) Connect(ctx context.Context) (agentv1.AgentService_ConnectClient, error) {
	return c.current().Connect(ctx)
}
