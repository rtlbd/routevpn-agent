// Package gateway connects to the RouteVPN Core node gateway (gRPC, TLS
// 1.3, mutual TLS once enrolled). Protocol: docs/protocol.md and the
// Core's docs/grpc/agent-protocol.md.
package gateway

import (
	"context"
	"crypto/tls"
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

// Conn is a connection to the gateway.
type Conn struct {
	cc     *grpc.ClientConn
	Client agentv1.AgentServiceClient
}

// Dial prepares a connection (it connects lazily). tlsCfg decides whether
// a client certificate is presented.
func Dial(addr string, tlsCfg *tls.Config) (*Conn, error) {
	cc, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		// The gateway refuses client pings more often than every 10 s.
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 60 * time.Second, Timeout: 20 * time.Second, PermitWithoutStream: true}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxMessage), grpc.MaxCallSendMsgSize(maxMessage)),
	)
	if err != nil {
		return nil, err
	}
	return &Conn{cc: cc, Client: agentv1.NewAgentServiceClient(cc)}, nil
}

// Close closes the connection.
func (c *Conn) Close() error { return c.cc.Close() }

// Register enrols the node with a one-time token.
func (c *Conn) Register(ctx context.Context, req *agentv1.RegisterNodeRequest) (*agentv1.RegisterNodeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return c.Client.RegisterNode(ctx, req)
}

// Heartbeat reports the node's state.
func (c *Conn) Heartbeat(ctx context.Context, req *agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return c.Client.Heartbeat(ctx, req)
}

// Renew obtains a certificate for a new key.
func (c *Conn) Renew(ctx context.Context, csr []byte) (*agentv1.RenewCertificateResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return c.Client.RenewCertificate(ctx, &agentv1.RenewCertificateRequest{CsrDer: csr})
}

// Connect opens the command stream; it lives until ctx ends or the stream
// fails.
func (c *Conn) Connect(ctx context.Context) (agentv1.AgentService_ConnectClient, error) {
	return c.Client.Connect(ctx)
}
