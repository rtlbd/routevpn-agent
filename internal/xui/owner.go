package xui

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ErrUntrustedPanel: the socket on the panel's port is not owned by the
// panel's user. Any local program can listen on a free port above 1024
// (while 3x-ui restarts, say); the API token is never sent to it.
var ErrUntrustedPanel = errors.New("3x-ui: the panel's port is held by another program")

// Option configures a Client.
type Option func(*Client)

// WithPanelOwner sets the user ID that must own the panel's socket (0, root,
// by default: 3x-ui runs as root). Tests use it with their own user ID.
func WithPanelOwner(uid uint32) Option { return func(c *Client) { c.ownerUID = uid } }

// WithServerName sets the panel's own name: the Host header of every
// request (3x-ui's domain check) and, for https, the name its certificate
// must carry. roots verifies that certificate (nil: the system's roots).
func WithServerName(name string, roots *x509.CertPool) Option {
	return func(c *Client) { c.serverName, c.roots = name, roots }
}

// withProcNet points the socket check at another /proc/net (tests).
func withProcNet(dir string) Option { return func(c *Client) { c.procNet = dir } }

// dialChecked connects and then checks who owns the other end of the new
// connection, before anything (the token included) is written to it.
func (c *Client) dialChecked(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if err := c.checkPeer(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Client) checkPeer(conn net.Conn) error {
	local, ok1 := addrPort(conn.LocalAddr())
	remote, ok2 := addrPort(conn.RemoteAddr())
	if !ok1 || !ok2 {
		return fmt.Errorf("%w: not a TCP connection", ErrUntrustedPanel)
	}
	// The server's side of this very connection: local = the panel's
	// address, remote = ours. Its owner is the listening program's user.
	// It is listed once the handshake completed; a short retry covers
	// the kernel publishing it.
	var uid uint32
	var found bool
	var err error
	for i := 0; i < 5; i++ {
		if uid, found, err = socketOwner(c.procNet, remote, local); err != nil || found {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	switch {
	case err != nil:
		return fmt.Errorf("%w: cannot tell who holds it: %w", ErrUntrustedPanel, err)
	case !found:
		return fmt.Errorf("%w: the connection is not in %s", ErrUntrustedPanel, c.procNet)
	case uid != c.ownerUID:
		return fmt.Errorf("%w: user %d holds %s, not 3x-ui (user %d)", ErrUntrustedPanel, uid, remote, c.ownerUID)
	}
	return nil
}

func addrPort(a net.Addr) (netip.AddrPort, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := t.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// socketOwner finds the TCP socket with the given local and remote
// endpoints in procNet/tcp and procNet/tcp6 and returns its owner's uid.
func socketOwner(procNet string, local, remote netip.AddrPort) (uint32, bool, error) {
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(procNet, name)) //nolint:gosec // a fixed /proc file
		if errors.Is(err, os.ErrNotExist) && name == "tcp6" {
			continue // IPv6 disabled
		}
		if err != nil {
			return 0, false, err
		}
		uid, found, err := scanSockets(f, local, remote)
		_ = f.Close()
		if err != nil || found {
			return uid, found, err
		}
	}
	return 0, false, nil
}

func scanSockets(f *os.File, local, remote netip.AddrPort) (uint32, bool, error) {
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	first := true
	for sc.Scan() {
		if first { // the header
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		l, err1 := parseProcAddr(fields[1])
		r, err2 := parseProcAddr(fields[2])
		if err1 != nil || err2 != nil || l != local || r != remote {
			continue
		}
		uid, err := strconv.ParseUint(fields[7], 10, 32)
		if err != nil {
			return 0, false, fmt.Errorf("bad uid %q", fields[7])
		}
		return uint32(uid), true, nil
	}
	return 0, false, sc.Err()
}

// parseProcAddr decodes "0100007F:0805" (IPv4) or a 32-digit IPv6 form.
// The address is the kernel's in-memory bytes printed as 32-bit words in
// host order, which is little-endian on the supported CPUs (amd64, arm64).
func parseProcAddr(s string) (netip.AddrPort, error) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, errors.New("no port")
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, errors.New("bad address")
	}
	for i := 0; i < len(raw); i += 4 { // each 32-bit word is little-endian
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	a, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), nil
}
