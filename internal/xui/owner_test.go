package xui

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestParseProcAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:0805":                         "127.0.0.1:2053",
		"00000000:0050":                         "0.0.0.0:80",
		"0101A8C0:D431":                         "192.168.1.1:54321",
		"00000000000000000000000001000000:0805": "[::1]:2053",
		"0000000000000000FFFF00000100007F:0805": "127.0.0.1:2053", // v4-mapped
		"B80D0120000000000000000001000000:01BB": "[2001:db8::1]:443",
	} {
		got, err := parseProcAddr(in)
		if err != nil || got != netip.MustParseAddrPort(want) {
			t.Errorf("parseProcAddr(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0100007F", "0100007F:XYZ", "01007F:0805", "zz00007F:0805", "0100007F:10000"} {
		if _, err := parseProcAddr(bad); err == nil {
			t.Errorf("parseProcAddr(%q) accepted", bad)
		}
	}
}

func TestSocketOwnerFromFixture(t *testing.T) {
	dir := t.TempDir()
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0805 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0805 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1001        0 2 1 0000000000000000 20 4 30 10 -1
   2: 0100007F:D431 0100007F:0805 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 20 4 30 10 -1
`
	if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte(tcp), 0o600); err != nil {
		t.Fatal(err)
	}
	panel := netip.MustParseAddrPort("127.0.0.1:2053")
	us := netip.MustParseAddrPort("127.0.0.1:54321")
	uid, found, err := socketOwner(dir, panel, us) // no tcp6 file: IPv6 disabled
	if err != nil || !found || uid != 1001 {
		t.Fatalf("uid %d found %v err %v: the listening socket's line must not match, the connection's must", uid, found, err)
	}
	if _, found, _ := socketOwner(dir, panel, netip.MustParseAddrPort("127.0.0.1:1")); found {
		t.Fatal("found a connection that does not exist")
	}
	if _, _, err := socketOwner(filepath.Join(dir, "missing"), panel, us); err == nil {
		t.Fatal("a missing /proc/net/tcp is not an error")
	}
}

// listen accepts connections and records everything they send.
func listen(t *testing.T) (string, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	n := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				b, _ := io.ReadAll(c)
				mu.Lock()
				n += len(b)
				mu.Unlock()
			}()
		}
	}()
	return ln.Addr().String(), func() int { mu.Lock(); defer mu.Unlock(); return n }
}

// A socket of another user gets nothing: not the token, not a byte.
func TestTokenNeverSentToAnotherUsersSocket(t *testing.T) {
	addr, received := listen(t)
	other := uint32(os.Getuid()) + 1 //nolint:gosec // a uid fits in 32 bits
	c, err := New("http://"+addr+"/base", "secret-token", 2*time.Second, WithPanelOwner(other))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Status(context.Background())
	if !errors.Is(err, ErrUntrustedPanel) {
		t.Fatalf("err = %v, want ErrUntrustedPanel", err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := received(); n != 0 {
		t.Fatalf("the impostor received %d bytes", n)
	}
}

// The panel's own user passes: the check finds the connection.
func TestOwnSocketAccepted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		if c, err := ln.Accept(); err == nil {
			time.Sleep(200 * time.Millisecond)
			_ = c.Close()
		}
	}()
	c, _ := New("http://"+ln.Addr().String(), "t", time.Second, testOwner())
	conn, err := c.dialChecked(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("own socket refused: %v", err)
	}
	_ = conn.Close()
}

func TestNoProcNetRefuses(t *testing.T) {
	addr, received := listen(t)
	c, _ := New("http://"+addr, "secret-token", time.Second, testOwner(), withProcNet(filepath.Join(t.TempDir(), "none")))
	if _, err := c.Status(context.Background()); !errors.Is(err, ErrUntrustedPanel) {
		t.Fatalf("err = %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if received() != 0 {
		t.Fatal("sent without being able to check")
	}
}
