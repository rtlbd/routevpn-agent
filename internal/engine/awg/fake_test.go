package awg

import (
	"bufio"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// rawOp sends raw bytes to a fake engine on one connection and returns
// everything it answers until it closes or goes quiet.
func rawOp(t *testing.T, f *fakeEngine, payload string) string {
	t.Helper()
	c, err := net.Dial("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, payload); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var out strings.Builder
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		out.WriteString(line)
		if err != nil || strings.HasSuffix(out.String(), "\n\n") {
			return out.String()
		}
	}
}

func hexKey(k [32]byte) string { return hex.EncodeToString(k[:]) }

// The fake must behave as the engine does; these pin the facts the
// adapter relies on (docs/awg.md#engine-facts).
func TestFakeEngineSemantics(t *testing.T) {
	h := newHarness(t, 1)
	f := h.fake[0]
	a, b := peerKey(1), peerKey(2)

	t.Run("set applies line by line without rollback and stops at the first error", func(t *testing.T) {
		got := rawOp(t, f, "set=1\npublic_key="+hexKey(a)+"\nallowed_ip=10.200.0.5/32\nallowed_ip=bogus\npublic_key="+hexKey(b)+"\n\n")
		if !strings.HasPrefix(got, "errno=-22\n\n") {
			t.Fatalf("reply %q", got)
		}
		if ips, ok := f.peerIPs(a); !ok || len(ips) != 1 {
			t.Fatalf("the lines before the error must stay applied: %v %v", ips, ok)
		}
		if _, ok := f.peerIPs(b); ok {
			t.Fatal("lines after the error must not be applied")
		}
	})
	t.Run("re-inserting an address moves it", func(t *testing.T) {
		rawOp(t, f, "set=1\npublic_key="+hexKey(b)+"\nallowed_ip=10.200.0.5/32\n\n")
		ipsA, _ := f.peerIPs(a)
		ipsB, _ := f.peerIPs(b)
		if len(ipsA) != 0 || len(ipsB) != 1 {
			t.Fatalf("a=%v b=%v", ipsA, ipsB)
		}
	})
	t.Run("removing another peer's address does nothing", func(t *testing.T) {
		rawOp(t, f, "set=1\npublic_key="+hexKey(a)+"\nallowed_ip=-10.200.0.5/32\n\n")
		if ipsB, _ := f.peerIPs(b); len(ipsB) != 1 {
			t.Fatalf("b lost its address: %v", ipsB)
		}
	})
	t.Run("the server's own key is a dummy", func(t *testing.T) {
		own := pubOf(serverKey(0))
		rawOp(t, f, "set=1\npublic_key="+hexKey(own)+"\nallowed_ip=10.200.0.9/32\n\n")
		if _, ok := f.peerIPs(own); ok {
			t.Fatal("own key became a peer")
		}
	})
	t.Run("update_only does not create", func(t *testing.T) {
		c := peerKey(3)
		rawOp(t, f, "set=1\npublic_key="+hexKey(c)+"\nupdate_only=true\nallowed_ip=10.200.0.7/32\n\n")
		if _, ok := f.peerIPs(c); ok {
			t.Fatal("update_only created a peer")
		}
	})
	t.Run("after an errno the rest of the stream is read as an operation and logged raw", func(t *testing.T) {
		// A short payload is swallowed by the scanner's read-ahead: nothing
		// is logged. What follows the read-ahead (about 4 KiB) is.
		before := len(f.allLogs())
		rawOp(t, f, "set=1\nlisten_port=x\njc=7\n\n")
		for _, l := range f.allLogs()[before:] {
			if strings.HasPrefix(l, "invalid UAPI operation") {
				t.Fatalf("short payload logged: %q", l)
			}
		}
		filler := strings.Repeat("jc=7\n", 1000) // 5000 bytes
		rawOp(t, f, "set=1\nlisten_port=x\n"+filler+"jmin=SECRET\n\n")
		// The fake logs the fragment after it has sent the errno, so wait.
		found := ""
		for deadline := time.Now().Add(5 * time.Second); found == "" && time.Now().Before(deadline); {
			for _, l := range f.allLogs()[before:] {
				if strings.HasPrefix(l, "invalid UAPI operation: ") {
					found = l
				}
			}
			if found == "" {
				time.Sleep(10 * time.Millisecond)
			}
		}
		if found == "" || strings.Contains(found, "listen_port") {
			t.Fatalf("expected a raw fragment from after the read-ahead, got %q", found)
		}
	})
	t.Run("MaxPeers", func(t *testing.T) {
		f.mu.Lock()
		f.maxPeers = len(f.dev.peers)
		f.mu.Unlock()
		got := rawOp(t, f, "set=1\npublic_key="+hexKey(peerKey(9))+"\n\n")
		if !strings.HasPrefix(got, "errno=-22") {
			t.Fatalf("reply %q", got)
		}
		f.mu.Lock()
		f.maxPeers = MaxPeers
		f.mu.Unlock()
	})
	t.Run("an empty iN clears the signature", func(t *testing.T) {
		rawOp(t, f, "set=1\ni1=<b 0x01>\n\n")
		f.with(func(d *fakeDev) {
			if d.i[0] == "" {
				t.Fatal("not set")
			}
		})
		rawOp(t, f, "set=1\ni1=\n\n")
		f.with(func(d *fakeDev) {
			if d.i[0] != "" {
				t.Fatal("not cleared")
			}
		})
	})
	t.Run("kill mid-set loses everything", func(t *testing.T) {
		f.mu.Lock()
		f.killAfterLines = 2
		f.mu.Unlock()
		rawOp(t, f, "set=1\npublic_key="+hexKey(peerKey(5))+"\nallowed_ip=10.200.0.50/32\nallowed_ip=10.200.0.51/32\n\n")
		f.mu.Lock()
		running := f.running
		f.mu.Unlock()
		if running {
			t.Fatal("still running")
		}
		f.start()
		if f.numPeers() != 0 {
			t.Fatal("a restarted engine has peers")
		}
	})
	_ = netip.Prefix{}
}
