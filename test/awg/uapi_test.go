//go:build awg

package awggate

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The raw UAPI text protocol of the pinned engine, spoken directly (no
// adapter): "set=1\n" + lines + "\n", "get=1\n\n"; a reply ends with
// "errno=N\n\n" (ipc/uapi_unix.go:19-25, device/uapi.go:743-772). One
// operation per connection, as the Agent's adapter does.

// key is a Curve25519 key in the engine's hex form.
type key [32]byte

func (k key) hex() string { return hex.EncodeToString(k[:]) }

// errno is the engine's reply code; 0 is success.
type errno int64

// uapi dials the socket at path for one operation.
type uapi struct {
	path    string
	timeout time.Duration
	sent    *sentLog // nil: not recorded
}

// sentLog records the value of every public_key= line the gate sends
// (public keys only, and the deliberately invalid ones of test 9), so that
// run.sh can tell what a hex fragment in the engine's log is: after a
// failed set the engine logs the rest of the payload raw, from wherever
// its read-ahead stopped, often in the middle of a line.
type sentLog struct {
	mu   sync.Mutex
	path string
}

func (s *sentLog) record(lines []byte) error {
	if s == nil || s.path == "" {
		return nil
	}
	var out []byte
	for l := range bytes.Lines(lines) {
		if v, ok := bytes.CutPrefix(l, []byte("public_key=")); ok {
			out = append(out, v...)
		}
	}
	if len(out) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(out); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (u uapi) dial() (*net.UnixConn, error) {
	c, err := net.DialTimeout("unix", u.path, u.timeout)
	if err != nil {
		return nil, err
	}
	uc := c.(*net.UnixConn)
	if err := uc.SetDeadline(time.Now().Add(u.timeout)); err != nil {
		_ = uc.Close()
		return nil, err
	}
	return uc, nil
}

// enginePID is the PID of the process that holds the socket
// (SO_PEERCRED), without sending anything.
func (u uapi) enginePID() (int, uint32, error) {
	c, err := u.dial()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = c.Close() }()
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if cerr != nil {
		return 0, 0, cerr
	}
	return int(cred.Pid), cred.Uid, nil
}

// setResult is what one set operation did, as the caller saw it.
type setResult struct {
	Errno errno
	// After an error reply: how the connection ended. The engine reads
	// the rest of a failed payload as operations and closes at the first
	// one ("EOF", or "ECONNRESET" when unread data was left); "open" means
	// it waited for another operation (nothing of the payload was left
	// unread: its scanner had read it all ahead).
	After string `json:",omitempty"`
}

// set sends one set operation. lines must not contain the terminating
// blank line.
func (u uapi) set(lines []byte) (setResult, error) {
	if err := u.sent.record(lines); err != nil {
		return setResult{}, fmt.Errorf("recording the sent public keys: %w", err)
	}
	c, err := u.dial()
	if err != nil {
		return setResult{}, err
	}
	defer func() { _ = c.Close() }()
	var b bytes.Buffer
	b.Grow(len(lines) + 16)
	b.WriteString("set=1\n")
	b.Write(lines)
	b.WriteString("\n")
	if _, err := c.Write(b.Bytes()); err != nil {
		return setResult{}, fmt.Errorf("write: %w", err)
	}
	return readSetReply(c)
}

func readSetReply(c *net.UnixConn) (setResult, error) {
	r := bufio.NewReader(c)
	var res setResult
	got := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return res, fmt.Errorf("reply: %w", err)
		}
		line = strings.TrimSuffix(line, "\n")
		if line == "" {
			break
		}
		if v, ok := strings.CutPrefix(line, "errno="); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return res, fmt.Errorf("reply: bad errno %q", v)
			}
			res.Errno, got = errno(n), true
		}
	}
	if !got {
		return res, errors.New("reply without errno")
	}
	if res.Errno != 0 {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := r.ReadByte()
		var ne net.Error
		switch {
		case errors.Is(err, io.EOF):
			res.After = "EOF"
		case errors.Is(err, syscall.ECONNRESET):
			res.After = "ECONNRESET"
		case errors.As(err, &ne) && ne.Timeout():
			res.After = "open"
		case err == nil:
			res.After = "more data"
		default:
			res.After = err.Error()
		}
	}
	return res, nil
}

// peerState is one peer as get reports it.
type peerState struct {
	Allowed   []netip.Prefix
	HSNano    int64 // last handshake, Unix nanoseconds; 0 = never
	Rx, Tx    uint64
	PSK       bool // a non-zero preshared key
	Keepalive string
	Endpoint  string
}

// devState is the engine's state as get reports it. The private key is
// never kept: only whether one is set.
type devState struct {
	HasPrivateKey bool
	ListenPort    int
	Params        map[string]string
	Peers         map[key]*peerState
	Bytes         int // size of the reply
}

// get runs one get operation.
func (u uapi) get() (*devState, error) {
	c, err := u.dial()
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("get=1\n\n")); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	return parseGet(bufio.NewReaderSize(c, 1<<16))
}

func parseGet(r *bufio.Reader) (*devState, error) {
	st := &devState{Params: map[string]string{}, Peers: map[key]*peerState{}}
	var cur *peerState
	n := 0
	for {
		line, err := r.ReadString('\n')
		st.Bytes += len(line)
		if err != nil {
			return nil, fmt.Errorf("get line %d: %w", n+1, err)
		}
		n++
		line = strings.TrimSuffix(line, "\n")
		if line == "" {
			return nil, fmt.Errorf("get line %d: blank line before errno", n)
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("get line %d: no '='", n)
		}
		switch k {
		case "errno":
			if v != "0" {
				return nil, fmt.Errorf("get: errno=%s", v)
			}
			if _, err := r.ReadString('\n'); err != nil {
				return nil, fmt.Errorf("get: after errno: %w", err)
			}
			return st, nil
		case "private_key":
			st.HasPrivateKey = v != strings.Repeat("0", 64)
		case "listen_port":
			st.ListenPort, _ = strconv.Atoi(v)
		case "public_key":
			var pk key
			if _, err := hex.Decode(pk[:], []byte(v)); err != nil || len(v) != 64 {
				return nil, fmt.Errorf("get line %d: bad public_key", n)
			}
			cur = &peerState{}
			st.Peers[pk] = cur
		default:
			if cur == nil {
				st.Params[k] = v
				continue
			}
			switch k {
			case "allowed_ip":
				p, err := netip.ParsePrefix(v)
				if err != nil {
					return nil, fmt.Errorf("get line %d: bad allowed_ip", n)
				}
				cur.Allowed = append(cur.Allowed, p)
			case "last_handshake_time_sec":
				s, _ := strconv.ParseInt(v, 10, 64)
				cur.HSNano += s * int64(time.Second)
			case "last_handshake_time_nsec":
				ns, _ := strconv.ParseInt(v, 10, 64)
				cur.HSNano += ns
			case "rx_bytes":
				cur.Rx, _ = strconv.ParseUint(v, 10, 64)
			case "tx_bytes":
				cur.Tx, _ = strconv.ParseUint(v, 10, 64)
			case "preshared_key":
				cur.PSK = v != strings.Repeat("0", 64)
			case "persistent_keepalive_interval":
				cur.Keepalive = v
			case "endpoint":
				cur.Endpoint = v
			}
		}
	}
}
