package awg

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// peerState is one peer as a get reports it, reduced to what the Agent
// needs: the endpoint without its port, and only whether a preshared key is
// set (G2).
type peerState struct {
	key       [32]byte
	ips       []netip.Prefix // in the engine's order
	hasPSK    bool
	keepalive bool // persistent_keepalive_interval is not zero
	hsSec     int64
	hsNsec    int64
	rx, tx    uint64
	// endpoint is where the peer connects from, nil when unknown. A pointer,
	// because fmt prints an unexported field without its String or Format
	// method: this way a printed peer shows a pointer, not the address.
	endpoint *engine.EndpointIP
}

// devState is an engine's state as one get reports it.
type devState struct {
	hasKey     bool
	public     [32]byte // derived from private_key; the private key is not kept
	private    *secretKey
	listenPort int
	// params holds the device's obfuscation lines by UAPI key, as sent by
	// the engine (header_protection_key in hex).
	params map[string]string
	peers  []peerState
	index  map[[32]byte]int
	// owner maps an allowed IP to the key holding it.
	owner map[netip.Prefix][32]byte
}

func (s *devState) peer(k [32]byte) *peerState {
	if i, ok := s.index[k]; ok {
		return &s.peers[i]
	}
	return nil
}

// parseOpts select what a get keeps.
type parseOpts struct {
	// keepPrivate keeps the private key (PrivateKey only; the caller wipes
	// it). Otherwise it is decoded, its public half derived, and wiped.
	keepPrivate bool
	// maxPeers bounds the peers accepted (default MaxPeers+1).
	maxPeers int
}

// deviceParamKeys are the device lines kept for Inspect; each value is
// checked to be printable here and fully by engine.CheckParams later.
var deviceParamKeys = map[string]bool{
	"jc": true, "jmin": true, "jmax": true, "s1": true, "s2": true, "s3": true, "s4": true,
	"h1": true, "h2": true, "h3": true, "h4": true, "i1": true, "i2": true, "i3": true, "i4": true, "i5": true,
	"header_protection_key": true, "content_padding_addition": true, "rekey_after_time": true,
	"rekey_timeout": true, "reject_after_time": true, "keepalive_timeout": true, "max_handshake_attempts": true,
	"random_trailers": true, "disable_cookies": true,
}

// knownKeys names the lines of a get reply (device/uapi.go:103-220). Error
// messages name a key only when it is one of these, so no engine output
// other than a known key name reaches a log (G2).
var knownKeys = map[string]bool{
	"private_key": true, "listen_port": true, "fwmark": true, "public_key": true, "preshared_key": true,
	"protocol_version": true, "endpoint": true, "last_handshake_time_sec": true, "last_handshake_time_nsec": true,
	"tx_bytes": true, "rx_bytes": true, "persistent_keepalive_interval": true, "allowed_ip": true, "errno": true,
}

func knownKey(k string) bool { return knownKeys[k] || deviceParamKeys[k] }

type parseError struct {
	line int
	key  string
	what string
}

func (e *parseError) Error() string {
	if e.key == "" {
		return fmt.Sprintf("get reply line %d: %s", e.line, e.what)
	}
	return fmt.Sprintf("get reply line %d (%s): %s", e.line, e.key, e.what)
}

// parseGet reads a get reply up to its closing blank line. Errors carry a
// line number and a known key name only, never a value.
func parseGet(lr *lineReader, opt parseOpts) (st *devState, err error) {
	if opt.maxPeers == 0 {
		opt.maxPeers = MaxPeers + 1
	}
	st = &devState{params: map[string]string{}, index: map[[32]byte]int{}, owner: map[netip.Prefix][32]byte{}}
	defer func() {
		if err != nil && st != nil && st.private != nil {
			st.private.wipe()
		}
	}()
	bad := func(key, what string) error {
		if !knownKey(key) {
			key = ""
		}
		return fmt.Errorf("%w: %w", engine.ErrPrecondition, &parseError{line: lr.n, key: key, what: what})
	}
	var cur *peerState
	errno := int64(0)
	sawErrno := false
	for {
		line, err := lr.next()
		switch {
		case errors.Is(err, errLineTooLong):
			return nil, bad("", fmt.Sprintf("longer than %d bytes", maxLine))
		case errors.Is(err, errTooLarge):
			return nil, bad("", fmt.Sprintf("the reply is larger than %d bytes", maxGetBytes))
		case errors.Is(err, io.ErrUnexpectedEOF):
			return nil, unavailable("the get reply ended early, at line %d", lr.n+1)
		case err != nil:
			return nil, unavailable("reading the get reply: %v", err)
		}
		if len(line) == 0 {
			if !sawErrno {
				return nil, bad("", "blank line before errno")
			}
			if errno != 0 {
				return nil, unavailable("the engine answered the get with errno=%d", errno)
			}
			return st, nil
		}
		if sawErrno {
			return nil, bad("", "data after errno")
		}
		k, v, ok := bytes.Cut(line, []byte("="))
		if !ok {
			return nil, bad("", "no '='")
		}
		key := string(k)
		switch {
		case key == "errno":
			n, err := strconv.ParseInt(string(v), 10, 64)
			if err != nil {
				return nil, bad(key, "not a number")
			}
			errno, sawErrno = n, true
		case key == "public_key":
			var pk [32]byte
			if !decodeHex32(pk[:], v) {
				return nil, bad(key, "not a 32-byte hex key")
			}
			if _, dup := st.index[pk]; dup {
				return nil, bad(key, "the same peer twice")
			}
			if len(st.peers) >= opt.maxPeers {
				return nil, bad(key, fmt.Sprintf("more than %d peers", opt.maxPeers))
			}
			st.peers = append(st.peers, peerState{key: pk})
			st.index[pk] = len(st.peers) - 1
			cur = &st.peers[len(st.peers)-1]
		case cur == nil:
			if err := parseDeviceLine(st, key, v, opt); err != nil {
				return nil, bad(key, err.Error())
			}
		default:
			// cur points into st.peers, which may grow only at public_key.
			cur = &st.peers[len(st.peers)-1]
			if err := parsePeerLine(st, cur, key, v); err != nil {
				return nil, bad(key, err.Error())
			}
		}
	}
}

func parseDeviceLine(st *devState, key string, v []byte, opt parseOpts) error {
	switch {
	case key == "private_key":
		var k secretKey
		ok := decodeHex32(k[:], v)
		clear(v) // the reader's buffer is wiped too; this clears it now
		if !ok {
			k.wipe()
			return errors.New("not a 32-byte hex key")
		}
		if k.isZero() {
			return nil
		}
		priv, err := ecdh.X25519().NewPrivateKey(k[:])
		if err != nil {
			k.wipe()
			return errors.New("not an X25519 key")
		}
		copy(st.public[:], priv.PublicKey().Bytes())
		st.hasKey = true
		if opt.keepPrivate {
			kk := k
			st.private = &kk
		}
		k.wipe()
	case key == "listen_port":
		n, err := strconv.ParseUint(string(v), 10, 16)
		if err != nil {
			return errors.New("not a port")
		}
		st.listenPort = int(n)
	case deviceParamKeys[key]:
		if !printable(v) {
			return errors.New("not printable")
		}
		if key == "header_protection_key" {
			var hk [32]byte
			if !decodeHex32(hk[:], v) {
				return errors.New("not a 32-byte hex key")
			}
		}
		st.params[key] = string(v)
	default:
		// fwmark, and lines a later engine may add: not kept.
	}
	return nil
}

func parsePeerLine(st *devState, p *peerState, key string, v []byte) error {
	num := func() (uint64, error) {
		n, err := strconv.ParseUint(string(v), 10, 64)
		if err != nil {
			return 0, errors.New("not a number")
		}
		return n, nil
	}
	switch key {
	case "preshared_key":
		var psk [32]byte
		ok := decodeHex32(psk[:], v)
		p.hasPSK = psk != [32]byte{}
		clear(psk[:])
		clear(v)
		if !ok {
			return errors.New("not a 32-byte hex key")
		}
	case "allowed_ip":
		pf, err := netip.ParsePrefix(string(v))
		if err != nil {
			return errors.New("not a prefix")
		}
		p.ips = append(p.ips, pf)
		st.owner[pf] = p.key
	case "last_handshake_time_sec":
		n, err := num()
		if err != nil || n > 1<<62 {
			return errors.New("not a time")
		}
		p.hsSec = int64(n)
	case "last_handshake_time_nsec":
		n, err := num()
		if err != nil || n >= 1e9 {
			return errors.New("not nanoseconds")
		}
		p.hsNsec = int64(n)
	case "rx_bytes":
		n, err := num()
		if err != nil {
			return err
		}
		p.rx = n
	case "tx_bytes":
		n, err := num()
		if err != nil {
			return err
		}
		p.tx = n
	case "persistent_keepalive_interval":
		if !printable(v) || len(v) == 0 {
			return errors.New("not a value")
		}
		p.keepalive = string(v) != "0"
	case "protocol_version":
		if string(v) != "1" {
			return errors.New("not protocol version 1")
		}
	case "endpoint":
		p.endpoint = parseEndpoint(v)
	default:
		// Unknown lines.
	}
	return nil
}

// parseEndpoint keeps the address of an endpoint (ip:port, [ip]:port) and
// drops the port. Anything else is unknown (nil), not an error: the rest of
// the peer still counts, and a customer's address never reaches a message
// (netip's errors quote their input).
func parseEndpoint(v []byte) *engine.EndpointIP {
	ap, err := netip.ParseAddrPort(string(v))
	if err != nil {
		return nil
	}
	ip := engine.NewEndpointIP(ap.Addr())
	if !ip.Known() {
		return nil
	}
	return &ip
}

func decodeHex32(dst []byte, v []byte) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.Decode(dst, v)
	return err == nil
}

func printable(v []byte) bool {
	for _, c := range v {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
