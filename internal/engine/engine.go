// Package engine is the Agent's engine-neutral view of a node's VPN
// engines and peers, and the checks that keep bad data away from the
// engine. The 3x-ui implementation is in xuiengine.go.
package engine

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// DefaultID is the engine of Agents with one engine, and the engine an
// empty Peer.engine_id means.
const DefaultID = "default"

// Kind is the only engine kind.
const Kind = "amneziawg"

// Errors classify why a command could not be applied; the Agent maps them
// to command statuses.
var (
	// ErrInvalid: the command itself is wrong (INVALID_ARGUMENT, permanent).
	ErrInvalid = errors.New("invalid")
	// ErrPrecondition: the node cannot apply it now (FAILED_PRECONDITION).
	ErrPrecondition = errors.New("precondition")
	// ErrUnavailable: the engine is down (UNAVAILABLE).
	ErrUnavailable = errors.New("unavailable")
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
}

func precondition(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrPrecondition}, a...)...)
}

// Peer is a peer as the Core defines it.
type Peer struct {
	ID         string
	PublicKey  []byte
	AllowedIPs []netip.Prefix // IPv4 /32 first, then optionally IPv6 /128
	Generation uint64
	Engine     string // never empty: DefaultID for ""
}

// Info is one engine (one AmneziaWG inbound) as reported to the Core.
type Info struct {
	ID         string
	InboundID  int
	Tag        string
	ListenPort int
	PublicKey  []byte
	IPv4       netip.Prefix
	IPv6       netip.Prefix // invalid when the engine has no IPv6
	Params     map[string]string
}

// HasIPv6 reports whether the engine is dual stack.
func (e *Info) HasIPv6() bool { return e.IPv6.IsValid() }

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ValidPeerID reports whether id is a canonical (lowercase) UUID, the form
// the Core uses.
func ValidPeerID(id string) bool { return uuidPattern.MatchString(id) }

// EmailPrefix marks the 3x-ui clients the Agent manages. The Agent never
// touches a client without it.
const EmailPrefix = "rv-"

// Email is the 3x-ui client name of a peer.
func Email(peerID string) string { return EmailPrefix + peerID }

// PeerIDFromEmail returns the peer ID of a managed client, or "".
func PeerIDFromEmail(email string) string {
	id, ok := strings.CutPrefix(email, EmailPrefix)
	if !ok || !ValidPeerID(id) {
		return ""
	}
	return id
}

// ParsePeer converts and checks a peer from the Core: a canonical UUID, a
// 32-byte key, and one IPv4 /32 optionally followed by one IPv6 /128. One
// malformed key would freeze the whole 3x-ui inbound (ADR-0006, the poison
// pill), so nothing malformed gets past this.
func ParsePeer(id string, key []byte, ips []string, gen uint64, engineID string) (Peer, error) {
	if !ValidPeerID(id) {
		return Peer{}, invalid("peer_id %q is not a canonical UUID", id)
	}
	if len(key) != 32 {
		return Peer{}, invalid("public_key must be 32 bytes, got %d", len(key))
	}
	if allZero(key) {
		return Peer{}, invalid("public_key is all zeros")
	}
	if gen == 0 {
		return Peer{}, invalid("generation must be at least 1")
	}
	if engineID == "" {
		engineID = DefaultID
	}
	if len(ips) < 1 || len(ips) > 2 {
		return Peer{}, invalid("allowed_ips must hold one IPv4 /32 and optionally one IPv6 /128, got %d entries", len(ips))
	}
	p := Peer{ID: id, PublicKey: append([]byte(nil), key...), Generation: gen, Engine: engineID}
	for i, s := range ips {
		pf, err := netip.ParsePrefix(s)
		if err != nil {
			return Peer{}, invalid("allowed_ips[%d] %q is not a prefix", i, s)
		}
		switch {
		case pf.Addr().Is4In6() || pf.Addr().Zone() != "":
			return Peer{}, invalid("allowed_ips[%d] %q must be a plain IPv4 or IPv6 address", i, s)
		case i == 0 && (!pf.Addr().Is4() || pf.Bits() != 32):
			return Peer{}, invalid("allowed_ips[0] must be an IPv4 /32, got %s", s)
		case i == 1 && (!pf.Addr().Is6() || pf.Bits() != 128):
			return Peer{}, invalid("allowed_ips[1] must be an IPv6 /128, got %s", s)
		}
		p.AllowedIPs = append(p.AllowedIPs, pf)
	}
	return p, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// CheckPlacement checks that the peer's addresses fit the engine: inside
// its subnets, never the network or the engine's own address (3x-ui does
// not reserve them), and an IPv6 address only on a dual-stack engine.
// 3x-ui's bulk API does not check subnets at all, and its single API
// silently replaces wrong addresses, so this is the real check.
func CheckPlacement(p Peer, e *Info) error {
	v4 := p.AllowedIPs[0].Addr()
	if err := checkHost(v4, e.IPv4); err != nil {
		return precondition("IPv4 address %s: %v", v4, err)
	}
	if len(p.AllowedIPs) == 2 {
		if !e.HasIPv6() {
			return precondition("engine %q has no IPv6 subnet, but the peer has an IPv6 address", e.ID)
		}
		v6 := p.AllowedIPs[1].Addr()
		if err := checkHost(v6, e.IPv6); err != nil {
			return precondition("IPv6 address %s: %v", v6, err)
		}
	}
	return nil
}

func checkHost(a netip.Addr, subnet netip.Prefix) error {
	if !subnet.IsValid() || !subnet.Contains(a) {
		return fmt.Errorf("outside the engine's subnet %s", subnet)
	}
	network := subnet.Masked().Addr()
	if a == network {
		return errors.New("is the subnet's network address")
	}
	if a == network.Next() {
		return errors.New("is the engine's own address")
	}
	if a.Is4() && subnet.Bits() < 32 && a == lastAddr(subnet) {
		return errors.New("is the subnet's broadcast address")
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << host) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}) //nolint:gosec // byte-wise split of an IPv4 address
}

// KeyString is the base64 form 3x-ui stores.
func KeyString(key []byte) string { return base64.StdEncoding.EncodeToString(key) }

// IPStrings formats allowed IPs in order.
func IPStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// ParseIPList parses 3x-ui's comma-separated address list, canonically and
// in order; ok is false if any entry does not parse.
func ParseIPList(s string) (out []netip.Prefix, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, true
	}
	for _, part := range strings.Split(s, ",") {
		pf, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil {
			return nil, false
		}
		out = append(out, netip.PrefixFrom(pf.Addr().Unmap(), pf.Bits()))
	}
	return out, true
}

// SameIPs compares two address lists exactly, in order.
func SameIPs(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] { //nolint:gosec // len(a) == len(b) is checked above
			return false
		}
	}
	return true
}
