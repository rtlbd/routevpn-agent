package engine

// Creating the AmneziaWG inbound of a new node (routevpn-agent
// create-inbound, run by install.sh --inbound). The Core chooses the port
// and the subnet; the Agent creates the inbound once, with obfuscation
// parameters of its own, and never changes an inbound that exists.

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rtlbd/routevpn-agent/internal/xui"
)

// InboundRemark names the inbounds create-inbound makes.
const InboundRemark = "routevpn"

// privateV4 are the ranges an engine's IPv4 subnet may use, as the Core's
// IPAM accepts them (routevpn-core internal/ipam): RFC 1918 and the shared
// address space of RFC 6598.
var privateV4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
}

// Subnet sizes the Core's IPAM accepts for an IPv4 pool.
const (
	minSubnetBits = 16
	maxSubnetBits = 29
)

// ParseSubnet checks a new inbound's IPv4 subnet by the Core's IPAM rules:
// a network address, /16 to /29, inside a private range. The Core's pool
// for the engine must be this subnet exactly.
func ParseSubnet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("subnet %q is not a CIDR prefix such as 10.70.0.0/16", s)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("subnet %s is not an IPv4 prefix", p)
	}
	if p.Bits() < minSubnetBits || p.Bits() > maxSubnetBits {
		return netip.Prefix{}, fmt.Errorf("subnet %s: the prefix length must be /%d to /%d", p, minSubnetBits, maxSubnetBits)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("subnet %s has host bits set: use the network address %s", p, p.Masked())
	}
	for _, r := range privateV4 {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return p, nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("subnet %s must be inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 100.64.0.0/10", p)
}

// ValidPort reports whether port is a UDP port an inbound can use.
func ValidPort(port int) bool { return port >= 1 && port <= 65535 }

// Obfuscation is a set of AmneziaWG obfuscation parameters for a new
// inbound. S3, S4 and I1..I5 are not used (zero and absent), so AmneziaWG
// 1.x clients can read the configuration.
type Obfuscation struct {
	Jc, Jmin, Jmax int64
	S1, S2         int64
	H1, H2, H3, H4 uint32
}

// Params returns the parameters as client configuration keys (the form
// CheckParams takes).
func (o Obfuscation) Params() map[string]string {
	i := func(n int64) string { return strconv.FormatInt(n, 10) }
	h := func(n uint32) string { return strconv.FormatUint(uint64(n), 10) }
	return map[string]string{"Jc": i(o.Jc), "Jmin": i(o.Jmin), "Jmax": i(o.Jmax), "S1": i(o.S1), "S2": i(o.S2),
		"H1": h(o.H1), "H2": h(o.H2), "H3": h(o.H3), "H4": h(o.H4)}
}

// The ranges new parameters are drawn from, like upstream AmneziaWG's
// suggestions: a few junk packets of moderate size before the handshake,
// short paddings, and four distinct header values above WireGuard's
// message types 1..4. The headers stay below 2^31, as the Amnezia client
// generates them, in case a client keeps them in a signed 32-bit integer.
const (
	jcLow, jcHigh         = 3, 10
	jminLow, jminHigh     = 40, 80
	jmaxSpreadLow         = 10
	jmaxSpreadHigh        = 500
	paddingLow, paddingHi = 15, 150
	headerLow, headerHigh = 5, math.MaxInt32
)

// randInt returns a uniform integer in [lo, hi].
func randInt(r io.Reader, lo, hi int64) (int64, error) {
	n, err := rand.Int(r, big.NewInt(hi-lo+1))
	if err != nil {
		return 0, fmt.Errorf("random numbers: %w", err)
	}
	return lo + n.Int64(), nil
}

// RandomObfuscation draws fresh parameters from r (crypto/rand.Reader in
// production). They always pass CheckParams, the Core's rules.
func RandomObfuscation(r io.Reader) (Obfuscation, error) {
	var o Obfuscation
	var err error
	draw := func(lo, hi int64) int64 {
		var n int64
		if err == nil {
			n, err = randInt(r, lo, hi)
		}
		return n
	}
	o.Jc = draw(jcLow, jcHigh)
	o.Jmin = draw(jminLow, jminHigh)
	o.Jmax = draw(o.Jmin+jmaxSpreadLow, o.Jmin+jmaxSpreadHigh)
	o.S1 = draw(paddingLow, paddingHi)
	o.S2 = draw(paddingLow, paddingHi)
	// With S2 = S1+56 a padded handshake initiation (148 bytes) is as long
	// as a padded response (92 bytes), which the Core and AmneziaWG refuse.
	for err == nil && o.S2 == o.S1+56 {
		o.S2 = draw(paddingLow, paddingHi)
	}
	var hs []uint32
	for err == nil && len(hs) < 4 {
		v := uint32(draw(headerLow, headerHigh)) //nolint:gosec // drawn from [5, MaxInt32]
		if err == nil && !slices.Contains(hs, v) {
			hs = append(hs, v)
		}
	}
	if err != nil {
		return Obfuscation{}, err
	}
	o.H1, o.H2, o.H3, o.H4 = hs[0], hs[1], hs[2], hs[3]
	if _, err := CheckParams(o.Params()); err != nil {
		return Obfuscation{}, fmt.Errorf("generated obfuscation parameters are invalid: %w", err)
	}
	return o, nil
}

// newServer is the server block of a new inbound: the subnet, the
// parameters, kernel mode off (its traffic would bypass Xray's routing),
// IPv4 only, and every AmneziaWG 3.1 option blank (buildInfo refuses them).
func newServer(subnet netip.Prefix, o Obfuscation) xui.NewAWGServer {
	h := func(n uint32) string { return strconv.FormatUint(uint64(n), 10) }
	return xui.NewAWGServer{
		SubnetIP: subnet.Addr().String(), SubnetCIDR: subnet.Bits(),
		Jc: o.Jc, Jmin: o.Jmin, Jmax: o.Jmax, S1: o.S1, S2: o.S2,
		H1: h(o.H1), H2: h(o.H2), H3: h(o.H3), H4: h(o.H4),
		PrimaryDNS: "1.1.1.1",
	}
}

// InboundResult is what CreateInbound found or did.
type InboundResult struct {
	// Created is false when the inbound already existed.
	Created bool
	// Engine is the inbound as an engine would see it.
	Engine *Info
	// AWGInbounds counts this panel's AmneziaWG inbounds afterwards: with
	// more than one, ENGINES must name the engines.
	AWGInbounds int
}

// findInbound looks for the inbound among this panel's own inbounds. It
// returns the AmneziaWG inbound on port with exactly subnet, or nil when
// there is none and one can be created; an error when another inbound
// uses the port or an AmneziaWG subnet overlaps.
func findInbound(inbounds []xui.Inbound, port int, subnet netip.Prefix) (*xui.Inbound, error) {
	var match *xui.Inbound
	for i := range inbounds {
		in := &inbounds[i]
		if in.NodeID != nil {
			continue // runs on another 3x-ui
		}
		var cur netip.Prefix
		if in.Protocol == Kind {
			s, err := in.AWG()
			if err != nil {
				return nil, fmt.Errorf("cannot read the subnet of AmneziaWG inbound %d (port %d): %w", in.ID, in.Port, err)
			}
			ip, err := netip.ParseAddr(s.SubnetIP)
			if err != nil || !ip.Is4() || s.SubnetCIDR < 0 || s.SubnetCIDR > 32 {
				return nil, fmt.Errorf("AmneziaWG inbound %d (port %d) has an invalid subnet %s/%d", in.ID, in.Port, s.SubnetIP, s.SubnetCIDR)
			}
			cur = netip.PrefixFrom(ip, s.SubnetCIDR)
		}
		switch {
		case in.Port == port && in.Protocol == Kind && cur == subnet:
			match = in
		case in.Port == port && in.Protocol == Kind:
			return nil, fmt.Errorf("AmneziaWG inbound %d already uses port %d, with subnet %s instead of %s: "+
				"nothing was changed; check with the Core's operator which is right", in.ID, port, cur, subnet)
		case in.Port == port:
			return nil, fmt.Errorf("3x-ui inbound %d (%s, %q) already uses port %d: choose another port for RouteVPN", in.ID, in.Protocol, in.Remark, port)
		case cur.IsValid() && cur.Overlaps(subnet):
			return nil, fmt.Errorf("subnet %s overlaps AmneziaWG inbound %d (port %d, subnet %s): choose another subnet", subnet, in.ID, in.Port, cur)
		}
	}
	return match, nil
}

// udpPortBound reports whether a socket is bound to UDP port on this host
// (IPv4 or IPv6), from the kernel's tables in dir (/proc/net).
func udpPortBound(dir string, port int) (bool, error) {
	want := fmt.Sprintf(":%04X", port)
	for _, name := range []string{"udp", "udp6"} {
		f, err := os.Open(filepath.Join(dir, name)) //nolint:gosec // a fixed file under /proc/net
		if errors.Is(err, os.ErrNotExist) && name == "udp6" {
			continue // IPv6 disabled
		}
		if err != nil {
			return false, err
		}
		found := false
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			// "  sl  local_address rem_address ...": the local address is
			// ADDR:PORT, the port in hexadecimal.
			fields := strings.Fields(sc.Text())
			if len(fields) > 1 && strings.HasSuffix(strings.ToUpper(fields[1]), want) {
				found = true
			}
		}
		err = sc.Err()
		_ = f.Close()
		if err != nil || found {
			return found, err
		}
	}
	return false, nil
}

// CreateInbound makes sure this panel has an AmneziaWG inbound on port
// with subnet: it does nothing when that inbound exists, refuses when the
// port or the subnet is taken, and otherwise creates it with parameters
// drawn from r. The created inbound is read back and must be a usable
// engine.
func (x *XUI) CreateInbound(ctx context.Context, port int, subnet netip.Prefix, r io.Reader) (*InboundResult, error) {
	if !ValidPort(port) {
		return nil, fmt.Errorf("port %d is not 1-65535", port)
	}
	if _, err := ParseSubnet(subnet.String()); err != nil {
		return nil, err
	}
	st, err := x.c.Status(ctx)
	if err != nil {
		return nil, classify(err)
	}
	if st.PanelVersion != xui.SupportedVersion {
		return nil, fmt.Errorf("3x-ui %s is not supported: the Agent manages 3x-ui v%s only", st.PanelVersion, xui.SupportedVersion)
	}
	inbounds, err := x.c.Inbounds(ctx)
	if err != nil {
		return nil, classify(err)
	}
	existing, err := findInbound(inbounds, port, subnet)
	if err != nil {
		return nil, err
	}
	created := existing == nil
	if created {
		if inbounds, err = x.add(ctx, port, subnet, r); err != nil {
			return nil, err
		}
		if existing, err = findInbound(inbounds, port, subnet); err == nil && existing == nil {
			err = errors.New("the new inbound is not in 3x-ui's list")
		}
		if err != nil {
			return nil, fmt.Errorf("3x-ui accepted the inbound, but: %w", err)
		}
	}
	info, problem := buildInfo(DefaultID, *existing)
	if problem != "" {
		what := "exists"
		if created {
			what = "was created"
		}
		return nil, fmt.Errorf("the AmneziaWG inbound on port %d (inbound %d) %s, but the Agent cannot use it: %s", port, existing.ID, what, problem)
	}
	res := &InboundResult{Created: created, Engine: info}
	for _, in := range inbounds {
		if in.Protocol == Kind && in.NodeID == nil {
			res.AWGInbounds++
		}
	}
	return res, nil
}

// add creates the inbound with fresh parameters, after checking that no
// other program holds the port, and returns the panel's inbounds after it.
func (x *XUI) add(ctx context.Context, port int, subnet netip.Prefix, r io.Reader) ([]xui.Inbound, error) {
	// 3x-ui's device may silently fail to listen on a port another
	// program holds (docs/3x-ui.md, "a taken port").
	bound, err := udpPortBound(x.procNet, port)
	if err != nil {
		return nil, fmt.Errorf("cannot tell whether UDP port %d is free: %w", port, err)
	}
	if bound {
		return nil, fmt.Errorf("UDP port %d is already in use on this host by another program (see ss -ulpn): choose another port", port)
	}
	o, err := RandomObfuscation(r)
	if err != nil {
		return nil, err
	}
	if _, err := x.c.AddAWGInbound(ctx, InboundRemark, port, newServer(subnet, o)); err != nil {
		return nil, fmt.Errorf("3x-ui refused the inbound: %w", classify(err))
	}
	inbounds, err := x.c.Inbounds(ctx)
	if err != nil {
		return nil, fmt.Errorf("3x-ui accepted the inbound, but it could not be read back: %w", classify(err))
	}
	return inbounds, nil
}
