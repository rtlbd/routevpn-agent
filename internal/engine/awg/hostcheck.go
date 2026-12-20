package awg

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// hostNet is an address or route of the host, on an interface ("" when
// /proc does not say).
type hostNet struct {
	prefix netip.Prefix
	iface  string
	what   string // "address" or "route"
}

// engineIface matches the engines' interfaces, whose own addresses and
// routes are not overlaps.
func engineIface(name string) bool { return strings.HasPrefix(name, "rvawg") }

// readHostNets reads the host's addresses and routes from procfs: the
// Agent has no AF_NETLINK (its unit allows AF_INET, AF_INET6 and AF_UNIX
// only), so /proc/net is the source: route and ipv6_route (routes with
// their interface), if_inet6 (IPv6 addresses with their interface) and
// fib_trie (local IPv4 addresses, without interface). IPv6 files are
// optional (IPv6 may be off).
func readHostNets(proc string) ([]hostNet, error) {
	var out []hostNet
	routes, err := readRoute4(filepath.Join(proc, "net", "route"))
	if err != nil {
		return nil, err
	}
	out = append(out, routes...)
	locals, err := readFibTrie(filepath.Join(proc, "net", "fib_trie"))
	if err != nil {
		return nil, err
	}
	// fib_trie does not name interfaces: an engine's own address lies in
	// its own (rvawg) route.
	for _, a := range locals {
		own := false
		for _, r := range routes {
			if engineIface(r.iface) && r.prefix.Contains(a) {
				own = true
			}
		}
		if !own {
			out = append(out, hostNet{prefix: netip.PrefixFrom(a, 32), what: "address"})
		}
	}
	for _, src := range []struct {
		name string
		read func(string) ([]hostNet, error)
	}{{"ipv6_route", readRoute6}, {"if_inet6", readIfInet6}} {
		nets, err := src.read(filepath.Join(proc, "net", src.name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, nets...)
	}
	return out, nil
}

// hostOverlap explains how an engine's subnets overlap the host's other
// addresses and routes ("" when they do not). A failed read is a problem
// too: the check fails closed.
func hostOverlap(ec *EngineConfig, nets []hostNet, readErr error) string {
	if readErr != nil {
		return "the host's addresses and routes could not be read: " + readErr.Error()
	}
	for _, n := range nets {
		if engineIface(n.iface) {
			continue
		}
		for _, sub := range []netip.Prefix{ec.IPv4, ec.IPv6} {
			if !sub.IsValid() || sub.Addr().Is4() != n.prefix.Addr().Is4() || !sub.Overlaps(n.prefix) {
				continue
			}
			on := ""
			if n.iface != "" {
				on = " on " + n.iface
			}
			return fmt.Sprintf("its subnet %s overlaps the host %s %s%s", sub, n.what, n.prefix, on)
		}
	}
	return ""
}

func readLines(path string, f func(fields []string) error) error {
	file, err := os.Open(path) //nolint:gosec // a fixed procfs path
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }() // read only
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if err := f(strings.Fields(sc.Text())); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return sc.Err()
}

// readRoute4 reads /proc/net/route: Iface Destination Gateway Flags RefCnt
// Use Metric Mask ...; addresses are 32-bit hex in host byte order. Default
// routes (mask 0) are not overlaps.
func readRoute4(path string) ([]hostNet, error) {
	var out []hostNet
	first := true
	err := readLines(path, func(f []string) error {
		if first {
			first = false
			return nil // header
		}
		if len(f) < 8 {
			return errors.New("short line")
		}
		dst, err1 := strconv.ParseUint(f[1], 16, 32)
		mask, err2 := strconv.ParseUint(f[7], 16, 32)
		if err1 != nil || err2 != nil {
			return errors.New("not hex")
		}
		var d, m [4]byte
		binary.NativeEndian.PutUint32(d[:], uint32(dst))
		binary.NativeEndian.PutUint32(m[:], uint32(mask))
		ones := bits.OnesCount32(binary.BigEndian.Uint32(m[:]))
		if ones == 0 {
			return nil
		}
		out = append(out, hostNet{prefix: netip.PrefixFrom(netip.AddrFrom4(d), ones).Masked(), iface: f[0], what: "route"})
		return nil
	})
	return out, err
}

// readFibTrie reads the local IPv4 addresses ("/32 host LOCAL" entries)
// from /proc/net/fib_trie.
func readFibTrie(path string) ([]netip.Addr, error) {
	var out []netip.Addr
	var last netip.Addr
	seen := map[netip.Addr]bool{}
	err := readLines(path, func(f []string) error {
		switch {
		case len(f) >= 2 && (f[0] == "|--" || f[0] == "+--"):
			a, err := netip.ParseAddr(strings.SplitN(f[1], "/", 2)[0])
			if err == nil && a.Is4() {
				last = a
			}
		case len(f) >= 3 && f[0] == "/32" && f[1] == "host" && f[2] == "LOCAL":
			if last.IsValid() && !seen[last] {
				seen[last] = true
				out = append(out, last)
			}
		}
		return nil
	})
	return out, err
}

// readRoute6 reads /proc/net/ipv6_route: dest plen src plen nexthop metric
// refcnt use flags iface. Default routes are not overlaps.
func readRoute6(path string) ([]hostNet, error) {
	var out []hostNet
	err := readLines(path, func(f []string) error {
		if len(f) < 10 {
			return errors.New("short line")
		}
		a, err := hexAddr6(f[0])
		if err != nil {
			return err
		}
		plen, err := strconv.ParseUint(f[1], 16, 8)
		if err != nil || plen > 128 {
			return errors.New("bad prefix length")
		}
		if plen == 0 {
			return nil
		}
		out = append(out, hostNet{prefix: netip.PrefixFrom(a, int(plen)).Masked(), iface: f[9], what: "route"})
		return nil
	})
	return out, err
}

// readIfInet6 reads /proc/net/if_inet6: addr ifindex plen scope flags name.
func readIfInet6(path string) ([]hostNet, error) {
	var out []hostNet
	err := readLines(path, func(f []string) error {
		if len(f) < 6 {
			return errors.New("short line")
		}
		a, err := hexAddr6(f[0])
		if err != nil {
			return err
		}
		out = append(out, hostNet{prefix: netip.PrefixFrom(a, 128), iface: f[5], what: "address"})
		return nil
	})
	return out, err
}

func hexAddr6(s string) (netip.Addr, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return netip.Addr{}, errors.New("not a hex IPv6 address")
	}
	return netip.AddrFrom16([16]byte(b)), nil
}

// udpBound reports whether a UDP socket owned by uid is bound to port, from
// /proc/net/udp and udp6 (sl local_address rem_address st tx_queue:rx_queue
// tr:tm->when retrnsmt uid ...).
//
// It covers a fact of the pinned engine: on a host without IPv6 the bind
// opens UDP/IPv4, then the failed udp6 listen overwrites the port with 0
// (conn/bind_std.go:159-165, 198), so get reports no listen_port although
// the engine listens on it.
func udpBound(proc string, port int, uid uint32) bool {
	want := fmt.Sprintf(":%04X", port)
	found := false
	for _, name := range []string{"udp", "udp6"} {
		_ = readLines(filepath.Join(proc, "net", name), func(f []string) error {
			if len(f) >= 8 && strings.HasSuffix(f[1], want) && f[7] == strconv.FormatUint(uint64(uid), 10) {
				found = true
			}
			return nil
		}) // a missing file is no socket
	}
	return found
}
