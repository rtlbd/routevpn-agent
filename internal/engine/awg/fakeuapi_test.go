package awg

// A fake amneziawg-go UAPI server that reproduces the pinned engine's
// semantics (docs/awg.md#engine-facts), structured like device/uapi.go so
// that its behaviour on errors is the same:
//
//   - IpcHandle: one goroutine per connection reads operations in a loop;
//     after an errno it reads the rest of the stream as the next operation
//     and, when that is not one, logs it raw and closes (uapi.go:743-770).
//   - set: a bufio.Scanner over the connection's bufio.Reader (so the same
//     read-ahead), lines applied one by one, no rollback, stop at the
//     first error (uapi.go:249-291); peers created at public_key
//     (uapi.go:574-605), the dummy own key (585-592), update_only on a
//     created peer removes it (612-625); MaxPeers (peer.go:75-78);
//     allowed_ip re-insert moves the address (allowedips.go:117-122) and
//     removal only removes the peer's own (allowedips.go:274-277).
//   - mergeWithDevice at the blank line (uapi.go:830-896), partial on error.
//   - get prints values only when they are not zero (uapi.go:103-220).
//
// Fault injection: kill mid-set, stall, refuse a key or an address.

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

type rng struct{ lo, hi uint32 }

func (r rng) isZero() bool { return r.lo == 0 && r.hi == 0 }
func (r rng) String() string {
	if r.lo == r.hi {
		return strconv.FormatUint(uint64(r.lo), 10)
	}
	return fmt.Sprintf("%d-%d", r.lo, r.hi)
}
func (r rng) overlap(o rng) bool { return r.lo <= o.hi && o.lo <= r.hi }

func parseRng(s string) (rng, bool) {
	parts := strings.Split(s, "-")
	if len(parts) > 2 {
		return rng{}, false
	}
	lo, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return rng{}, false
	}
	hi := lo
	if len(parts) == 2 {
		if hi, err = strconv.ParseUint(parts[1], 10, 32); err != nil {
			return rng{}, false
		}
	}
	if hi < lo {
		return rng{}, false
	}
	return rng{uint32(lo), uint32(hi)}, true
}

type fakePeer struct {
	key       [32]byte
	psk       [32]byte
	keepalive rng
	ips       []netip.Prefix // insertion order (trieEntries)
	endpoint  string
	hsSec     int64
	hsNsec    int64
	rx, tx    uint64
}

type fakeDev struct {
	priv, pub      [32]byte
	port           uint16
	fwmark         uint32
	jc, jmin, jmax uint32
	s              [4]uint32
	h              [4]rng
	i              [5]string
	hpk            [32]byte
	ranges         map[string]rng
	randomTrailers bool
	disableCookies bool
	peers          map[[32]byte]*fakePeer
	order          [][32]byte
	table          map[netip.Prefix][32]byte
}

func newFakeDev() *fakeDev {
	return &fakeDev{h: [4]rng{{1, 1}, {2, 2}, {3, 3}, {4, 4}}, ranges: map[string]rng{},
		peers: map[[32]byte]*fakePeer{}, table: map[netip.Prefix][32]byte{}}
}

func (d *fakeDev) removePeer(k [32]byte) {
	p := d.peers[k]
	if p == nil {
		return
	}
	for _, ip := range p.ips {
		delete(d.table, ip)
	}
	delete(d.peers, k)
	for i, o := range d.order {
		if o == k {
			d.order = append(d.order[:i], d.order[i+1:]...)
			break
		}
	}
}

func (d *fakeDev) addPeer(k [32]byte) *fakePeer {
	p := &fakePeer{key: k}
	d.peers[k] = p
	d.order = append(d.order, k)
	return p
}

// insert re-assigns an address to p, taking it from its holder.
func (d *fakeDev) insert(pf netip.Prefix, p *fakePeer) {
	pf = pf.Masked()
	if old, ok := d.table[pf]; ok {
		if h := d.peers[old]; h != nil {
			for i, ip := range h.ips {
				if ip == pf {
					h.ips = append(h.ips[:i], h.ips[i+1:]...)
					break
				}
			}
		}
	}
	d.table[pf] = p.key
	p.ips = append(p.ips, pf)
}

func (d *fakeDev) removeIP(pf netip.Prefix, p *fakePeer) {
	pf = pf.Masked()
	if holder, ok := d.table[pf]; !ok || holder != p.key {
		return
	}
	delete(d.table, pf)
	for i, ip := range p.ips {
		if ip == pf {
			p.ips = append(p.ips[:i], p.ips[i+1:]...)
			break
		}
	}
}

// staged is ipcSetDevice: the values merged at the blank line.
type staged struct {
	h              [4]rng
	s              [4]uint32
	jmin, jmax, jc uint32
	hpk            [32]byte
}

func (d *fakeDev) stage() *staged {
	return &staged{h: d.h, s: d.s, jmin: d.jmin, jmax: d.jmax, jc: d.jc, hpk: d.hpk}
}

func (s *staged) merge(d *fakeDev) error {
	for i := range s.h {
		for j := i + 1; j < len(s.h); j++ {
			if s.h[i].overlap(s.h[j]) {
				return fmt.Errorf("headers must not overlap")
			}
		}
	}
	d.h = s.h
	if s.hpk != [32]byte{} {
		for i, p := range s.s {
			if p < 12 {
				return fmt.Errorf("S%d must be at least 12", i+1)
			}
		}
	}
	d.s = s.s
	if s.jmin > s.jmax {
		return fmt.Errorf("jmin > jmax")
	}
	d.jmin, d.jmax, d.jc = s.jmin, s.jmax, s.jc
	d.hpk = s.hpk
	return nil
}

var obfTags = map[string]bool{"b": true, "t": true, "r": true, "rc": true, "rd": true, "d": true, "ds": true, "dz": true}

// obfChain mirrors newObfChain's acceptance: no '<' at all is a nil chain,
// which clears the signature (device/obf.go:52-101).
func obfChain(spec string) (string, bool) {
	rest := spec
	n := 0
	for {
		start := strings.IndexByte(rest, '<')
		if start < 0 {
			break
		}
		end := strings.IndexByte(rest[start:], '>')
		if end < 0 {
			return "", false
		}
		fields := strings.Fields(rest[start+1 : start+end])
		if len(fields) == 0 || !obfTags[fields[0]] {
			return "", false
		}
		n++
		rest = rest[start+end+1:]
	}
	if n == 0 {
		return "", true
	}
	return spec, true
}

type fakeEngine struct {
	t     testing.TB
	iface string
	path  string

	mu       sync.Mutex
	dev      *fakeDev
	pid      int32
	ln       net.Listener
	running  bool
	maxPeers int
	portUsed map[uint16]bool
	logs     []string
	sets     []string // every set payload received, as received
	gets     int
	opsPer   []int // operations handled per connection
	// faults
	killAfterLines int // kill the engine after this many lines of the next set
	stall          bool
	refuseKey      map[[32]byte]int // EINVAL at this public_key; count down (-1: always)
	refuseIP       map[netip.Prefix]int
	wg             sync.WaitGroup
}

var nextPID atomic.Int32

func newFakeEngine(t testing.TB, dir, iface string) *fakeEngine {
	f := &fakeEngine{t: t, iface: iface, path: dir + "/" + iface + ".sock", maxPeers: MaxPeers,
		portUsed: map[uint16]bool{}, refuseKey: map[[32]byte]int{}, refuseIP: map[netip.Prefix]int{}}
	f.start()
	t.Cleanup(f.stop)
	return f
}

func (f *fakeEngine) start() {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = os.Remove(f.path)
	ln, err := net.Listen("unix", f.path)
	if err != nil {
		f.t.Fatalf("fake engine listen: %v", err)
	}
	f.ln, f.pid, f.running, f.dev = ln, 4000+nextPID.Add(1), true, newFakeDev()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				f.handle(c)
			}()
		}
	}()
}

// killLocked is kill -9: the socket goes, and every peer with the process.
func (f *fakeEngine) killLocked() {
	if !f.running {
		return
	}
	f.running = false
	_ = f.ln.Close() // unlinks the socket
	f.dev = newFakeDev()
}

func (f *fakeEngine) kill() {
	f.mu.Lock()
	f.killLocked()
	f.mu.Unlock()
}

func (f *fakeEngine) restart() {
	f.kill()
	f.start()
}

func (f *fakeEngine) stop() {
	f.kill()
	f.mu.Lock()
	f.stall = false
	f.mu.Unlock()
	f.wg.Wait()
}

func (f *fakeEngine) logf(format string, a ...any) {
	f.logs = append(f.logs, fmt.Sprintf(format, a...))
}

func (f *fakeEngine) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	bw := bufio.NewWriter(c)
	ops := 0
	defer func() {
		f.mu.Lock()
		f.opsPer = append(f.opsPer, ops)
		f.mu.Unlock()
	}()
	for {
		opLine, err := br.ReadString('\n')
		if err != nil {
			return
		}
		f.mu.Lock()
		stall := f.stall
		f.mu.Unlock()
		if stall {
			_, _ = br.ReadByte() // until the client gives up
			buf := make([]byte, 1)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
			}
		}
		ops++
		var status int64
		switch opLine {
		case "set=1\n":
			var killed bool
			status, killed = f.ipcSet(br)
			if killed {
				return
			}
		case "get=1\n":
			nb, err := br.ReadByte()
			if err != nil {
				return
			}
			if nb != '\n' {
				status = -int64(syscall.EINVAL)
				break
			}
			f.ipcGet(bw)
		default:
			f.mu.Lock()
			f.logf("invalid UAPI operation: %v", opLine)
			f.mu.Unlock()
			return
		}
		if status != 0 {
			f.mu.Lock()
			f.logf("IPC error %d", status)
			f.mu.Unlock()
		}
		_, _ = fmt.Fprintf(bw, "errno=%d\n\n", status)
		_ = bw.Flush()
	}
}

var (
	eINVAL     = -int64(syscall.EINVAL)
	ePROTO     = -int64(syscall.EPROTO)
	eADDRINUSE = -int64(syscall.EADDRINUSE)
)

// ipcSet is IpcSetOperation: a scanner over the buffered reader.
func (f *fakeEngine) ipcSet(r *bufio.Reader) (status int64, killed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var rec strings.Builder
	defer func() { f.sets = append(f.sets, rec.String()) }()
	d := f.dev
	st := d.stage()
	var peer *fakePeer
	dummy, created := false, false
	deviceConfig := true
	lines := 0
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := scanner.Text()
		lines++
		if f.killAfterLines > 0 && lines > f.killAfterLines {
			f.killAfterLines = 0
			f.killLocked()
			return 0, true
		}
		rec.WriteString(line + "\n")
		if line == "" {
			if err := st.merge(d); err != nil {
				return eINVAL, false
			}
			return 0, false
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			f.logf("failed to parse line %q", line)
			return ePROTO, false
		}
		if key == "public_key" {
			deviceConfig = false
			var pk [32]byte
			b, err := hex.DecodeString(value)
			if err != nil || len(b) != 32 {
				return eINVAL, false
			}
			copy(pk[:], b)
			if n, ok := f.refuseKey[pk]; ok && n != 0 {
				f.refuseKey[pk] = n - 1
				return eINVAL, false
			}
			dummy = pk == d.pub
			created = false
			switch {
			case dummy:
				peer = &fakePeer{}
			case d.peers[pk] != nil:
				peer = d.peers[pk]
			default:
				if len(d.peers) >= f.maxPeers {
					return eINVAL, false // "too many peers"
				}
				peer = d.addPeer(pk)
				created = true
			}
			continue
		}
		var errno int64
		if deviceConfig {
			errno = f.deviceLine(d, st, key, value)
		} else {
			errno = f.peerLine(d, &peer, &dummy, created, key, value)
		}
		if errno != 0 {
			return errno, false
		}
	}
	if err := st.merge(d); err != nil {
		return eINVAL, false
	}
	return 0, false
}

func (f *fakeEngine) deviceLine(d *fakeDev, st *staged, key, value string) int64 {
	u := func(bits int) (uint64, bool) {
		n, err := strconv.ParseUint(value, 10, bits)
		return n, err == nil
	}
	switch key {
	case "private_key":
		b, err := hex.DecodeString(value)
		if err != nil || len(b) != 32 {
			return eINVAL
		}
		var sk [32]byte
		copy(sk[:], b)
		if sk != ([32]byte{}) {
			sk[0] &= 248
			sk[31] = (sk[31] & 127) | 64
		}
		if sk == d.priv {
			return 0
		}
		var pub [32]byte
		if sk != ([32]byte{}) {
			k, err := ecdh.X25519().NewPrivateKey(sk[:])
			if err != nil {
				return eINVAL
			}
			copy(pub[:], k.PublicKey().Bytes())
		}
		d.removePeer(pub) // SetPrivateKey drops a peer with the new public key
		d.priv, d.pub = sk, pub
	case "listen_port":
		n, ok := u(16)
		if !ok {
			return eINVAL
		}
		d.port = uint16(n)
		if f.portUsed[d.port] {
			return eADDRINUSE
		}
	case "fwmark":
		n, ok := u(32)
		if !ok {
			return eINVAL
		}
		d.fwmark = uint32(n)
	case "replace_peers":
		if value != "true" {
			return eINVAL
		}
		for _, k := range append([][32]byte(nil), d.order...) {
			d.removePeer(k)
		}
	case "jc", "jmin", "jmax":
		n, ok := u(32)
		if !ok {
			return eINVAL
		}
		switch key {
		case "jc":
			st.jc = uint32(n)
		case "jmin":
			st.jmin = uint32(n)
		default:
			st.jmax = uint32(n)
		}
	case "s1", "s2", "s3", "s4":
		n, ok := u(16)
		if !ok {
			return eINVAL
		}
		st.s[key[1]-'1'] = uint32(n)
	case "h1", "h2", "h3", "h4":
		r, ok := parseRng(value)
		if !ok {
			return eINVAL
		}
		st.h[key[1]-'1'] = r
	case "i1", "i2", "i3", "i4", "i5":
		spec, ok := obfChain(value)
		if !ok {
			return eINVAL
		}
		d.i[key[1]-'1'] = spec
	case "header_protection_key":
		b, err := hex.DecodeString(value)
		if err != nil || len(b) != 32 {
			return eINVAL
		}
		copy(st.hpk[:], b)
	case "content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout", "max_handshake_attempts":
		r, ok := parseRng(value)
		if !ok {
			return eINVAL
		}
		d.ranges[key] = r
	case "random_trailers", "disable_cookies":
		b, err := strconv.ParseBool(value)
		if err != nil {
			return eINVAL
		}
		if key == "random_trailers" {
			d.randomTrailers = b
		} else {
			d.disableCookies = b
		}
	default:
		return eINVAL
	}
	return 0
}

func (f *fakeEngine) peerLine(d *fakeDev, peer **fakePeer, dummy *bool, created bool, key, value string) int64 {
	p := *peer
	switch key {
	case "update_only":
		if value != "true" {
			return eINVAL
		}
		if created && !*dummy {
			d.removePeer(p.key)
			*peer, *dummy = &fakePeer{}, true
		}
	case "remove":
		if value != "true" {
			return eINVAL
		}
		if !*dummy {
			d.removePeer(p.key)
		}
		*peer, *dummy = &fakePeer{}, true
	case "preshared_key":
		b, err := hex.DecodeString(value)
		if err != nil || len(b) != 32 {
			return eINVAL
		}
		copy(p.psk[:], b)
	case "endpoint":
		if _, err := netip.ParseAddrPort(value); err != nil {
			return eINVAL
		}
		p.endpoint = value
	case "persistent_keepalive_interval":
		r, ok := parseRng(value)
		if !ok {
			return eINVAL
		}
		p.keepalive = r
	case "replace_allowed_ips":
		if value != "true" {
			return eINVAL
		}
		if *dummy {
			return 0
		}
		for _, ip := range append([]netip.Prefix(nil), p.ips...) {
			d.removeIP(ip, p)
		}
	case "allowed_ip":
		add := true
		if strings.HasPrefix(value, "-") {
			add, value = false, value[1:]
		}
		pf, err := netip.ParsePrefix(value)
		if err != nil {
			return eINVAL
		}
		if n, ok := f.refuseIP[pf]; ok && n != 0 {
			f.refuseIP[pf] = n - 1
			return eINVAL
		}
		if *dummy {
			return 0
		}
		if add {
			d.insert(pf, p)
		} else {
			d.removeIP(pf, p)
		}
	case "protocol_version":
		if value != "1" {
			return eINVAL
		}
	default:
		return eINVAL
	}
	return 0
}

// ipcGet is IpcGetOperation's output.
func (f *fakeEngine) ipcGet(w *bufio.Writer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	d := f.dev
	var b bytes.Buffer
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	if d.priv != ([32]byte{}) {
		line("private_key=%s", hex.EncodeToString(d.priv[:]))
	}
	if d.port != 0 {
		line("listen_port=%d", d.port)
	}
	if d.fwmark != 0 {
		line("fwmark=%d", d.fwmark)
	}
	for k, v := range map[string]uint32{"jc": d.jc, "jmin": d.jmin, "jmax": d.jmax} {
		if v != 0 {
			line("%s=%d", k, v)
		}
	}
	for i, v := range d.s {
		if v != 0 {
			line("s%d=%d", i+1, v)
		}
	}
	for i, v := range d.h {
		if !v.isZero() {
			line("h%d=%s", i+1, v)
		}
	}
	for i, v := range d.i {
		if v != "" {
			line("i%d=%s", i+1, v)
		}
	}
	if d.hpk != ([32]byte{}) {
		line("header_protection_key=%s", hex.EncodeToString(d.hpk[:]))
	}
	for _, k := range []string{"content_padding_addition", "rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout", "max_handshake_attempts"} {
		if r := d.ranges[k]; !r.isZero() {
			line("%s=%s", k, r)
		}
	}
	line("random_trailers=%d", b2i(d.randomTrailers))
	line("disable_cookies=%d", b2i(d.disableCookies))
	// The engine walks a Go map: the order of peers is random.
	for k, p := range d.peers {
		line("public_key=%s", hex.EncodeToString(k[:]))
		line("preshared_key=%s", hex.EncodeToString(p.psk[:]))
		line("protocol_version=1")
		if p.endpoint != "" {
			line("endpoint=%s", p.endpoint)
		}
		line("last_handshake_time_sec=%d", p.hsSec)
		line("last_handshake_time_nsec=%d", p.hsNsec)
		line("tx_bytes=%d", p.tx)
		line("rx_bytes=%d", p.rx)
		if !p.keepalive.isZero() {
			line("persistent_keepalive_interval=%s", p.keepalive)
		}
		for _, ip := range p.ips {
			line("allowed_ip=%s", ip)
		}
	}
	_, _ = w.Write(b.Bytes())
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// with runs fn on the device under the engine's lock.
func (f *fakeEngine) with(fn func(d *fakeDev)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f.dev)
}

func (f *fakeEngine) setCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sets)
}

func (f *fakeEngine) allSets() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sets...)
}

func (f *fakeEngine) allLogs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.logs...)
}

func (f *fakeEngine) getCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets
}

func (f *fakeEngine) peerIPs(k [32]byte) ([]netip.Prefix, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.dev.peers[k]
	if p == nil {
		return nil, false
	}
	return append([]netip.Prefix(nil), p.ips...), true
}

func (f *fakeEngine) numPeers() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.dev.peers)
}

func (f *fakeEngine) currentPID() int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pid
}
