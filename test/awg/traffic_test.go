//go:build awg

package awggate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Ports of the helper roles on the tunnel addresses.
const (
	portEcho    = 9000 // reflect: echoes every datagram
	portBeacon  = 9001 // the driver: beacons from clients
	portDiscard = 9002 // reflect: counts and drops
	portStats   = 9003 // reflect: answers the discard counters
)

// --- the driver's side ------------------------------------------------------

// pinger sends sequence-numbered UDP datagrams at a fixed rate through a
// tunnel to a reflector and records when each was sent and when its echo
// came back (both Unix nanoseconds; 0 = not yet).
type pinger struct {
	conn       *net.UDPConn
	interval   time.Duration
	sent, recv []atomic.Int64
	next       atomic.Int64
	done       chan struct{}
	wg         sync.WaitGroup
}

func startPinger(dst netip.AddrPort, pps int, maxDuration time.Duration) (*pinger, error) {
	c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(serverIP, 0)), net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return nil, err
	}
	n := pps * int(maxDuration/time.Second)
	p := &pinger{conn: c, interval: time.Second / time.Duration(pps), sent: make([]atomic.Int64, n), recv: make([]atomic.Int64, n), done: make(chan struct{})}
	p.wg.Add(2)
	go p.send()
	go p.receive()
	return p, nil
}

func (p *pinger) send() {
	defer p.wg.Done()
	tick := time.NewTicker(p.interval)
	defer tick.Stop()
	buf := make([]byte, 64)
	for {
		select {
		case <-p.done:
			return
		case <-tick.C:
		}
		seq := p.next.Load()
		if int(seq) >= len(p.sent) {
			return
		}
		putU64(buf, uint64(seq))
		now := time.Now().UnixNano()
		putU64(buf[8:], uint64(now))
		p.sent[seq].Store(now)
		p.next.Add(1)
		// A send error (no route while a peer is being changed) is a lost
		// packet like any other.
		_, _ = p.conn.Write(buf)
	}
}

func (p *pinger) receive() {
	defer p.wg.Done()
	buf := make([]byte, 128)
	for {
		n, err := p.conn.Read(buf)
		if err != nil {
			select {
			case <-p.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // ECONNREFUSED from an ICMP error: keep reading
		}
		if n < 16 {
			continue
		}
		seq := getU64(buf)
		if seq < uint64(len(p.recv)) && p.recv[seq].Load() == 0 {
			p.recv[seq].Store(time.Now().UnixNano())
		}
	}
}

func (p *pinger) stop() {
	close(p.done)
	_ = p.conn.Close()
	p.wg.Wait()
}

// window is what the pinger saw for the datagrams sent in [from, to].
type window struct {
	Sent, Lost int
	// MaxGapMs is the longest time between two consecutive echoes in the
	// window: a session reset shows as a gap of seconds.
	MaxGapMs        float64
	RTTp50Ms        float64
	RTTp99Ms        float64
	RTTMaxMs        float64
	FirstLostOffset float64 `json:",omitempty"` // seconds after from
}

// window evaluates [from, to]; echoes later than 1 s count as lost. Call it
// at least 1 s after to.
func (p *pinger) window(from, to time.Time) window {
	var w window
	var rtts []float64
	var last int64
	n := int(p.next.Load())
	for i := range n {
		s := p.sent[i].Load()
		if s < from.UnixNano() || s > to.UnixNano() {
			continue
		}
		w.Sent++
		r := p.recv[i].Load()
		if r == 0 || r-s > int64(time.Second) {
			if w.Lost == 0 {
				w.FirstLostOffset = float64(s-from.UnixNano()) / 1e9
			}
			w.Lost++
			continue
		}
		rtts = append(rtts, float64(r-s)/1e6)
		if last != 0 && float64(r-last)/1e6 > w.MaxGapMs {
			w.MaxGapMs = float64(r-last) / 1e6
		}
		last = r
	}
	if len(rtts) > 0 {
		slices.Sort(rtts)
		w.RTTp50Ms = rtts[len(rtts)/2]
		w.RTTp99Ms = rtts[len(rtts)*99/100]
		w.RTTMaxMs = rtts[len(rtts)-1]
	}
	return w
}

// lastEcho is the time of the newest echo.
func (p *pinger) lastEcho() time.Time {
	var last int64
	for i := range int(p.next.Load()) {
		if r := p.recv[i].Load(); r > last {
			last = r
		}
	}
	return time.Unix(0, last)
}

// beacons records, per source address, the newest datagram that reached
// the engine's address on portBeacon.
type beacons struct {
	conn *net.UDPConn
	mu   sync.Mutex
	last map[netip.Addr]time.Time
	n    map[netip.Addr]int
}

func listenBeacons() (*beacons, error) {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(serverIP, portBeacon)))
	if err != nil {
		return nil, err
	}
	b := &beacons{conn: c, last: map[netip.Addr]time.Time{}, n: map[netip.Addr]int{}}
	go func() {
		buf := make([]byte, 128)
		for {
			_, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			b.mu.Lock()
			b.last[from.Addr()] = time.Now()
			b.n[from.Addr()]++
			b.mu.Unlock()
		}
	}()
	return b, nil
}

func (b *beacons) from(a netip.Addr) (time.Time, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.last[a], b.n[a]
}

// discard sends n datagrams of size bytes to the reflector's discard port
// at about pps, and asks the reflector how many it got.
func blast(dst netip.Addr, n, size, pps int) error {
	c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(serverIP, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, portDiscard)))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	buf := make([]byte, size)
	tick := time.NewTicker(time.Second / time.Duration(pps))
	defer tick.Stop()
	for range n {
		<-tick.C
		if _, err := c.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

// reflectorStats asks a reflector for its discard counters ("reset" first
// zeroes them).
func reflectorStats(dst netip.Addr, cmd string) (pkts, bytes int64, err error) {
	return statsFrom(serverIP, dst, cmd)
}

func statsFrom(src, dst netip.Addr, cmd string) (pkts, bytes int64, err error) {
	c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, portStats)))
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = c.Close() }()
	buf := make([]byte, 64)
	for range 5 {
		if _, err := c.Write([]byte(cmd)); err != nil {
			return 0, 0, err
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, err := c.Read(buf)
		if err != nil {
			continue
		}
		f := strings.Fields(string(buf[:n]))
		if len(f) != 2 {
			return 0, 0, fmt.Errorf("stats reply %q", buf[:n])
		}
		pkts, _ = strconv.ParseInt(f[0], 10, 64)
		bytes, _ = strconv.ParseInt(f[1], 10, 64)
		return pkts, bytes, nil
	}
	return 0, 0, errors.New("no stats reply")
}

// --- the helper roles (other containers) -----------------------------------

func runRole(role string) int {
	var err error
	switch role {
	case "reflect":
		err = reflect()
	case "listen":
		err = listen()
	case "probe":
		err = probe()
	case "get":
		err = dumpGet()
	case "set":
		err = setFromStdin()
	case "stats":
		err = printStats()
	default:
		err = fmt.Errorf("unknown role %q", role)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "awggate %s: %v\n", role, err)
		return 1
	}
	return 0
}

// reflect runs on a client: echo on portEcho, a counting discard on
// portDiscard and its counters on portStats, all on AWG_GATE_LISTEN_IP;
// with AWG_GATE_BEACON=ip:port also a beacon of AWG_GATE_BEACON_PPS (100)
// datagrams a second to that address. Runs until SIGTERM.
func reflect() error {
	ip, err := netip.ParseAddr(os.Getenv("AWG_GATE_LISTEN_IP"))
	if err != nil {
		return fmt.Errorf("AWG_GATE_LISTEN_IP: %w", err)
	}
	listenUDP := func(port uint16) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port)))
	}
	echo, err := listenUDP(portEcho)
	if err != nil {
		return err
	}
	disc, err := listenUDP(portDiscard)
	if err != nil {
		return err
	}
	stats, err := listenUDP(portStats)
	if err != nil {
		return err
	}
	var pkts, bytes atomic.Int64
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := disc.Read(buf)
			if err != nil {
				return
			}
			pkts.Add(1)
			bytes.Add(int64(n))
		}
	}()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := stats.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if string(buf[:n]) == "reset" {
				pkts.Store(0)
				bytes.Store(0)
			}
			_, _ = stats.WriteToUDPAddrPort(fmt.Appendf(nil, "%d %d", pkts.Load(), bytes.Load()), from)
		}
	}()
	if dst := os.Getenv("AWG_GATE_BEACON"); dst != "" {
		ap, err := netip.ParseAddrPort(dst)
		if err != nil {
			return fmt.Errorf("AWG_GATE_BEACON: %w", err)
		}
		pps := 100
		if v, err := strconv.Atoi(os.Getenv("AWG_GATE_BEACON_PPS")); err == nil && v > 0 {
			pps = v
		}
		c, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)), net.UDPAddrFromAddrPort(ap))
		if err != nil {
			return err
		}
		go func() {
			buf := make([]byte, 32)
			tick := time.NewTicker(time.Second / time.Duration(pps))
			for seq := uint64(0); ; seq++ {
				<-tick.C
				putU64(buf, seq)
				_, _ = c.Write(buf)
			}
		}()
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	<-ctx.Done()
	return nil
}

// listen (test 7) accepts on every AWG_GATE_LISTEN entry ("udp:IP:PORT" or
// "tcp:IP:PORT", comma separated) and appends one line per datagram or
// connection to AWG_GATE_LOG: "udp DST SRC" / "tcp DST SRC". Runs until
// SIGTERM.
func listen() error {
	logf, err := os.OpenFile(os.Getenv("AWG_GATE_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	record := func(proto string, dst, src net.Addr) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = fmt.Fprintf(logf, "%s %s %s\n", proto, dst, src)
		_ = logf.Sync()
	}
	for _, spec := range strings.Split(os.Getenv("AWG_GATE_LISTEN"), ",") {
		proto, addr, ok := strings.Cut(spec, ":")
		if !ok {
			return fmt.Errorf("bad listen entry %q", spec)
		}
		switch proto {
		case "udp":
			c, err := net.ListenPacket("udp4", addr)
			if err != nil {
				return err
			}
			go func() {
				buf := make([]byte, 65536)
				for {
					_, from, err := c.ReadFrom(buf)
					if err != nil {
						return
					}
					record("udp", c.LocalAddr(), from)
				}
			}()
		case "tcp":
			l, err := net.Listen("tcp4", addr)
			if err != nil {
				return err
			}
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					record("tcp", c.LocalAddr(), c.RemoteAddr())
					_ = c.Close()
				}
			}()
		default:
			return fmt.Errorf("bad listen entry %q", spec)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	<-ctx.Done()
	return nil
}

// dumpGet prints the get of AWG_GATE_SOCKET with private_key and
// preshared_key values replaced (a debugging aid for the runbook).
func dumpGet() error {
	c, err := net.DialTimeout("unix", os.Getenv("AWG_GATE_SOCKET"), 5*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("get=1\n\n")); err != nil {
		return err
	}
	buf := make([]byte, 1<<16)
	var all []byte
	for {
		n, err := c.Read(buf)
		all = append(all, buf[:n]...)
		if err != nil || strings.HasSuffix(string(all), "\n\n") {
			break
		}
	}
	for _, l := range strings.Split(string(all), "\n") {
		if k, _, ok := strings.Cut(l, "="); ok && (k == "private_key" || k == "preshared_key") {
			l = k + "=(redacted)"
		}
		fmt.Println(l)
	}
	return nil
}

// setFromStdin sends the lines on stdin as one set to AWG_GATE_SOCKET and
// prints the errno (test 7's set-up of the clients).
func setFromStdin() error {
	b, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	r, err := uapi{path: os.Getenv("AWG_GATE_SOCKET"), timeout: 10 * time.Second}.set(b)
	if err != nil {
		return err
	}
	fmt.Printf("errno=%d\n", r.Errno)
	if r.Errno != 0 {
		return fmt.Errorf("errno=%d", r.Errno)
	}
	return nil
}

// printStats prints a reflector's discard counters at AWG_GATE_STATS
// (IP), "PACKETS BYTES", sent from AWG_GATE_SRC when set.
func printStats() error {
	ip, err := netip.ParseAddr(os.Getenv("AWG_GATE_STATS"))
	if err != nil {
		return err
	}
	src := serverIP
	if s := os.Getenv("AWG_GATE_SRC"); s != "" {
		if src, err = netip.ParseAddr(s); err != nil {
			return err
		}
	}
	pkts, bytes, err := statsFrom(src, ip, "get")
	if err != nil {
		return err
	}
	fmt.Println(pkts, bytes)
	return nil
}

// probe (test 7) sends to AWG_GATE_PROBE ("udp:IP:PORT" or "tcp:IP:PORT"),
// from AWG_GATE_SRC when set: three datagrams, or one connection attempt
// with a 3 s timeout. It prints "sent", "connected" or "failed: ..." and
// always succeeds: the caller decides what was expected.
func probe() error {
	proto, addr, ok := strings.Cut(os.Getenv("AWG_GATE_PROBE"), ":")
	if !ok {
		return errors.New("AWG_GATE_PROBE must be udp:IP:PORT or tcp:IP:PORT")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	if s := os.Getenv("AWG_GATE_SRC"); s != "" {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return err
		}
		if proto == "udp" {
			d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))
		} else {
			d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0))
		}
	}
	switch proto {
	case "udp":
		c, err := d.Dial("udp4", addr)
		if err != nil {
			fmt.Println("failed:", err)
			return nil
		}
		defer func() { _ = c.Close() }()
		for range 3 {
			_, _ = c.Write([]byte("routevpn-gate-probe"))
			time.Sleep(50 * time.Millisecond)
		}
		fmt.Println("sent")
	case "tcp":
		c, err := d.Dial("tcp4", addr)
		if err != nil {
			fmt.Println("failed:", err)
			return nil
		}
		_ = c.Close()
		fmt.Println("connected")
	default:
		return fmt.Errorf("bad probe %q", proto)
	}
	return nil
}
