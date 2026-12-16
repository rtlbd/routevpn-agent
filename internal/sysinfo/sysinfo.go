// Package sysinfo reads the host metrics a heartbeat carries from /proc
// and the root filesystem (Linux), and the host facts from /proc, /etc and
// the build. Rates are measured between two calls of Sample.
package sysinfo

import (
	"bufio"
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Metrics is one sample.
type Metrics struct {
	CPUPercent       float64
	MemoryUsedBytes  uint64
	MemoryTotalBytes uint64
	RxBytesPerSecond uint64
	TxBytesPerSecond uint64
	UptimeSeconds    uint64
	// Host is the load, swap and root filesystem; nil when any of them
	// could not be read.
	Host *Host
}

// Host is the host's load averages, swap and root filesystem.
type Host struct {
	Load1, Load5, Load15 float64
	SwapUsedBytes        uint64
	SwapTotalBytes       uint64
	// DiskUsedBytes and DiskTotalBytes describe the root filesystem as df
	// does: total is used plus what unprivileged users may still use.
	DiskUsedBytes  uint64
	DiskTotalBytes uint64
}

// Sampler keeps the previous reading for rates.
type Sampler struct {
	root string // "/proc" (tests use a fixture directory)
	etc  string // "/etc"
	disk string // the filesystem measured: "/"

	mu sync.Mutex
	// cpuOK and netOK say whether the previous reading of each succeeded;
	// a failed reading is not a baseline for the next rate.
	cpuOK, netOK bool
	prevAt       time.Time
	prevBusy     uint64
	prevAll      uint64
	prevRx       uint64
	prevTx       uint64
}

// New returns a sampler of /proc.
func New() *Sampler { return &Sampler{root: "/proc", etc: "/etc", disk: "/"} }

// NewAt returns a sampler of another proc root (tests): /etc is root/etc
// and the filesystem measured is the one holding root.
func NewAt(root string) *Sampler {
	return &Sampler{root: root, etc: filepath.Join(root, "etc"), disk: root}
}

func (s *Sampler) read(name string) ([]byte, error) { return os.ReadFile(filepath.Join(s.root, name)) } //nolint:gosec // fixed /proc file names

// Sample reads the metrics. Rates are 0 on the first call. Fields that
// cannot be read stay 0; the error reports the first failure.
func (s *Sampler) Sample(now time.Time) (Metrics, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var m Metrics
	var errs []error
	busy, all, cpuErr := s.cpu()
	if cpuErr != nil {
		errs = append(errs, cpuErr)
	}
	rx, tx, netErr := s.net()
	if netErr != nil {
		errs = append(errs, netErr)
	}
	if s.cpuOK && cpuErr == nil {
		if dAll := all - s.prevAll; all > s.prevAll && busy >= s.prevBusy {
			m.CPUPercent = float64(busy-s.prevBusy) / float64(dAll) * 100
		}
	}
	if s.netOK && netErr == nil {
		if secs := now.Sub(s.prevAt).Seconds(); secs > 0 {
			if rx >= s.prevRx {
				m.RxBytesPerSecond = uint64(float64(rx-s.prevRx) / secs)
			}
			if tx >= s.prevTx {
				m.TxBytesPerSecond = uint64(float64(tx-s.prevTx) / secs)
			}
		}
	}
	s.cpuOK, s.netOK = cpuErr == nil, netErr == nil
	s.prevAt, s.prevBusy, s.prevAll, s.prevRx, s.prevTx = now, busy, all, rx, tx
	var err error
	var swapTotal, swapUsed uint64
	if m.MemoryTotalBytes, m.MemoryUsedBytes, swapTotal, swapUsed, err = s.mem(); err != nil {
		errs = append(errs, err)
	}
	if h, herr := s.host(); herr != nil {
		errs = append(errs, herr)
	} else if err == nil {
		h.SwapTotalBytes, h.SwapUsedBytes = swapTotal, swapUsed
		m.Host = h
	}
	if m.UptimeSeconds, err = s.uptime(); err != nil {
		errs = append(errs, err)
	}
	if m.CPUPercent > 100 {
		m.CPUPercent = 100
	}
	return m, errors.Join(errs...)
}

// cpu returns busy and total jiffies from the "cpu" line of /proc/stat.
func (s *Sampler) cpu() (busy, all uint64, err error) {
	raw, err := s.read("stat")
	if err != nil {
		return 0, 0, err
	}
	line, _, _ := bytes.Cut(raw, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, errors.New("sysinfo: unexpected /proc/stat")
	}
	var v []uint64
	for _, x := range f[1:] {
		n, err := strconv.ParseUint(x, 10, 64)
		if err != nil {
			return 0, 0, errors.New("sysinfo: unexpected /proc/stat")
		}
		v = append(v, n)
	}
	// user nice system idle iowait irq softirq steal (guest is part of user)
	for i, n := range v {
		if i >= 8 {
			break
		}
		all += n
		if i != 3 && i != 4 { // idle, iowait
			busy += n
		}
	}
	return busy, all, nil
}

// mem returns memory and swap from /proc/meminfo.
func (s *Sampler) mem() (total, used, swapTotal, swapUsed uint64, err error) {
	raw, err := s.read("meminfo")
	if err != nil {
		return 0, 0, 0, 0, err
	}
	var avail, swapFree uint64
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = n * 1024
		case "MemAvailable:":
			avail = n * 1024
		case "SwapTotal:":
			swapTotal = n * 1024
		case "SwapFree:":
			swapFree = n * 1024
		}
	}
	if total == 0 {
		return 0, 0, 0, 0, errors.New("sysinfo: no MemTotal in /proc/meminfo")
	}
	if avail <= total {
		used = total - avail
	}
	if swapFree <= swapTotal {
		swapUsed = swapTotal - swapFree
	}
	return total, used, swapTotal, swapUsed, nil
}

// MaxLoad bounds a reported load average (the Core refuses larger ones).
const MaxLoad = 10000

// host reads the load averages and the root filesystem; swap comes from
// mem.
func (s *Sampler) host() (*Host, error) {
	raw, err := s.read("loadavg")
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(raw))
	if len(f) < 3 {
		return nil, errors.New("sysinfo: unexpected /proc/loadavg")
	}
	var load [3]float64
	for i := range load {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil || v < 0 || math.IsNaN(v) {
			return nil, errors.New("sysinfo: unexpected /proc/loadavg")
		}
		load[i] = min(v, MaxLoad)
	}
	used, total, err := diskUsage(s.disk)
	if err != nil {
		return nil, err
	}
	return &Host{Load1: load[0], Load5: load[1], Load15: load[2], DiskUsedBytes: used, DiskTotalBytes: total}, nil
}

// net sums received and sent bytes over all interfaces but loopback.
func (s *Sampler) net() (rx, tx uint64, err error) {
	raw, err := s.read("net/dev")
	if err != nil {
		return 0, 0, err
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(name) == "lo" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		r, err1 := strconv.ParseUint(f[0], 10, 64)
		t, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 == nil && err2 == nil {
			rx += r
			tx += t
		}
	}
	return rx, tx, nil
}

func (s *Sampler) uptime() (uint64, error) {
	raw, err := s.read("uptime")
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(raw))
	if len(f) == 0 {
		return 0, errors.New("sysinfo: unexpected /proc/uptime")
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil || v < 0 {
		return 0, errors.New("sysinfo: unexpected /proc/uptime")
	}
	return uint64(v), nil
}
