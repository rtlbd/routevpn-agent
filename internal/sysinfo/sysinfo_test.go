package sysinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type fixture struct {
	t    *testing.T
	root string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, root: t.TempDir()}
	if err := os.Mkdir(filepath.Join(f.root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.write("stat", statText(0, 0, 0, 0, 0, 0, 0, 0))
	f.write("meminfo", "MemTotal:       2048 kB\nMemFree:         100 kB\nMemAvailable:    1024 kB\nSwapTotal:       512 kB\nSwapFree:        384 kB\n")
	f.write("net/dev", netDev(0, 0, 0, 0))
	f.write("uptime", "12345.67 54321.00\n")
	f.write("loadavg", "0.92 1.10 0.87 1/234 5678\n")
	return f
}

func (f *fixture) write(name, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, name), []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) remove(name string) {
	f.t.Helper()
	if err := os.Remove(filepath.Join(f.root, name)); err != nil {
		f.t.Fatal(err)
	}
}

// statText is /proc/stat with the given aggregate cpu fields, plus the
// guest fields and per-CPU lines the sampler must ignore.
func statText(user, nice, system, idle, iowait, irq, softirq, steal uint64) string {
	return "cpu  " + join(user, nice, system, idle, iowait, irq, softirq, steal) + " 999999 999999\n" +
		"cpu0 1 2 3 4 5 6 7 8 0 0\n" +
		"intr 12345\nctxt 678\n"
}

func join(v ...uint64) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = u(n)
	}
	return strings.Join(s, " ")
}

func u(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// netDev is /proc/net/dev with eth0 and wg0 sharing the given totals, and
// a loopback interface with huge counters that must be excluded.
func netDev(ethRx, ethTx, wgRx, wgTx uint64) string {
	return "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo: 99999999 1000 0 0 0 0 0 0 99999999 1000 0 0 0 0 0 0\n" +
		"  eth0: " + u(ethRx) + " 10 0 0 0 0 0 0 " + u(ethTx) + " 10 0 0 0 0 0 0\n" +
		"   wg0:" + u(wgRx) + " 5 0 0 0 0 0 0 " + u(wgTx) + " 5 0 0 0 0 0 0\n" +
		"  bad0: short line\n" +
		"  bad1: x 0 0 0 0 0 0 0 y 0 0 0 0 0 0 0\n"
}

func sample(t *testing.T, s *Sampler, at time.Time) Metrics {
	t.Helper()
	m, err := s.Sample(at)
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	return m
}

func TestNew(t *testing.T) {
	if New().root != "/proc" {
		t.Fatal("New does not sample /proc")
	}
}

func TestFirstSample(t *testing.T) {
	f := newFixture(t)
	f.write("stat", statText(100, 0, 50, 800, 50, 0, 0, 0))
	f.write("net/dev", netDev(1000, 2000, 300, 400))
	m := sample(t, NewAt(f.root), t0)
	if m.Host == nil {
		t.Fatal("no host metrics")
	}
	m.Host = nil // TestHost
	want := Metrics{
		MemoryTotalBytes: 2048 * 1024,
		MemoryUsedBytes:  (2048 - 1024) * 1024,
		UptimeSeconds:    12345,
	}
	if m != want {
		t.Fatalf("first Sample = %+v, want %+v (rates are 0 on the first call)", m, want)
	}
}

func TestRates(t *testing.T) {
	f := newFixture(t)
	s := NewAt(f.root)
	// busy = user+nice+system+irq+softirq+steal; total adds idle and iowait.
	f.write("stat", statText(100, 0, 50, 800, 50, 0, 0, 0)) // busy 150, all 1000
	f.write("net/dev", netDev(1000, 2000, 300, 400))
	sample(t, s, t0)

	f.write("stat", statText(200, 10, 90, 1100, 100, 5, 5, 40)) // busy 350, all 1550
	f.write("net/dev", netDev(1000+6000, 2000+1000, 300+4000, 400+1000))
	m := sample(t, s, t0.Add(10*time.Second))
	if want := float64(200) / float64(550) * 100; m.CPUPercent != want {
		t.Fatalf("CPUPercent = %v, want %v", m.CPUPercent, want)
	}
	if m.RxBytesPerSecond != 1000 || m.TxBytesPerSecond != 200 {
		t.Fatalf("rates = %d/%d, want 1000/200 (loopback excluded)", m.RxBytesPerSecond, m.TxBytesPerSecond)
	}

	// Rates are per second of the interval between calls.
	f.write("net/dev", netDev(7000+500, 3000, 4300, 1400+250))
	m = sample(t, s, t0.Add(10*time.Second+500*time.Millisecond))
	if m.RxBytesPerSecond != 1000 || m.TxBytesPerSecond != 500 {
		t.Fatalf("half-second rates = %d/%d, want 1000/500", m.RxBytesPerSecond, m.TxBytesPerSecond)
	}
	if m.CPUPercent != 0 {
		t.Fatalf("CPUPercent with unchanged jiffies = %v, want 0", m.CPUPercent)
	}
}

func TestCPUBounds(t *testing.T) {
	tests := []struct {
		name    string
		next    string
		wantCPU float64
	}{
		{"all busy", statText(1100, 0, 0, 0, 0, 0, 0, 0), 100},
		{"all idle", statText(100, 0, 0, 1000, 0, 0, 0, 0), 0},
		{"iowait is idle", statText(100, 0, 0, 0, 1000, 0, 0, 0), 0},
		{"counters went back", statText(50, 0, 0, 2000, 0, 0, 0, 0), 0},
		{"total unchanged", statText(100, 0, 0, 0, 0, 0, 0, 0), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			s := NewAt(f.root)
			f.write("stat", statText(100, 0, 0, 0, 0, 0, 0, 0))
			sample(t, s, t0)
			f.write("stat", tt.next)
			m := sample(t, s, t0.Add(time.Second))
			if m.CPUPercent != tt.wantCPU {
				t.Fatalf("CPUPercent = %v, want %v", m.CPUPercent, tt.wantCPU)
			}
		})
	}
}

func TestNetCountersReset(t *testing.T) {
	f := newFixture(t)
	s := NewAt(f.root)
	f.write("net/dev", netDev(10000, 10000, 0, 0))
	sample(t, s, t0)
	// An interface went away or its counters reset: no bogus huge rate.
	f.write("net/dev", netDev(100, 20000, 0, 0))
	m := sample(t, s, t0.Add(time.Second))
	if m.RxBytesPerSecond != 0 || m.TxBytesPerSecond != 10000 {
		t.Fatalf("rates = %d/%d, want 0/10000", m.RxBytesPerSecond, m.TxBytesPerSecond)
	}
	// The lower reading is the new baseline.
	f.write("net/dev", netDev(600, 20000, 0, 0))
	m = sample(t, s, t0.Add(2*time.Second))
	if m.RxBytesPerSecond != 500 {
		t.Fatalf("rx rate after reset = %d, want 500", m.RxBytesPerSecond)
	}
}

func TestNoTimeElapsed(t *testing.T) {
	f := newFixture(t)
	s := NewAt(f.root)
	sample(t, s, t0)
	f.write("net/dev", netDev(1000, 1000, 0, 0))
	for _, at := range []time.Time{t0, t0.Add(-time.Second)} {
		m := sample(t, s, at)
		if m.RxBytesPerSecond != 0 || m.TxBytesPerSecond != 0 {
			t.Fatalf("rates with a non-positive interval = %d/%d", m.RxBytesPerSecond, m.TxBytesPerSecond)
		}
	}
}

func TestMemory(t *testing.T) {
	tests := []struct {
		name, meminfo string
		total, used   uint64
		err           string
	}{
		{"normal", "MemTotal: 8000 kB\nMemFree: 1000 kB\nMemAvailable: 3000 kB\n", 8000 * 1024, 5000 * 1024, ""},
		{"order independent", "MemAvailable: 3000 kB\nMemTotal: 8000 kB\n", 8000 * 1024, 5000 * 1024, ""},
		{"no MemAvailable", "MemTotal: 8000 kB\nMemFree: 1000 kB\n", 8000 * 1024, 8000 * 1024, ""},
		{"available above total", "MemTotal: 8000 kB\nMemAvailable: 9000 kB\n", 8000 * 1024, 0, ""},
		{"junk lines skipped", "garbage\nMemTotal: x kB\nMemTotal: 4 kB\n\nMemAvailable: 1 kB\n", 4 * 1024, 3 * 1024, ""},
		{"no MemTotal", "MemFree: 1000 kB\n", 0, 0, "no MemTotal"},
		{"empty", "", 0, 0, "no MemTotal"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.write("meminfo", tt.meminfo)
			m, err := NewAt(f.root).Sample(t0)
			if tt.err == "" && err != nil {
				t.Fatal(err)
			}
			if tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Fatalf("err = %v, want containing %q", err, tt.err)
			}
			if m.MemoryTotalBytes != tt.total || m.MemoryUsedBytes != tt.used {
				t.Fatalf("memory = %d/%d, want %d/%d", m.MemoryUsedBytes, m.MemoryTotalBytes, tt.used, tt.total)
			}
			if m.UptimeSeconds != 12345 {
				t.Fatalf("other fields not read: %+v", m)
			}
		})
	}
}

func TestUptime(t *testing.T) {
	tests := []struct {
		in   string
		want uint64
		bad  bool
	}{
		{"12345.67 54321.00\n", 12345, false},
		{"0.99 0.00", 0, false},
		{"86400", 86400, false},
		{"", 0, true},
		{"   \n", 0, true},
		{"abc 1", 0, true},
		{"-5.0 1", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			f := newFixture(t)
			f.write("uptime", tt.in)
			m, err := NewAt(f.root).Sample(t0)
			if tt.bad != (err != nil) {
				t.Fatalf("err = %v, want error: %v", err, tt.bad)
			}
			if tt.bad && !strings.Contains(err.Error(), "unexpected /proc/uptime") {
				t.Fatalf("err = %v", err)
			}
			if m.UptimeSeconds != tt.want {
				t.Fatalf("UptimeSeconds = %d, want %d", m.UptimeSeconds, tt.want)
			}
		})
	}
}

func TestBadStat(t *testing.T) {
	for _, in := range []string{"", "intr 1 2 3 4 5\n", "cpu 1 2 3\n", "cpu 1 2 x 4 5\n", "cpu0 1 2 3 4 5\n"} {
		t.Run(in, func(t *testing.T) {
			f := newFixture(t)
			f.write("stat", in)
			m, err := NewAt(f.root).Sample(t0)
			if err == nil || !strings.Contains(err.Error(), "unexpected /proc/stat") {
				t.Fatalf("err = %v", err)
			}
			if m.MemoryTotalBytes == 0 || m.UptimeSeconds == 0 {
				t.Fatalf("readable fields were not filled: %+v", m)
			}
		})
	}
}

func TestMissingFiles(t *testing.T) {
	for _, name := range []string{"stat", "meminfo", "net/dev", "uptime", "loadavg"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.remove(name)
			m, err := NewAt(f.root).Sample(t0)
			if !os.IsNotExist(unwrapFirst(err)) || !strings.Contains(err.Error(), name) {
				t.Fatalf("err = %v, want a not-exist error for %s", err, name)
			}
			if name != "meminfo" && m.MemoryTotalBytes != 2048*1024 {
				t.Fatalf("memory not read: %+v", m)
			}
			if name != "uptime" && m.UptimeSeconds != 12345 {
				t.Fatalf("uptime not read: %+v", m)
			}
			if (name == "loadavg" || name == "meminfo") != (m.Host == nil) {
				t.Fatalf("host = %+v without %s", m.Host, name)
			}
		})
	}
	// Everything missing: every failure is reported, nothing panics.
	m, err := NewAt(filepath.Join(t.TempDir(), "nothing")).Sample(t0)
	if err == nil || m != (Metrics{}) {
		t.Fatalf("Sample of an empty root = %+v, %v", m, err)
	}
	if n := len(err.(interface{ Unwrap() []error }).Unwrap()); n != 5 {
		t.Fatalf("%d errors reported, want 5: %v", n, err)
	}
}

func unwrapFirst(err error) error {
	if j, ok := err.(interface{ Unwrap() []error }); ok && len(j.Unwrap()) > 0 {
		return j.Unwrap()[0]
	}
	return err
}

// A reading that failed must not become the baseline: the next rate would
// otherwise be the whole counter since boot divided by one interval.
func TestFailedReadingIsNotABaseline(t *testing.T) {
	f := newFixture(t)
	s := NewAt(f.root)
	f.write("stat", statText(1000, 0, 0, 9000, 0, 0, 0, 0))
	f.write("net/dev", netDev(1_000_000_000, 1_000_000_000, 0, 0))
	sample(t, s, t0)

	// Both files unreadable for one sample.
	f.remove("stat")
	f.remove("net/dev")
	if m, err := s.Sample(t0.Add(time.Second)); err == nil || m.CPUPercent != 0 || m.RxBytesPerSecond != 0 || m.TxBytesPerSecond != 0 {
		t.Fatalf("Sample with unreadable files = %+v, %v", m, err)
	}

	f.write("stat", statText(1010, 0, 0, 9090, 0, 0, 0, 0))
	f.write("net/dev", netDev(1_000_000_100, 1_000_000_000, 0, 0))
	m := sample(t, s, t0.Add(2*time.Second))
	if m.RxBytesPerSecond > 100 || m.TxBytesPerSecond != 0 {
		t.Fatalf("rates after a failed reading = %d/%d; a failed reading became the baseline", m.RxBytesPerSecond, m.TxBytesPerSecond)
	}
	if m.CPUPercent > 10 {
		t.Fatalf("CPUPercent after a failed reading = %v; a failed reading became the baseline", m.CPUPercent)
	}
}

func TestFirstReadingFailedThenRecovers(t *testing.T) {
	f := newFixture(t)
	s := NewAt(f.root)
	f.remove("net/dev")
	if _, err := s.Sample(t0); err == nil {
		t.Fatal("no error for a missing net/dev")
	}
	f.write("net/dev", netDev(5_000_000_000, 5_000_000_000, 0, 0))
	m := sample(t, s, t0.Add(time.Second))
	if m.RxBytesPerSecond != 0 || m.TxBytesPerSecond != 0 {
		t.Fatalf("rates = %d/%d, want 0 (no valid previous reading)", m.RxBytesPerSecond, m.TxBytesPerSecond)
	}
	f.write("net/dev", netDev(5_000_000_300, 5_000_000_000, 0, 0))
	if m := sample(t, s, t0.Add(2*time.Second)); m.RxBytesPerSecond != 300 {
		t.Fatalf("rx rate = %d, want 300", m.RxBytesPerSecond)
	}
}

func TestConcurrentSample(t *testing.T) {
	f := newFixture(t)
	s := NewAt(f.root)
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 20; j++ {
				if _, err := s.Sample(t0.Add(time.Duration(i*100+j) * time.Second)); err != nil {
					t.Error(err)
					return
				}
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		<-done
	}
}
