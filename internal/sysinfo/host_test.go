package sysinfo

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHost(t *testing.T) {
	f := newFixture(t)
	m, err := NewAt(f.root).Sample(t0)
	if err != nil {
		t.Fatal(err)
	}
	h := m.Host
	if h == nil {
		t.Fatal("no host metrics")
	}
	if h.Load1 != 0.92 || h.Load5 != 1.10 || h.Load15 != 0.87 {
		t.Errorf("load = %v %v %v", h.Load1, h.Load5, h.Load15)
	}
	if h.SwapTotalBytes != 512*1024 || h.SwapUsedBytes != 128*1024 {
		t.Errorf("swap = %d/%d", h.SwapUsedBytes, h.SwapTotalBytes)
	}
	if h.DiskTotalBytes == 0 || h.DiskUsedBytes > h.DiskTotalBytes {
		t.Errorf("disk = %d/%d", h.DiskUsedBytes, h.DiskTotalBytes)
	}
}

func TestLoadAverage(t *testing.T) {
	tests := []struct {
		name, in    string
		l1, l5, l15 float64
		ok          bool
	}{
		{"normal", "0.50 0.25 0.10 1/100 42\n", 0.5, 0.25, 0.1, true},
		{"three fields", "3 2 1", 3, 2, 1, true},
		{"clamped", "20000 1 1 1/1 1\n", MaxLoad, 1, 1, true},
		{"short", "0.5 0.2\n", 0, 0, 0, false},
		{"empty", "", 0, 0, 0, false},
		{"negative", "-1 0 0 1/1 1\n", 0, 0, 0, false},
		{"nan", "NaN 0 0 1/1 1\n", 0, 0, 0, false},
		{"junk", "a b c\n", 0, 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.write("loadavg", tt.in)
			m, err := NewAt(f.root).Sample(t0)
			if !tt.ok {
				if err == nil || !strings.Contains(err.Error(), "loadavg") || m.Host != nil {
					t.Fatalf("Sample = %+v, %v; want a loadavg error and no host", m.Host, err)
				}
				if m.MemoryTotalBytes != 2048*1024 {
					t.Fatalf("other fields not read: %+v", m)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if m.Host.Load1 != tt.l1 || m.Host.Load5 != tt.l5 || m.Host.Load15 != tt.l15 {
				t.Fatalf("load = %+v", m.Host)
			}
		})
	}
}

func TestSwap(t *testing.T) {
	tests := []struct {
		name, meminfo string
		total, used   uint64
	}{
		{"none", "MemTotal: 8 kB\n", 0, 0},
		{"unused", "MemTotal: 8 kB\nSwapTotal: 4 kB\nSwapFree: 4 kB\n", 4 * 1024, 0},
		{"used", "MemTotal: 8 kB\nSwapFree: 1 kB\nSwapTotal: 4 kB\n", 4 * 1024, 3 * 1024},
		{"free above total", "MemTotal: 8 kB\nSwapTotal: 4 kB\nSwapFree: 9 kB\n", 4 * 1024, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.write("meminfo", tt.meminfo)
			m, err := NewAt(f.root).Sample(t0)
			if err != nil {
				t.Fatal(err)
			}
			if m.Host.SwapTotalBytes != tt.total || m.Host.SwapUsedBytes != tt.used {
				t.Fatalf("swap = %d/%d, want %d/%d", m.Host.SwapUsedBytes, m.Host.SwapTotalBytes, tt.used, tt.total)
			}
		})
	}
}

func TestDiskUsage(t *testing.T) {
	used, total, err := diskUsage(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if total == 0 || used > total {
		t.Fatalf("disk = %d/%d", used, total)
	}
	if _, _, err := diskUsage(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("no error for a missing path")
	}
}

func TestInfo(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Nothing readable: only the build's facts.
	i := NewAt(root).Info()
	if i.OSName != "" || i.KernelRelease != "" || i.CPUModel != "" {
		t.Errorf("Info of an empty root = %+v", i)
	}
	if i.Architecture != machine(runtime.GOARCH) || i.CPUCores == 0 {
		t.Errorf("fallbacks = %+v", i)
	}

	// The os-release fallback under usr/lib.
	write("usr/lib/os-release", "NAME=Debian\nPRETTY_NAME='Debian GNU/Linux 13 (trixie)'\n")
	if got := NewAt(root).Info().OSName; got != "Debian GNU/Linux 13 (trixie)" {
		t.Errorf("fallback os name = %q", got)
	}

	write("etc/os-release", "NAME=\"Ubuntu\"\n# comment\nPRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nID=ubuntu\n")
	write("sys/kernel/osrelease", "6.8.0-88-generic\n")
	write("cpuinfo", "processor\t: 0\nmodel name\t: AMD EPYC   7763 64-Core Processor\n\nprocessor\t: 1\nmodel name\t: other\n\nprocessor\t: 2\n\nprocessor\t: 3\n")
	i = NewAt(root).Info()
	want := Info{
		OSName:        "Ubuntu 24.04.3 LTS",
		KernelRelease: "6.8.0-88-generic",
		Architecture:  machine(runtime.GOARCH),
		CPUModel:      "AMD EPYC 7763 64-Core Processor",
		CPUCores:      4,
	}
	if i != want {
		t.Errorf("Info = %+v, want %+v", i, want)
	}

	// An os-release without PRETTY_NAME names nothing.
	write("etc/os-release", "NAME=Alpine\n")
	if got := NewAt(root).Info().OSName; got != "" {
		t.Errorf("os name without PRETTY_NAME = %q", got)
	}
}

func TestMachine(t *testing.T) {
	for in, want := range map[string]string{"amd64": "x86_64", "arm64": "aarch64", "386": "i686", "arm": "armv7l", "riscv64": "riscv64"} {
		if got := machine(in); got != want {
			t.Errorf("machine(%q) = %q, want %q", in, got, want)
		}
	}
}
