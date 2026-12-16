package sysinfo

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Info is what a heartbeat says about the host. Empty strings and a zero
// CPUCores mean unknown.
type Info struct {
	OSName        string
	KernelRelease string
	Architecture  string
	CPUModel      string
	CPUCores      uint32
}

// Info reads the host facts: the operating system from os-release, the
// kernel release from /proc/sys/kernel/osrelease, the CPU from
// /proc/cpuinfo, and the architecture the Agent was built for (the
// Agent's binary matches its host). Unreadable facts stay empty.
func (s *Sampler) Info() Info {
	i := Info{OSName: s.osName(), Architecture: machine(runtime.GOARCH)}
	if raw, err := s.read("sys/kernel/osrelease"); err == nil {
		i.KernelRelease = strings.TrimSpace(string(raw))
	}
	i.CPUModel, i.CPUCores = s.cpuInfo()
	if i.CPUCores == 0 {
		i.CPUCores = uint32(min(runtime.NumCPU(), 4096)) //nolint:gosec // bounded above
	}
	return i
}

// osName is PRETTY_NAME of os-release (/etc/os-release, else
// /usr/lib/os-release, as the os-release specification says).
func (s *Sampler) osName() string {
	for _, p := range []string{filepath.Join(s.etc, "os-release"), filepath.Join(s.etc, "..", "usr", "lib", "os-release")} {
		raw, err := os.ReadFile(p) //nolint:gosec // fixed file names
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			k, v, ok := strings.Cut(sc.Text(), "=")
			if !ok || strings.TrimSpace(k) != "PRETTY_NAME" {
				continue
			}
			v = strings.TrimSpace(v)
			if u, err := strconv.Unquote(v); err == nil {
				v = u
			} else {
				v = strings.Trim(v, `"'`)
			}
			return v
		}
		return ""
	}
	return ""
}

// cpuInfo returns the first "model name" (x86; ARM kernels often have
// none) and the number of "processor" entries of /proc/cpuinfo.
func (s *Sampler) cpuInfo() (model string, cores uint32) {
	raw, err := s.read("cpuinfo")
	if err != nil {
		return "", 0
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "processor":
			if cores < 4096 {
				cores++
			}
		case "model name":
			if model == "" {
				model = strings.Join(strings.Fields(v), " ")
			}
		}
	}
	return model, cores
}

// machine names an architecture as uname -m does.
func machine(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386":
		return "i686"
	case "arm":
		return "armv7l"
	}
	return goarch
}
