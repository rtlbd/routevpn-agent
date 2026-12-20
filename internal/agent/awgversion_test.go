package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/config"
	"github.com/rtlbd/routevpn-agent/internal/engine"
	"github.com/rtlbd/routevpn-agent/internal/identity"
	"github.com/rtlbd/routevpn-agent/internal/sysinfo"
)

const (
	testAWGCommit = "08fe3d33bbb116be09a6183d02609311b8b0c9e8"
	testAWGLine   = "v3.1.20261116 " + testAWGCommit + "\n"
	versionLogMsg = "AmneziaWG engine version unknown"
)

// newVersionAgent builds an awg Agent whose AWG_VERSION_FILE is path.
func newVersionAgent(t *testing.T, path string, logs *logBuffer) *Agent {
	t.Helper()
	cfg := &config.Config{EngineBackend: config.BackendAWG, StateDir: t.TempDir(), HandshakeInterval: time.Hour,
		UsageInterval: time.Hour, DriftInterval: time.Hour, AWG: config.AWGConfig{VersionFile: path}}
	return New(Options{Config: cfg, Node: &identity.Node{NodeID: "node-1"}, Identity: &identity.Identity{}, Store: newStore(t),
		Engine: newFakeEngine(), Local: newFakeLocal(engine.DefaultID), Sampler: sysinfo.NewAt(t.TempDir()), Log: newLog(logs),
		Version: "t", Now: newClock().Now})
}

func writeVersion(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHostInfoEngineBackendXUI(t *testing.T) {
	a := newTestAgent(t, agentOpts{})
	for name, set := range map[string]func(){
		"not read yet": func() { a.setView(nil, nil) },
		"engine down":  func() { a.setView(nil, errors.New("connection refused")) },
		"engine up":    func() { a.setView(testView(), nil) },
	} {
		set()
		h := a.heartbeatRequest().GetHostInfo()
		if h.GetEngineBackend() != "xui" || h.GetAwgVersion() != "" {
			t.Errorf("%s: engine_backend %q, awg_version %q", name, h.GetEngineBackend(), h.GetAwgVersion())
		}
	}
	// ENGINE_BACKEND=xui spelled out is the same Config (EngineBackend "").
	c, err := config.FromValues(map[string]string{"CORE_ADDR": "core.example.net", "XUI_URL": "http://127.0.0.1:2053/x", "ENGINE_BACKEND": "xui"})
	if err != nil {
		t.Fatal(err)
	}
	x := newTestAgent(t, agentOpts{cfg: c})
	if b := x.heartbeatRequest().GetHostInfo().GetEngineBackend(); b != "xui" {
		t.Errorf("explicit xui: engine_backend %q", b)
	}
}

func TestHostInfoAWGVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "amneziawg-go.version")
	writeVersion(t, path, testAWGLine)
	logs := &logBuffer{}
	a := newVersionAgent(t, path, logs)
	// Reported whatever the engine's state: the backend and version are
	// facts of the install, not of the engine's health.
	for name, set := range map[string]func(){
		"not read yet": func() { a.setView(nil, nil) },
		"engine down":  func() { a.setView(nil, errors.New("no socket")) },
		"engine up":    func() { a.setView(testView(), nil) },
	} {
		set()
		h := a.heartbeatRequest().GetHostInfo()
		if h.GetEngineBackend() != "awg" || h.GetAwgVersion() != "3.1.20261116" {
			t.Errorf("%s: engine_backend %q, awg_version %q", name, h.GetEngineBackend(), h.GetAwgVersion())
		}
		if strings.Contains(h.String(), testAWGCommit[:7]) {
			t.Errorf("%s: the commit leaks into host_info: %v", name, h)
		}
	}
	if n := logs.Count(versionLogMsg); n != 0 {
		t.Errorf("logged %d times for a good file", n)
	}
}

func TestHostInfoAWGVersionMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "amneziawg-go.version")
	logs := &logBuffer{}
	a := newVersionAgent(t, path, logs)
	a.setView(nil, errors.New("no socket"))
	for range 5 {
		req := a.heartbeatRequest()
		if h := req.GetHostInfo(); h.GetEngineBackend() != "awg" || h.GetAwgVersion() != "" {
			t.Fatalf("host_info %v", h)
		}
	}
	if n := logs.Count(versionLogMsg); n != 1 {
		t.Errorf("missing file logged %d times, want once:\n%s", n, logs)
	}
	// Installed later (install.sh run again): reported without a restart.
	writeVersion(t, path, testAWGLine)
	if v := a.heartbeatRequest().GetHostInfo().GetAwgVersion(); v != "3.1.20261116" {
		t.Errorf("after install: awg_version %q", v)
	}
	// Removed again: empty, and still logged only once in all.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if v := a.heartbeatRequest().GetHostInfo().GetAwgVersion(); v != "" {
		t.Errorf("after removal: awg_version %q", v)
	}
	if n := logs.Count(versionLogMsg); n != 1 {
		t.Errorf("logged %d times, want once", n)
	}
}

func TestHostInfoAWGVersionMalformed(t *testing.T) {
	long := strings.Repeat("9", 70)
	tests := map[string]string{
		"empty":          "",
		"blank":          " \n",
		"tag only":       "v3.1.20261116\n",
		"no v":           "3.1.20261116 " + testAWGCommit + "\n",
		"extra field":    "v3.1.20261116 " + testAWGCommit + " extra\n",
		"second line":    testAWGLine + "v3.1.20261117 " + testAWGCommit + "\n",
		"bad commit":     "v3.1.20261116 not-a-commit\n",
		"short commit":   "v3.1.20261116 08fe3d\n",
		"upper commit":   "v3.1.20261116 " + strings.ToUpper(testAWGCommit) + "\n",
		"control chars":  "v3.1\x01.2 " + testAWGCommit + "\n",
		"invalid utf-8":  "v3.1.\xff " + testAWGCommit + "\n",
		"tag too long":   "v" + long + " " + testAWGCommit + "\n",
		"swapped fields": testAWGCommit + " v3.1.20261116\n",
		"nul":            "\x00\x00\x00",
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "amneziawg-go.version")
			writeVersion(t, path, body)
			logs := &logBuffer{}
			a := newVersionAgent(t, path, logs)
			for range 3 {
				if h := a.heartbeatRequest().GetHostInfo(); h.GetAwgVersion() != "" || h.GetEngineBackend() != "awg" {
					t.Fatalf("host_info %v", h)
				}
			}
			if n := logs.Count(versionLogMsg); n != 1 {
				t.Errorf("logged %d times, want once", n)
			}
		})
	}
	t.Run("directory", func(t *testing.T) {
		a := newVersionAgent(t, t.TempDir(), &logBuffer{})
		if v := a.heartbeatRequest().GetHostInfo().GetAwgVersion(); v != "" {
			t.Errorf("awg_version %q", v)
		}
	})
	t.Run("no path", func(t *testing.T) {
		logs := &logBuffer{}
		a := newVersionAgent(t, "", logs)
		if h := a.heartbeatRequest().GetHostInfo(); h.GetAwgVersion() != "" || h.GetEngineBackend() != "awg" {
			t.Errorf("host_info %v", h)
		}
		if n := logs.Count(versionLogMsg); n != 0 {
			t.Errorf("logged %d times", n)
		}
	})
}

func TestHostInfoAWGVersionSize(t *testing.T) {
	dir := t.TempDir()
	// Valid up to the cap (trailing blanks are allowed) ...
	at := filepath.Join(dir, "at")
	writeVersion(t, at, testAWGLine[:len(testAWGLine)-1]+strings.Repeat(" ", maxAWGVersionFile-len(testAWGLine))+"\n")
	if v := newVersionAgent(t, at, &logBuffer{}).heartbeatRequest().GetHostInfo().GetAwgVersion(); v != "3.1.20261116" {
		t.Errorf("file of %d bytes: awg_version %q", maxAWGVersionFile, v)
	}
	// ... and refused, not cut, one byte above it.
	over := filepath.Join(dir, "over")
	writeVersion(t, over, testAWGLine[:len(testAWGLine)-1]+strings.Repeat(" ", maxAWGVersionFile-len(testAWGLine)+1)+"\n")
	logs := &logBuffer{}
	if v := newVersionAgent(t, over, logs).heartbeatRequest().GetHostInfo().GetAwgVersion(); v != "" {
		t.Errorf("file of %d bytes: awg_version %q", maxAWGVersionFile+1, v)
	}
	if !strings.Contains(logs.String(), "larger than 512 bytes") {
		t.Errorf("log %s", logs)
	}
	big := filepath.Join(dir, "big")
	writeVersion(t, big, testAWGLine+strings.Repeat("x", 1<<20))
	if v := newVersionAgent(t, big, &logBuffer{}).heartbeatRequest().GetHostInfo().GetAwgVersion(); v != "" {
		t.Errorf("1 MiB file: awg_version %q", v)
	}
}

func TestAWGVersionCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "amneziawg-go.version")
	writeVersion(t, path, testAWGLine)
	stamp := time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	f := &awgVersionFile{path: path, log: discardLog()}
	if v := f.get(); v != "3.1.20261116" {
		t.Fatalf("get = %q", v)
	}
	// Same size and modification time: the cached value, not a re-read.
	writeVersion(t, path, "v3.1.20261117 "+testAWGCommit+"\n")
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if v := f.get(); v != "3.1.20261116" {
		t.Errorf("unchanged stamp: get = %q", v)
	}
	// A new modification time (install.sh replaced the file): re-read.
	if err := os.Chtimes(path, stamp, stamp.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if v := f.get(); v != "3.1.20261117" {
		t.Errorf("new stamp: get = %q", v)
	}
	// A nil reader (xui) reports nothing.
	var none *awgVersionFile
	if v := none.get(); v != "" {
		t.Errorf("nil: %q", v)
	}
}

func TestParseAWGVersion(t *testing.T) {
	for in, want := range map[string]string{
		testAWGLine:                                  "3.1.20261116",
		"v3.1.20261116 " + testAWGCommit:             "3.1.20261116", // no newline
		"  v3.1.20261116\t" + testAWGCommit + "\n\n": "3.1.20261116",
		"v3.2.0-rc1 " + testAWGCommit[:12] + "\n":    "3.2.0-rc1",
	} {
		got, err := parseAWGVersion(in)
		if err != nil || got != want {
			t.Errorf("parseAWGVersion(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}
