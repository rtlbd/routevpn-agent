package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// minimal holds the two required keys.
var minimal = map[string]string{
	"CORE_ADDR": "core.example.net:9443",
	"XUI_URL":   "http://127.0.0.1:2053/panel",
}

func with(kv ...string) map[string]string {
	m := map[string]string{}
	for k, v := range minimal {
		m[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

func writeFile(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile is subject to the umask; set the mode exactly.
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParse(t *testing.T) {
	got, err := Parse(`
# comment
   # indented comment

CORE_ADDR = core.example.net:9443
XUI_URL="http://127.0.0.1:2053/x"
LOG_LEVEL=  "debug"  
ENGINES=a=1,b=2
STATE_DIR=""
CORE_CA_FILE="
`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CORE_ADDR":    "core.example.net:9443",
		"XUI_URL":      "http://127.0.0.1:2053/x",
		"LOG_LEVEL":    "debug",
		"ENGINES":      "a=1,b=2", // only the first = separates key and value
		"STATE_DIR":    "",
		"CORE_CA_FILE": `"`, // a lone quote is not a quoted value
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse = %#v, want %#v", got, want)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name, text, want string
	}{
		{"no equals", "CORE_ADDR\n", "line 1: expected KEY=value"},
		{"unknown key", "\n# x\nCORE_ADRR=x\n", `line 3: unknown key "CORE_ADRR"`},
		{"lower case key", "core_addr=x", `unknown key "core_addr"`},
		{"empty key", "=x", `unknown key ""`},
		{"duplicate", "LOG_LEVEL=info\nLOG_LEVEL=debug\n", "line 2: LOG_LEVEL is set twice"},
		{"duplicate empty", "LOG_LEVEL=\nLOG_LEVEL=debug\n", "LOG_LEVEL is set twice"},
		{"line too long", "LOG_LEVEL=" + strings.Repeat("x", 70*1024), "token too long"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.text)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Parse error = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestFromValuesDefaults(t *testing.T) {
	c, err := FromValues(minimal)
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		CoreAddr:          "core.example.net:9443",
		CoreServerName:    "core.example.net",
		CoreCAFile:        "/etc/routevpn-agent/core-ca.pem",
		XUIURL:            "http://127.0.0.1:2053/panel",
		XUITokenFile:      "/etc/routevpn-agent/xui-token",
		StateDir:          "/var/lib/routevpn-agent",
		LogLevel:          "info",
		HandshakeInterval: 15 * time.Second,
		UsageInterval:     60 * time.Second,
		DriftInterval:     5 * time.Minute,
		BatchWindow:       time.Second,
		XUITimeout:        10 * time.Second,
	}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("FromValues = %+v, want %+v", c, want)
	}
}

func TestFromValuesAllSet(t *testing.T) {
	c, err := FromValues(map[string]string{
		"CORE_ADDR":          "10.0.0.1:7000",
		"CORE_SERVER_NAME":   "gw.example.net",
		"CORE_CA_FILE":       "/x/ca.pem",
		"XUI_URL":            "https://localhost/base/",
		"XUI_TOKEN_FILE":     "/x/token",
		"ENGINES":            "default=51820, alt=51821",
		"STATE_DIR":          "/srv/state",
		"LOG_LEVEL":          "warn",
		"HANDSHAKE_INTERVAL": "5s",
		"USAGE_INTERVAL":     "1h",
		"DRIFT_INTERVAL":     "30s",
		"XUI_TIMEOUT":        "2m",
		"BATCH_WINDOW":       "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		CoreAddr:          "10.0.0.1:7000",
		CoreServerName:    "gw.example.net",
		CoreCAFile:        "/x/ca.pem",
		XUIURL:            "https://localhost/base/",
		XUITokenFile:      "/x/token",
		Engines:           map[string]int{"default": 51820, "alt": 51821},
		StateDir:          "/srv/state",
		LogLevel:          "warn",
		HandshakeInterval: 5 * time.Second,
		UsageInterval:     time.Hour,
		DriftInterval:     30 * time.Second,
		XUITimeout:        2 * time.Minute,
	}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("FromValues = %+v, want %+v", c, want)
	}
}

func TestEmptyValueMeansDefault(t *testing.T) {
	c, err := FromValues(with("LOG_LEVEL", "", "STATE_DIR", "", "ENGINES", "", "XUI_TIMEOUT", ""))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogLevel != "info" || c.StateDir != "/var/lib/routevpn-agent" || c.Engines != nil || c.XUITimeout != 10*time.Second {
		t.Fatalf("empty values did not fall back to defaults: %+v", c)
	}
}

func TestCoreAddr(t *testing.T) {
	tests := []struct {
		in, addr, name string
	}{
		{"core.example.net:9443", "core.example.net:9443", "core.example.net"},
		{"core.example.net:1", "core.example.net:1", "core.example.net"},
		{"core.example.net:65535", "core.example.net:65535", "core.example.net"},
		{"core.example.net", "core.example.net:9443", "core.example.net"},
		{"192.0.2.7", "192.0.2.7:9443", "192.0.2.7"},
		{"[2001:db8::1]:8443", "[2001:db8::1]:8443", "2001:db8::1"},
		{"2001:db8::1", "[2001:db8::1]:9443", "2001:db8::1"},
		{"[2001:db8::1]", "[2001:db8::1]:9443", "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			c, err := FromValues(with("CORE_ADDR", tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if c.CoreAddr != tt.addr || c.CoreServerName != tt.name {
				t.Fatalf("CoreAddr, CoreServerName = %q, %q; want %q, %q", c.CoreAddr, c.CoreServerName, tt.addr, tt.name)
			}
		})
	}
}

func TestCoreServerNameOverride(t *testing.T) {
	c, err := FromValues(with("CORE_ADDR", "192.0.2.7", "CORE_SERVER_NAME", "gw.example.net"))
	if err != nil {
		t.Fatal(err)
	}
	if c.CoreServerName != "gw.example.net" || c.CoreAddr != "192.0.2.7:9443" {
		t.Fatalf("got %q %q", c.CoreAddr, c.CoreServerName)
	}
}

func TestCoreAddrInvalid(t *testing.T) {
	for _, in := range []string{":9443", "core:", "core:0", "core:65536", "core:https", "core:-1"} {
		t.Run(in, func(t *testing.T) {
			_, err := FromValues(with("CORE_ADDR", in))
			if err == nil || !strings.Contains(err.Error(), "CORE_ADDR: must be host:port") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestFromValuesRequired(t *testing.T) {
	_, err := FromValues(map[string]string{})
	if err == nil {
		t.Fatal("no error for an empty configuration")
	}
	for _, want := range []string{"CORE_ADDR: required", "XUI_URL: required"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
}

func TestFromValuesReportsEveryProblem(t *testing.T) {
	_, err := FromValues(map[string]string{
		"CORE_ADDR":          "core:0",
		"XUI_URL":            "http://192.0.2.1/",
		"ENGINES":            "Bad=1",
		"LOG_LEVEL":          "verbose",
		"STATE_DIR":          "relative/dir",
		"HANDSHAKE_INTERVAL": "1s",
		"USAGE_INTERVAL":     "2h",
		"DRIFT_INTERVAL":     "soon",
		"XUI_TIMEOUT":        "999ms",
	})
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{
		"CORE_ADDR: must be host:port",
		"XUI_URL: must point at a loopback address",
		"ENGINES: ",
		"LOG_LEVEL: must be debug, info, warn or error",
		"STATE_DIR: must be an absolute path",
		"HANDSHAKE_INTERVAL: must be a duration between 5s and 10m0s",
		"USAGE_INTERVAL: must be a duration between 10s and 1h0m0s",
		"DRIFT_INTERVAL: must be a duration between 30s and 24h0m0s",
		"XUI_TIMEOUT: must be a duration between 1s and 2m0s",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not contain %q:\n%v", want, err)
		}
	}
}

func TestDurationBounds(t *testing.T) {
	tests := []struct {
		key      string
		lo, hi   time.Duration
		field    func(*Config) time.Duration
		smallest string // just below lo
		largest  string // just above hi
	}{
		{"HANDSHAKE_INTERVAL", 5 * time.Second, 10 * time.Minute, func(c *Config) time.Duration { return c.HandshakeInterval }, "4999ms", "10m1s"},
		{"USAGE_INTERVAL", 10 * time.Second, time.Hour, func(c *Config) time.Duration { return c.UsageInterval }, "9.999s", "1h0m0.001s"},
		{"DRIFT_INTERVAL", 30 * time.Second, 24 * time.Hour, func(c *Config) time.Duration { return c.DriftInterval }, "29s", "24h1ns"},
		{"XUI_TIMEOUT", time.Second, 2 * time.Minute, func(c *Config) time.Duration { return c.XUITimeout }, "999999999ns", "121s"},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			for _, ok := range []time.Duration{tt.lo, tt.hi, (tt.lo + tt.hi) / 2} {
				c, err := FromValues(with(tt.key, ok.String()))
				if err != nil {
					t.Fatalf("%s=%s: %v", tt.key, ok, err)
				}
				if got := tt.field(c); got != ok {
					t.Fatalf("%s=%s: got %s", tt.key, ok, got)
				}
			}
			for _, bad := range []string{tt.smallest, tt.largest, "0", "-5s", "10", "fast"} {
				_, err := FromValues(with(tt.key, bad))
				if err == nil || !strings.Contains(err.Error(), tt.key+": must be a duration between") {
					t.Fatalf("%s=%s: error = %v", tt.key, bad, err)
				}
			}
		})
	}
}

// BATCH_WINDOW may be 0 (no batching) and stays well below the Core's 20 s
// wait for a command's result.
func TestBatchWindow(t *testing.T) {
	for _, ok := range []string{"0", "0s", "250ms", "5s"} {
		c, err := FromValues(with("BATCH_WINDOW", ok))
		want, _ := time.ParseDuration(ok)
		if err != nil || c.BatchWindow != want {
			t.Fatalf("BATCH_WINDOW=%s: %v %v", ok, c, err)
		}
	}
	for _, bad := range []string{"-1ms", "5001ms", "10", "soon"} {
		if _, err := FromValues(with("BATCH_WINDOW", bad)); err == nil || !strings.Contains(err.Error(), "BATCH_WINDOW: must be a duration between 0s and 5s") {
			t.Fatalf("BATCH_WINDOW=%s: %v", bad, err)
		}
	}
}

func TestLogLevel(t *testing.T) {
	for _, l := range []string{"debug", "info", "warn", "error"} {
		if _, err := FromValues(with("LOG_LEVEL", l)); err != nil {
			t.Errorf("LOG_LEVEL=%s: %v", l, err)
		}
	}
	for _, l := range []string{"DEBUG", "warning", "trace"} {
		if _, err := FromValues(with("LOG_LEVEL", l)); err == nil {
			t.Errorf("LOG_LEVEL=%s accepted", l)
		}
	}
}

func TestCheckPanelURL(t *testing.T) {
	good := []string{
		"http://127.0.0.1:2053/panel",
		"https://127.0.0.1/",
		"http://127.1.2.3:80",
		"http://localhost:2053/x/y/",
		"http://[::1]:2053/base",
		"https://[::1]",
	}
	for _, u := range good {
		if err := CheckPanelURL(u); err != nil {
			t.Errorf("CheckPanelURL(%q) = %v, want nil", u, err)
		}
	}
	bad := []struct{ url, want string }{
		{"", "must be an http:// or https:// URL"},
		{"127.0.0.1:2053", "must be an http:// or https:// URL"},
		{"ftp://127.0.0.1/", "must be an http:// or https:// URL"},
		{"http:///path", "must be an http:// or https:// URL"},
		{"http://%zz", "must be an http:// or https:// URL"},
		{"http://admin:pw@127.0.0.1/", "must not contain credentials"},
		{"http://127.0.0.1/?token=x", "must not contain credentials, a query or a fragment"},
		{"http://127.0.0.1/#frag", "must not contain credentials, a query or a fragment"},
		{"http://192.0.2.1:2053/", "must point at a loopback address"},
		{"http://0.0.0.0:2053/", "must point at a loopback address"},
		{"http://[::]:2053/", "must point at a loopback address"},
		{"http://[2001:db8::1]/", "must point at a loopback address"},
		{"http://panel.example.net/", "must point at a loopback address"},
		{"http://localhost.example.net/", "must point at a loopback address"},
		{"http://127.0.0.1.nip.io/", "must point at a loopback address"},
	}
	for _, tt := range bad {
		err := CheckPanelURL(tt.url)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("CheckPanelURL(%q) = %v, want containing %q", tt.url, err, tt.want)
		}
	}
}

func TestEngineIDPattern(t *testing.T) {
	for _, id := range []string{"a", "0", "default", "alt-1", "x_y", "9lives", strings.Repeat("a", 32)} {
		if !EngineIDPattern.MatchString(id) {
			t.Errorf("%q rejected", id)
		}
	}
	for _, id := range []string{"", "-a", "_a", "A", "Default", "a.b", "a b", "ä", strings.Repeat("a", 33), "a\n"} {
		if EngineIDPattern.MatchString(id) {
			t.Errorf("%q accepted", id)
		}
	}
}

func TestParseEngines(t *testing.T) {
	tests := []struct {
		in   string
		want map[string]int
	}{
		{"default=51820", map[string]int{"default": 51820}},
		{"default=51820,alt=51821", map[string]int{"default": 51820, "alt": 51821}},
		{" a = 1 , b=65535 ,, ", map[string]int{"a": 1, "b": 65535}},
	}
	for _, tt := range tests {
		got, err := ParseEngines(tt.in)
		if err != nil {
			t.Errorf("ParseEngines(%q): %v", tt.in, err)
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("ParseEngines(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestParseEnginesErrors(t *testing.T) {
	var many []string
	for i := 0; i < 17; i++ {
		many = append(many, "e"+string(rune('a'+i))+"="+itoa(50000+i))
	}
	var sixteen = strings.Join(many[:16], ",")
	if m, err := ParseEngines(sixteen); err != nil || len(m) != 16 {
		t.Fatalf("16 engines: %v, %v", m, err)
	}
	tests := []struct{ in, want string }{
		{"", "no engines listed"},
		{" , ,", "no engines listed"},
		{"default", "expected engine=port"},
		{"Default=1", "engine IDs are 1-32"},
		{"=1", "engine IDs are 1-32"},
		{"a=0", "the port must be 1-65535"},
		{"a=65536", "the port must be 1-65535"},
		{"a=x", "the port must be 1-65535"},
		{"a=", "the port must be 1-65535"},
		{"a=1,a=2", `engine "a" is listed twice`},
		{"a=1,b=1", `port 1 is listed for "a" and "b"`},
		{strings.Join(many, ","), "at most 16 engines"},
	}
	for _, tt := range tests {
		m, err := ParseEngines(tt.in)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("ParseEngines(%q) error = %v, want containing %q", tt.in, err, tt.want)
		}
		if m != nil {
			t.Errorf("ParseEngines(%q) returned %v with an error", tt.in, m)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func TestFormatEngines(t *testing.T) {
	if got := FormatEngines(nil); got != "" {
		t.Fatalf("FormatEngines(nil) = %q", got)
	}
	m := map[string]int{"zeta": 3, "alpha": 1, "mid-1": 2}
	want := "alpha=1,mid-1=2,zeta=3"
	for i := 0; i < 5; i++ { // map order must not leak into the output
		if got := FormatEngines(m); got != want {
			t.Fatalf("FormatEngines = %q, want %q", got, want)
		}
	}
	back, err := ParseEngines(FormatEngines(m))
	if err != nil || !reflect.DeepEqual(back, m) {
		t.Fatalf("round trip = %v, %v; want %v", back, err, m)
	}
}

func TestLoad(t *testing.T) {
	p := writeFile(t, "agent.conf", "# test\nCORE_ADDR=core.example.net\nXUI_URL=\"http://127.0.0.1:2053/\"\nENGINES=default=51820\n", 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.CoreAddr != "core.example.net:9443" || c.XUIURL != "http://127.0.0.1:2053/" || c.Engines["default"] != 51820 {
		t.Fatalf("Load = %+v", c)
	}
}

func TestLoadErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.conf")
	if _, err := Load(missing); !errors.Is(err, os.ErrNotExist) || !strings.HasPrefix(err.Error(), "config: ") {
		t.Fatalf("Load(missing) = %v", err)
	}
	p := writeFile(t, "a.conf", "BOGUS=1\n", 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "config "+p+": line 1: unknown key") {
		t.Fatalf("Load(unknown key) = %v", err)
	}
	p = writeFile(t, "b.conf", "XUI_URL=http://127.0.0.1/\n", 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "config "+p+": CORE_ADDR: required") {
		t.Fatalf("Load(invalid) = %v", err)
	}
}

func TestReadSecretFile(t *testing.T) {
	p := writeFile(t, "token", "  not-a-real-token\n\n", 0o600)
	got, err := ReadSecretFile(p)
	if err != nil || got != "not-a-real-token" {
		t.Fatalf("ReadSecretFile = %q, %v", got, err)
	}
	p = writeFile(t, "token-ro", "placeholder", 0o400)
	if got, err := ReadSecretFile(p); err != nil || got != "placeholder" {
		t.Fatalf("ReadSecretFile(0400) = %q, %v", got, err)
	}
}

func TestReadSecretFileRefusesSharedModes(t *testing.T) {
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o610, 0o601, 0o602, 0o620, 0o777} {
		t.Run(mode.String(), func(t *testing.T) {
			p := writeFile(t, "token", "placeholder", mode)
			s, err := ReadSecretFile(p)
			if err == nil || s != "" {
				t.Fatalf("ReadSecretFile(mode %o) = %q, %v", mode, s, err)
			}
			if !strings.Contains(err.Error(), "readable by other users") || !strings.Contains(err.Error(), "chmod 600 "+p) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestReadSecretFileErrors(t *testing.T) {
	if _, err := ReadSecretFile(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	p := writeFile(t, "empty", " \n\t\n", 0o600)
	if _, err := ReadSecretFile(p); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("blank file: %v", err)
	}
}
