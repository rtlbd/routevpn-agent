package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// awgMinimal is the smallest valid awg configuration.
func awgMinimal(kv ...string) map[string]string {
	m := map[string]string{"CORE_ADDR": "core.example.net:9443", "ENGINE_BACKEND": "awg", "AWG_ENGINES": "default=rvawg0"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

func TestAWGDefaults(t *testing.T) {
	c, err := FromValues(awgMinimal())
	if err != nil {
		t.Fatal(err)
	}
	want := AWGConfig{Engines: []AWGEngine{{ID: "default", Interface: "rvawg0", InboundID: 1}}, ConfDir: "/etc/routevpn-agent/awg",
		SocketDir: "/run/amneziawg", EngineUser: "routevpn-awg", UAPIGroup: "routevpn-uapi", BatchSize: 256, UAPITimeout: 30 * time.Second,
		VersionFile: "/usr/local/libexec/routevpn/amneziawg-go.version"}
	if c.EngineBackend != BackendAWG || c.BatchWindow != 0 || c.XUIURL != "" || c.XUITokenFile != "" || c.Engines != nil {
		t.Fatalf("config %+v", c)
	}
	if len(c.AWG.Engines) != 1 || c.AWG.Engines[0] != want.Engines[0] || c.AWG.ConfDir != want.ConfDir || c.AWG.SocketDir != want.SocketDir ||
		c.AWG.EngineUser != want.EngineUser || c.AWG.UAPIGroup != want.UAPIGroup || c.AWG.BatchSize != 256 || c.AWG.UAPITimeout != want.UAPITimeout ||
		c.AWG.VersionFile != want.VersionFile {
		t.Fatalf("AWG %+v", c.AWG)
	}
}

func TestAWGAllSet(t *testing.T) {
	c, err := FromValues(awgMinimal("AWG_ENGINES", "a=rvawg3, b=rvawg15", "AWG_CONF_DIR", "/srv/awg", "AWG_SOCKET_DIR", "/run/x",
		"AWG_ENGINE_USER", "eng", "AWG_UAPI_GROUP", "uapi", "AWG_BATCH_SIZE", "1000", "AWG_UAPI_TIMEOUT", "2m", "BATCH_WINDOW", "250ms",
		"AWG_VERSION_FILE", "/opt/awg/amneziawg-go.version"))
	if err != nil {
		t.Fatal(err)
	}
	if c.BatchWindow != 250*time.Millisecond || c.AWG.BatchSize != 1000 || c.AWG.UAPITimeout != 2*time.Minute ||
		c.AWG.ConfDir != "/srv/awg" || c.AWG.SocketDir != "/run/x" || c.AWG.EngineUser != "eng" || c.AWG.UAPIGroup != "uapi" ||
		c.AWG.VersionFile != "/opt/awg/amneziawg-go.version" {
		t.Fatalf("%+v", c.AWG)
	}
	if e := c.AWG.Engines; len(e) != 2 || e[1] != (AWGEngine{ID: "b", Interface: "rvawg15", InboundID: 2}) {
		t.Fatalf("engines %+v", e)
	}
}

// DRIFT_INTERVAL defaults to 60 s on the direct engine (a local UAPI read;
// on a revision sync node it bounds how long a key no peer names stays)
// and to 5 min on 3x-ui (a panel API call); the 30 s minimum and an
// explicit value hold for both.
func TestDriftIntervalDefaultFollowsTheBackend(t *testing.T) {
	tests := []struct {
		name string
		v    map[string]string
		want time.Duration
	}{
		{"awg default", awgMinimal(), time.Minute},
		{"xui default", with(), 5 * time.Minute},
		{"xui spelled out", with("ENGINE_BACKEND", "xui"), 5 * time.Minute},
		{"awg explicit", awgMinimal("DRIFT_INTERVAL", "5m"), 5 * time.Minute},
		{"awg minimum", awgMinimal("DRIFT_INTERVAL", "30s"), 30 * time.Second},
		{"xui explicit", with("DRIFT_INTERVAL", "45s"), 45 * time.Second},
	}
	for _, tt := range tests {
		c, err := FromValues(tt.v)
		if err != nil || c.DriftInterval != tt.want {
			t.Errorf("%s: DriftInterval = %v, %v; want %v", tt.name, c, err, tt.want)
		}
	}
	for _, v := range []map[string]string{awgMinimal("DRIFT_INTERVAL", "29s"), with("DRIFT_INTERVAL", "29s")} {
		if _, err := FromValues(v); err == nil || !strings.Contains(err.Error(), "DRIFT_INTERVAL: must be a duration between 30s and 24h0m0s") {
			t.Errorf("DRIFT_INTERVAL=29s: %v", err)
		}
	}
}

func TestBackendErrors(t *testing.T) {
	tests := []struct {
		name string
		v    map[string]string
		want []string
	}{
		{"unknown backend", with("ENGINE_BACKEND", "wg"), []string{"ENGINE_BACKEND: must be xui or awg"}},
		{"awg keys on xui", with("AWG_ENGINES", "default=rvawg0", "AWG_BATCH_SIZE", "5"),
			[]string{"AWG_BATCH_SIZE: only with ENGINE_BACKEND=awg", "AWG_ENGINES: only with ENGINE_BACKEND=awg"}},
		{"xui keys on awg", awgMinimal("XUI_URL", "http://127.0.0.1:1/x", "XUI_TOKEN_FILE", "/x", "ENGINES", "default=1", "XUI_TIMEOUT", "5s"),
			[]string{"XUI_URL: not used", "XUI_TOKEN_FILE: not used", "ENGINES: not used", "XUI_TIMEOUT: not used"}},
		{"no engines", awgMinimal("AWG_ENGINES", ""), []string{"AWG_ENGINES: required"}},
		{"bad iface", awgMinimal("AWG_ENGINES", "default=wg0"), []string{"rvawg0 to rvawg15"}},
		{"iface 16", awgMinimal("AWG_ENGINES", "default=rvawg16"), []string{"rvawg0 to rvawg15"}},
		{"leading zero", awgMinimal("AWG_ENGINES", "default=rvawg01"), []string{"rvawg0 to rvawg15"}},
		{"bad id", awgMinimal("AWG_ENGINES", "Default=rvawg0"), []string{"engine IDs are"}},
		{"dup id", awgMinimal("AWG_ENGINES", "a=rvawg0,a=rvawg1"), []string{`engine "a" is listed twice`}},
		{"dup iface", awgMinimal("AWG_ENGINES", "a=rvawg0,b=rvawg0"), []string{"interface rvawg0 is listed twice"}},
		{"no equals", awgMinimal("AWG_ENGINES", "rvawg0"), []string{"expected engine=rvawgN"}},
		{"batch 0", awgMinimal("AWG_BATCH_SIZE", "0"), []string{"AWG_BATCH_SIZE: must be an integer between 1 and 1000"}},
		{"batch 1001", awgMinimal("AWG_BATCH_SIZE", "1001"), []string{"AWG_BATCH_SIZE"}},
		{"timeout", awgMinimal("AWG_UAPI_TIMEOUT", "500ms"), []string{"AWG_UAPI_TIMEOUT: must be a duration between 1s and 2m0s"}},
		{"timeout high", awgMinimal("AWG_UAPI_TIMEOUT", "3m"), []string{"AWG_UAPI_TIMEOUT"}},
		{"relative dir", awgMinimal("AWG_CONF_DIR", "etc/awg"), []string{"AWG_CONF_DIR: must be a clean absolute path"}},
		{"unclean dir", awgMinimal("AWG_SOCKET_DIR", "/run/../tmp"), []string{"AWG_SOCKET_DIR"}},
		{"relative version file", awgMinimal("AWG_VERSION_FILE", "amneziawg-go.version"), []string{"AWG_VERSION_FILE: must be a clean absolute path"}},
		{"unclean version file", awgMinimal("AWG_VERSION_FILE", "/usr/local/../x.version"), []string{"AWG_VERSION_FILE"}},
		{"version file on xui", with("AWG_VERSION_FILE", "/x.version"), []string{"AWG_VERSION_FILE: only with ENGINE_BACKEND=awg"}},
		{"root user", awgMinimal("AWG_ENGINE_USER", "root"), []string{"must not run as root"}},
		{"bad group", awgMinimal("AWG_UAPI_GROUP", "a b"), []string{"AWG_UAPI_GROUP"}},
		{"batch window", awgMinimal("BATCH_WINDOW", "6s"), []string{"BATCH_WINDOW"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := FromValues(tc.v)
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not contain %q", err, w)
				}
			}
		})
	}
}

func TestXUIBackendExplicit(t *testing.T) {
	// ENGINE_BACKEND=xui is the default spelled out: the same Config.
	a, err := FromValues(with())
	if err != nil {
		t.Fatal(err)
	}
	b, err := FromValues(with("ENGINE_BACKEND", "xui"))
	if err != nil {
		t.Fatal(err)
	}
	if a.EngineBackend != "" || b.EngineBackend != "" || a.BatchWindow != time.Second || b.BatchWindow != time.Second {
		t.Fatalf("%+v %+v", a, b)
	}
}

func TestParseAcceptsAWGKeys(t *testing.T) {
	p := writeFile(t, "agent.conf", "CORE_ADDR=core.example.net\nENGINE_BACKEND=awg\nAWG_ENGINES=default=rvawg0\nAWG_BATCH_SIZE=10\n", 0o640)
	c, err := Load(p)
	if err != nil || c.AWG.BatchSize != 10 {
		t.Fatalf("Load = %+v %v", c, err)
	}
}

func TestParseAWGEngineConf(t *testing.T) {
	var e AWGEngine
	err := ParseAWGEngineConf("# rvawg0\nLISTEN_PORT=51900\nIPV4_SUBNET=10.200.0.0/24\nIPV6_SUBNET=fd00:200::/64\nMTU=1380\n", &e)
	if err != nil {
		t.Fatal(err)
	}
	if e.ListenPort != 51900 || e.IPv4 != netip.MustParsePrefix("10.200.0.0/24") || e.IPv6 != netip.MustParsePrefix("fd00:200::/64") || e.MTU != 1380 {
		t.Fatalf("%+v", e)
	}
	e = AWGEngine{}
	if err := ParseAWGEngineConf("LISTEN_PORT=1\nIPV4_SUBNET=10.200.255.248/29\n", &e); err != nil || e.MTU != 1420 || e.IPv6.IsValid() {
		t.Fatalf("defaults: %+v %v", e, err)
	}
	for _, tc := range []struct{ text, want string }{
		{"IPV4_SUBNET=10.200.0.0/24\n", "LISTEN_PORT: required"},
		{"LISTEN_PORT=0\nIPV4_SUBNET=10.200.0.0/24\n", "LISTEN_PORT: must be 1-65535"},
		{"LISTEN_PORT=1\n", "IPV4_SUBNET: required"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.201.0.0/24\n", "inside the fleet range 10.200.0.0/16"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.0.0.0/8\n", "/16 to /29"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.200.0.1/24\n", "host bits set"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.200.0.0/30\n", "/16 to /29"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=fd00::/64\n", "not an IPv4 prefix"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.200.0.0/24\nIPV6_SUBNET=2001:db8::/64\n", "unique local"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.200.0.0/24\nIPV6_SUBNET=fd00::/48\n", "/64 to /120"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.200.0.0/24\nIPV6_SUBNET=fd00::1/64\n", "host bits set"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.200.0.0/24\nMTU=1500\n", "MTU: must be 1280-1420"},
		{"LISTEN_PORT=1\nIPV4_SUBNET=10.200.0.0/24\nPOST_UP=rm -rf /\n", `unknown key "POST_UP"`},
		{"LISTEN_PORT=1\nLISTEN_PORT=2\nIPV4_SUBNET=10.200.0.0/24\n", "LISTEN_PORT is set twice"},
	} {
		if err := ParseAWGEngineConf(tc.text, &AWGEngine{}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q", tc.text, err, tc.want)
		}
	}
}

func TestAWGSubnetsFollowTheEngineRules(t *testing.T) {
	// Every subnet the config accepts is one engine.ParseSubnet accepts
	// (the Core's IPAM rules), and inside the fleet range.
	for _, s := range []string{"10.200.0.0/16", "10.200.0.0/24", "10.200.128.0/17", "10.200.255.248/29", "10.200.7.0/24"} {
		p, err := ParseAWGIPv4Subnet(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if q, err := engine.ParseSubnet(s); err != nil || q != p {
			t.Errorf("%s: engine.ParseSubnet = %v %v", s, q, err)
		}
	}
	for _, s := range []string{"10.70.0.0/16", "192.168.0.0/24", "10.200.0.0/15", "100.64.0.0/16"} {
		if _, err := ParseAWGIPv4Subnet(s); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

func writeEngineConf(t *testing.T, dir, iface, text string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, iface+".conf")
	if err := os.WriteFile(p, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAWGEngines(t *testing.T) {
	dir := t.TempDir()
	c, err := FromValues(awgMinimal("AWG_ENGINES", "a=rvawg0,b=rvawg1", "AWG_CONF_DIR", dir))
	if err != nil {
		t.Fatal(err)
	}
	writeEngineConf(t, dir, "rvawg0", "LISTEN_PORT=51900\nIPV4_SUBNET=10.200.0.0/24\n", 0o644)
	writeEngineConf(t, dir, "rvawg1", "LISTEN_PORT=51901\nIPV4_SUBNET=10.200.1.0/24\n", 0o644)
	if err := LoadAWGEngines(c); err != nil {
		t.Fatal(err)
	}
	if e := c.AWG.Engines[1]; e.ListenPort != 51901 || e.IPv4.String() != "10.200.1.0/24" || e.InboundID != 2 || e.MTU != 1420 {
		t.Fatalf("%+v", e)
	}
	for _, tc := range []struct {
		name, one string
		mode      os.FileMode
		want      string
	}{
		{"same port", "LISTEN_PORT=51900\nIPV4_SUBNET=10.200.1.0/24\n", 0o644, "both use LISTEN_PORT 51900"},
		{"overlap", "LISTEN_PORT=51901\nIPV4_SUBNET=10.200.0.0/16\n", 0o644, "overlapping IPv4 subnets"},
		{"group writable", "LISTEN_PORT=51901\nIPV4_SUBNET=10.200.1.0/24\n", 0o664, "writable by other users"},
		{"bad file", "LISTEN_PORT=x\nIPV4_SUBNET=10.200.1.0/24\n", 0o644, "rvawg1.conf: LISTEN_PORT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeEngineConf(t, dir, "rvawg1", tc.one, tc.mode)
			if err := LoadAWGEngines(c); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if err := os.Remove(filepath.Join(dir, "rvawg1.conf")); err != nil {
		t.Fatal(err)
	}
	if err := LoadAWGEngines(c); err == nil || !strings.Contains(err.Error(), "rvawg1.conf") {
		t.Errorf("missing file: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "rvawg0.conf"), filepath.Join(dir, "rvawg1.conf")); err != nil {
		t.Fatal(err)
	}
	if err := LoadAWGEngines(c); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlink: %v", err)
	}
	// xui: nothing to load.
	x, err := FromValues(with())
	if err != nil || LoadAWGEngines(x) != nil {
		t.Fatal(err)
	}
}

func TestAWGIPv6Overlap(t *testing.T) {
	es := []AWGEngine{
		{ID: "a", ListenPort: 1, IPv4: netip.MustParsePrefix("10.200.0.0/24"), IPv6: netip.MustParsePrefix("fd00::/64")},
		{ID: "b", ListenPort: 2, IPv4: netip.MustParsePrefix("10.200.1.0/24"), IPv6: netip.MustParsePrefix("fd00::/96")},
	}
	if err := CheckAWGEngines(es); err == nil || !strings.Contains(err.Error(), "overlapping IPv6") {
		t.Fatal(err)
	}
}
