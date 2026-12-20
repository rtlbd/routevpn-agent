package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/agent"
	"github.com/rtlbd/routevpn-agent/internal/config"
)

func ids(users, groups map[string]string) idLookup {
	look := func(m map[string]string) func(string) (string, error) {
		return func(n string) (string, error) {
			if v, ok := m[n]; ok {
				return v, nil
			}
			return "", errors.New("unknown")
		}
	}
	return idLookup{user: look(users), group: look(groups)}
}

func TestResolveAWGIDs(t *testing.T) {
	l := ids(map[string]string{"eng": "998", "root": "0", "odd": "x"}, map[string]string{"uapi": "997", "root": "0"})
	if uid, gid, err := resolveAWGIDs("eng", "uapi", l); err != nil || uid != 998 || gid != 997 {
		t.Fatalf("%d %d %v", uid, gid, err)
	}
	for _, tc := range []struct{ user, group, want string }{
		{"root", "uapi", "is root"},
		{"eng", "root", "root's group"},
		{"none", "uapi", `AWG_ENGINE_USER "none"`},
		{"eng", "none", `AWG_UAPI_GROUP "none"`},
		{"odd", "uapi", "not a number"},
	} {
		if _, _, err := resolveAWGIDs(tc.user, tc.group, l); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s/%s: %v, want %q", tc.user, tc.group, err, tc.want)
		}
	}
}

// awgConfig writes an awg agent.conf and one engine file.
func awgConfig(t *testing.T, f *fixture) string {
	t.Helper()
	dir := filepath.Join(f.dir, "awg")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rvawg0.conf"), []byte("LISTEN_PORT=51900\nIPV4_SUBNET=10.200.0.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(f.dir, "agent-awg.conf")
	conf := "CORE_ADDR=" + f.core.addr + "\nCORE_SERVER_NAME=" + gatewayName + "\nCORE_CA_FILE=" + f.core.caFile +
		"\nENGINE_BACKEND=awg\nAWG_ENGINES=default=rvawg0\nAWG_CONF_DIR=" + dir + "\nAWG_SOCKET_DIR=" + filepath.Join(f.dir, "sock") +
		"\nSTATE_DIR=" + f.state + "\n"
	if err := os.WriteFile(p, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAWGOptionsFrom(t *testing.T) {
	f := newFixture(t)
	cfg, err := config.Load(awgConfig(t, f))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.LoadAWGEngines(cfg); err != nil {
		t.Fatal(err)
	}
	dir := agent.NewDirectory(nil)
	o, err := awgOptionsFrom(cfg, dir, newLogger("info"), ids(map[string]string{"routevpn-awg": "998"}, map[string]string{"routevpn-uapi": "997"}))
	if err != nil {
		t.Fatal(err)
	}
	want := awgEngineConfig{ID: "default", Interface: "rvawg0", InboundID: 1, ListenPort: 51900, IPv4: netip.MustParsePrefix("10.200.0.0/24")}
	if len(o.Engines) != 1 || o.Engines[0] != want || o.EngineUID != 998 || o.UAPIGID != 997 || o.BatchSize != 256 ||
		o.Timeout != 30*time.Second || o.SocketDir != filepath.Join(f.dir, "sock") || o.Directory != dir || o.Log == nil {
		t.Fatalf("%+v", o)
	}
	if _, err := awgOptionsFrom(cfg, dir, nil, ids(nil, nil)); err == nil {
		t.Fatal("unknown engine user accepted")
	}
}

func TestNewAWGEngine(t *testing.T) {
	if _, _, err := newAWGEngine(awgOptions{}); err == nil {
		t.Fatal("awg engine built without engines or users")
	}
	o := awgOptions{SocketDir: t.TempDir(), EngineUID: 998, UAPIGID: 997, BatchSize: 256, Timeout: 30 * time.Second,
		Engines: []awgEngineConfig{{ID: "default", Interface: "rvawg0", InboundID: 1, ListenPort: 51900,
			IPv4: netip.MustParsePrefix("10.200.0.0/24")}}}
	if _, _, err := newAWGEngine(o); err == nil {
		t.Fatal("awg engine built without a peer directory")
	}
	o.Directory = agent.NewDirectory(nil)
	e, l, err := newAWGEngine(o)
	if err != nil || e == nil || l == nil {
		t.Fatalf("%v %v %v", e, l, err)
	}
}

func TestXUICommandsRefusedOnAWG(t *testing.T) {
	f := newFixture(t)
	p := awgConfig(t, f)
	if err := securePanel([]string{"--config", p}); err == nil || !strings.Contains(err.Error(), "ENGINE_BACKEND=awg") {
		t.Errorf("secure-panel: %v", err)
	}
	if err := createInbound([]string{"--config", p, "--port", "51900", "--subnet", "10.70.0.0/24"}); err == nil ||
		!strings.Contains(err.Error(), "ENGINE_BACKEND=awg") {
		t.Errorf("create-inbound: %v", err)
	}
}

func TestStatusAndCheckOnAWG(t *testing.T) {
	f := newFixture(t)
	p := awgConfig(t, f)
	var err error
	capture(t, "", func() { err = enroll([]string{"--config", p, "--token-file", f.tokenFile(t, testToken)}) })
	if err != nil {
		t.Fatal(err)
	}
	out := capture(t, "", func() { err = statusCmd([]string{"--config", p}) })
	if err != nil || !strings.Contains(out, "Engine:      default (rvawg0, port 51900, 10.200.0.0/24)") {
		t.Errorf("status: %v %q", err, out)
	}
	out = capture(t, "", func() { err = check([]string{"--config", p}) })
	if err == nil || !strings.Contains(out, "AmneziaWG engines") || !strings.Contains(out, `engine "default": rvawg0, UDP port 51900`) ||
		!strings.Contains(out, "no UAPI socket") || strings.Contains(out, "3x-ui") {
		t.Errorf("check without a socket: %v\n%s", err, out)
	}
	// With a socket the engine line passes (users may not exist here).
	sock := filepath.Join(f.dir, "sock")
	if err := os.MkdirAll(sock, 0o750); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(sock, "rvawg0.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	out = capture(t, "", func() { _ = check([]string{"--config", p}) })
	if strings.Contains(out, "no UAPI socket") || strings.Contains(out, "is not a socket") {
		t.Errorf("check with a socket:\n%s", out)
	}
}
