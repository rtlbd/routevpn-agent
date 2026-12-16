package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/xui"
)

const (
	defInbound, altInbound = 3, 4
	defPort, altPort       = 51820, 51821
)

// twoEngines is a panel with a dual-stack "default" engine and an
// IPv4-only "alt" engine, plus a VLESS inbound the adapter ignores.
func twoEngines(t *testing.T) (*fakePanel, *XUI, *View) {
	t.Helper()
	f, c := newFakePanel(t)
	f.inbounds = []map[string]any{
		awgInbound(defInbound, defPort, "10.8.1.0/24", "fd86::/120"),
		vlessInbound(2, 443),
		awgInbound(altInbound, altPort, "10.9.0.0/24", ""),
	}
	x := NewXUI(c, map[string]int{"default": defPort, "alt": altPort})
	v, err := x.Inspect(context.Background())
	if err != nil || v.Fatal != "" || len(v.Engines) != 2 || len(v.Problems) != 0 {
		t.Fatalf("inspect: %+v %v", v, err)
	}
	f.resetCalls()
	return f, x, v
}

func inspectOne(t *testing.T, in map[string]any) (*View, error) {
	t.Helper()
	f, c := newFakePanel(t)
	f.inbounds = []map[string]any{in}
	return NewXUI(c, nil).Inspect(context.Background())
}

func hasProblem(v *View, sub string) bool {
	return slices.ContainsFunc(v.Problems, func(p string) bool { return strings.Contains(p, sub) })
}

func TestInspectAutoMapping(t *testing.T) {
	f, c := newFakePanel(t)
	f.inbounds = []map[string]any{vlessInbound(1, 443), awgInbound(defInbound, defPort, "10.8.1.0/24", "fd86::/120")}
	v, err := NewXUI(c, nil).Inspect(context.Background())
	if err != nil || v.Fatal != "" || len(v.Problems) != 0 || len(v.Engines) != 1 {
		t.Fatalf("%+v %v", v, err)
	}
	if !v.XrayRunning || v.XrayUptime != 1234 || v.PanelVersion != xui.SupportedVersion || v.XrayVersion != "26.1.0" {
		t.Fatalf("%+v", v)
	}
	e := v.Engines[DefaultID]
	wantParams := map[string]string{"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "20", "S2": "30",
		"H1": "1000", "H2": "2000", "H3": "3000", "H4": "4000"}
	if e == nil || e.ID != DefaultID || e.InboundID != defInbound || e.Tag != "inbound-51820" || e.ListenPort != defPort ||
		!bytes.Equal(e.PublicKey, testKey(0xfff)) || e.IPv4 != netip.MustParsePrefix("10.8.1.0/24") ||
		e.IPv6 != netip.MustParsePrefix("fd86::/120") || !maps.Equal(e.Params, wantParams) {
		t.Fatalf("%+v", e)
	}
	if got := v.EngineList(); len(got) != 1 || got[0] != e {
		t.Fatalf("%v", got)
	}
}

func TestInspectAutoMappingCounts(t *testing.T) {
	f, c := newFakePanel(t)
	f.inbounds = []map[string]any{vlessInbound(1, 443)}
	v, err := NewXUI(c, nil).Inspect(context.Background())
	if err != nil || v.Fatal != "" || len(v.Engines) != 0 || !hasProblem(v, "no AmneziaWG inbound") {
		t.Fatalf("none: %+v %v", v, err)
	}
	f.inbounds = []map[string]any{awgInbound(3, 51820, "10.8.1.0/24", ""), awgInbound(4, 51821, "10.9.0.0/24", "")}
	v, err = NewXUI(c, nil).Inspect(context.Background())
	if err != nil || v.Fatal != "" || len(v.Engines) != 0 || !hasProblem(v, "several AmneziaWG inbounds (ports 51820, 51821)") ||
		!hasProblem(v, "ENGINES=default=51820") {
		t.Fatalf("two: %+v %v", v, err)
	}
}

func TestInspectEnginesByPort(t *testing.T) {
	f, c := newFakePanel(t)
	f.inbounds = []map[string]any{
		awgInbound(3, 51820, "10.8.1.0/24", "fd86::/120"),
		awgInbound(4, 51821, "10.9.0.0/24", ""),
		awgInbound(5, 51822, "10.10.0.0/24", ""), // not listed: ignored
		vlessInbound(6, 443),
	}
	x := NewXUI(c, map[string]int{"default": 51821, "edge": 51820, "gone": 51999, "web": 443})
	v, err := x.Inspect(context.Background())
	if err != nil || v.Fatal != "" || len(v.Engines) != 2 {
		t.Fatalf("%+v %v", v, err)
	}
	if v.Engines["default"].InboundID != 4 || v.Engines["default"].HasIPv6() || v.Engines["edge"].InboundID != 3 ||
		v.Engines["edge"].ListenPort != 51820 || !v.Engines["edge"].HasIPv6() {
		t.Fatalf("%+v", v.Engines)
	}
	if len(v.Problems) != 2 || !hasProblem(v, `engine "gone": no AmneziaWG inbound on port 51999`) ||
		!hasProblem(v, `engine "web": no AmneziaWG inbound on port 443`) {
		t.Fatalf("%q", v.Problems)
	}
	list := v.EngineList()
	if len(list) != 2 || list[0].ID != "default" || list[1].ID != "edge" {
		t.Fatalf("%v", list)
	}
	// An empty (non-nil) mapping manages nothing.
	v, err = NewXUI(c, map[string]int{}).Inspect(context.Background())
	if err != nil || len(v.Engines) != 0 || len(v.Problems) != 0 {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestInspectFatal(t *testing.T) {
	cases := map[string]struct {
		version  string
		settings map[string]any
		want     string // "" = not fatal
	}{
		"old version":         {"3.9.9", nil, "3x-ui 3.9.9 is not supported"},
		"newer version":       {"3.12.1", nil, "not supported"},
		"previous version":    {"3.10.0", nil, "3x-ui 3.10.0 is not supported"},
		"v-prefixed version":  {"v3.12.0", nil, "not supported"},
		"empty version":       {"<empty>", nil, "not supported"},
		"web on all":          {"", map[string]any{"webListen": ""}, "listens on all interfaces"},
		"web on 0.0.0.0":      {"", map[string]any{"webListen": "0.0.0.0"}, "listens on \"0.0.0.0\""},
		"web on ::":           {"", map[string]any{"webListen": "::"}, "bind it to loopback"},
		"web on LAN":          {"", map[string]any{"webListen": "192.168.1.10"}, "bind it to loopback"},
		"web on [::1]":        {"", map[string]any{"webListen": "[::1]"}, "bind it to loopback"},
		"web on hostname":     {"", map[string]any{"webListen": "panel.local"}, "bind it to loopback"},
		"web on 127.0.0.1":    {"", map[string]any{"webListen": "127.0.0.1"}, ""},
		"web on 127.0.0.2":    {"", map[string]any{"webListen": "127.0.0.2"}, ""},
		"web on ::1":          {"", map[string]any{"webListen": "::1"}, ""},
		"web on localhost":    {"", map[string]any{"webListen": "localhost"}, ""},
		"sub on all":          {"", map[string]any{"subEnable": true, "subListen": ""}, "subscription server is enabled"},
		"sub on 0.0.0.0":      {"", map[string]any{"subEnable": true, "subListen": "0.0.0.0"}, "subscription server is enabled"},
		"sub on loopback":     {"", map[string]any{"subEnable": true, "subListen": "127.0.0.1"}, ""},
		"sub on ::1":          {"", map[string]any{"subEnable": true, "subListen": "::1"}, ""},
		"sub off, listen all": {"", map[string]any{"subEnable": false, "subListen": "0.0.0.0"}, ""},
		"ldap auto-delete":    {"", map[string]any{"ldapEnable": true, "ldapAutoDelete": true}, "LDAP sync with auto-delete"},
		"ldap without delete": {"", map[string]any{"ldapEnable": true, "ldapAutoDelete": false}, ""},
		"ldap off, delete on": {"", map[string]any{"ldapEnable": false, "ldapAutoDelete": true}, ""},
		"web wins over sub":   {"", map[string]any{"webListen": "", "subEnable": true}, "bind it to loopback"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, c := newFakePanel(t)
			f.inbounds = []map[string]any{awgInbound(3, 51820, "10.8.1.0/24", "")}
			switch tc.version {
			case "":
			case "<empty>":
				f.version = ""
			default:
				f.version = tc.version
			}
			maps.Copy(f.settings, tc.settings)
			v, err := NewXUI(c, nil).Inspect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if v.Fatal != "" || len(v.Engines) != 1 {
					t.Fatalf("%+v", v)
				}
				return
			}
			if !strings.Contains(v.Fatal, tc.want) || len(v.Engines) != 0 || len(v.Problems) != 0 {
				t.Fatalf("%+v, want %q", v, tc.want)
			}
			// Nothing beyond what decided the verdict is read.
			if f.called("GET /panel/api/inbounds/list") != 0 {
				t.Fatal("inbounds read on a fatal panel")
			}
			if tc.version != "" && f.called("POST /panel/api/setting/all") != 0 {
				t.Fatal("settings read on an unsupported version")
			}
		})
	}
}

// A panel in 3x-ui's multi-node mode has another manager: it is refused
// before its inbounds are read.
func TestInspectMultiNode(t *testing.T) {
	cases := map[string]struct {
		nodes  []map[string]any
		tokens []map[string]any
		want   string // "" = not fatal
	}{
		"manages a node": {nodes: []map[string]any{{"id": 1, "name": "de-1", "address": "de1.example.com"}},
			want: "manages 1 other 3x-ui node"},
		"node-sync token": {tokens: []map[string]any{{"name": "master", "enabled": true, "scope": "node-sync"}},
			want: `API token "master" has scope node-sync`},
		"node-admin token": {tokens: []map[string]any{{"name": "m2", "enabled": true, "scope": "node-admin"}},
			want: "scope node-admin"},
		"disabled node-sync token": {tokens: []map[string]any{{"name": "old", "enabled": false, "scope": "node-sync"}}},
		"monitor token":            {tokens: []map[string]any{{"name": "grafana", "enabled": true, "scope": "monitor"}}},
		"another admin token":      {tokens: []map[string]any{{"name": "ops", "enabled": true, "scope": "admin"}}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, c := newFakePanel(t)
			f.inbounds = []map[string]any{awgInbound(3, 51820, "10.8.1.0/24", "")}
			if tc.nodes != nil {
				f.nodes = tc.nodes
			}
			f.tokens = append(f.tokens, tc.tokens...)
			v, err := NewXUI(c, nil).Inspect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if v.Fatal != "" || len(v.Engines) != 1 {
					t.Fatalf("%+v", v)
				}
				return
			}
			if !strings.Contains(v.Fatal, tc.want) || len(v.Engines) != 0 || f.called("GET /panel/api/inbounds/list") != 0 {
				t.Fatalf("%+v, want %q", v, tc.want)
			}
		})
	}
	// The checks themselves failing is an error, not a verdict.
	for _, path := range []string{"/panel/api/nodes/list", "/panel/api/setting/apiTokens"} {
		f, c := newFakePanel(t)
		f.inbounds = []map[string]any{awgInbound(3, 51820, "10.8.1.0/24", "")}
		f.status[path] = http.StatusInternalServerError
		if v, err := NewXUI(c, nil).Inspect(context.Background()); err == nil {
			t.Fatalf("%s down: %+v", path, v)
		}
	}
}

// An inbound that runs on another node is never one of this node's engines.
func TestInspectIgnoresRemoteInbounds(t *testing.T) {
	f, c := newFakePanel(t)
	remote := awgInbound(7, 51830, "10.9.0.0/24", "")
	remote["nodeId"] = 2
	f.inbounds = []map[string]any{remote, awgInbound(defInbound, defPort, "10.8.1.0/24", "")}
	v, err := NewXUI(c, nil).Inspect(context.Background())
	if err != nil || v.Fatal != "" || len(v.Problems) != 0 || len(v.Engines) != 1 || v.Engines[DefaultID].InboundID != defInbound {
		t.Fatalf("%+v %v", v, err)
	}
	v, err = NewXUI(c, map[string]int{"far": 51830}).Inspect(context.Background())
	if err != nil || len(v.Engines) != 0 || !hasProblem(v, `engine "far": no AmneziaWG inbound on port 51830`) {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestInspectXrayNotRunning(t *testing.T) {
	f, c := newFakePanel(t)
	f.inbounds = []map[string]any{awgInbound(3, 51820, "10.8.1.0/24", "")}
	f.xrayState, f.xrayError, f.xrayUptime = "error", "config invalid", 0
	v, err := NewXUI(c, nil).Inspect(context.Background())
	if err != nil || v.Fatal != "" || v.XrayRunning || v.XrayUptime != 0 || len(v.Engines) != 1 ||
		!hasProblem(v, "Xray is not running in 3x-ui (error config invalid)") {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestInspectErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		path   string
		status int
		msg    string
		want   error
	}{
		"status refused":       {"/panel/api/server/status", http.StatusUnauthorized, "", ErrPrecondition},
		"status forbidden":     {"/panel/api/server/status", http.StatusForbidden, "", ErrPrecondition},
		"status down":          {"/panel/api/server/status", http.StatusServiceUnavailable, "", ErrUnavailable},
		"status wrong base":    {"/panel/api/server/status", http.StatusNotFound, "", ErrUnavailable},
		"status redirect":      {"/panel/api/server/status", http.StatusFound, "", ErrPrecondition},
		"settings down":        {"/panel/api/setting/all", http.StatusBadGateway, "", ErrUnavailable},
		"settings refused":     {"/panel/api/setting/all", http.StatusForbidden, "", ErrPrecondition},
		"inbounds down":        {"/panel/api/inbounds/list", http.StatusInternalServerError, "", ErrUnavailable},
		"inbounds api failure": {"/panel/api/inbounds/list", 0, "database is locked", nil},
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newFakePanel(t)
			if tc.status != 0 {
				f.status[tc.path] = tc.status
			} else {
				f.failOn[tc.path] = tc.msg
			}
			v, err := NewXUI(c, nil).Inspect(context.Background())
			if v != nil || err == nil {
				t.Fatalf("%+v %v", v, err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if tc.want == nil {
				var api *xui.APIError
				if !errors.As(err, &api) || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrPrecondition) {
					t.Fatalf("%v", err)
				}
			}
		})
	}
	t.Run("panel down", func(t *testing.T) {
		c, err := xui.New("http://127.0.0.1:1", "t", time.Second, xui.WithPanelOwner(uint32(os.Getuid())))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewXUI(c, nil).Inspect(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("wrong token", func(t *testing.T) {
		f, _ := newFakePanel(t)
		c, err := xui.New(f.url, "another-token", time.Second, xui.WithPanelOwner(uint32(os.Getuid())))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewXUI(c, nil).Inspect(context.Background()); !errors.Is(err, ErrPrecondition) {
			t.Fatalf("%v", err)
		}
	})
}

func TestInspectSettingsAsString(t *testing.T) {
	in := awgInbound(3, 51820, "10.8.1.0/24", "fd86::/120")
	raw, err := json.Marshal(in["settings"])
	if err != nil {
		t.Fatal(err)
	}
	in["settings"] = string(raw)
	v, err := inspectOne(t, in)
	if err != nil || len(v.Engines) != 1 || !v.Engines[DefaultID].HasIPv6() || v.Engines[DefaultID].Params["Jc"] != "4" {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestBuildInfoRejections(t *testing.T) {
	cases := map[string]struct {
		mut  func(in, s map[string]any)
		want string
	}{
		"disabled":            {func(in, s map[string]any) { in["enable"] = false }, "the inbound is disabled"},
		"kernel mode":         {func(in, s map[string]any) { s["kernelMode"] = true }, "kernel mode, where its traffic bypasses Xray"},
		"settings garbage":    {func(in, s map[string]any) { in["settings"] = "not json" }, "settings"},
		"no server block":     {func(in, s map[string]any) { in["settings"] = map[string]any{"clients": []any{}} }, "no server settings"},
		"key not base64":      {func(in, s map[string]any) { s["publicKey"] = "not base64!" }, "server public key is not a 32-byte"},
		"key 31 bytes":        {func(in, s map[string]any) { s["publicKey"] = KeyString(make([]byte, 31)) }, "server public key"},
		"key 33 bytes":        {func(in, s map[string]any) { s["publicKey"] = KeyString(make([]byte, 33)) }, "server public key"},
		"key empty":           {func(in, s map[string]any) { s["publicKey"] = "" }, "server public key"},
		"key url-safe base64": {func(in, s map[string]any) { s["publicKey"] = "-_" + serverKey[2:] }, "server public key"},
		"v4 not an address":   {func(in, s map[string]any) { s["subnetIp"] = "ten" }, "is not a valid IPv4 network (/8 to /30)"},
		"v4 empty":            {func(in, s map[string]any) { s["subnetIp"] = "" }, "not a valid IPv4 network"},
		"v4 is v6":            {func(in, s map[string]any) { s["subnetIp"] = "fd00::" }, "not a valid IPv4 network"},
		"v4 /7":               {func(in, s map[string]any) { s["subnetIp"], s["subnetCidr"] = "10.0.0.0", 7 }, "10.0.0.0/7 is not a valid IPv4 network"},
		"v4 /0":               {func(in, s map[string]any) { s["subnetIp"], s["subnetCidr"] = "0.0.0.0", 0 }, "not a valid IPv4 network"},
		"v4 /31":              {func(in, s map[string]any) { s["subnetCidr"] = 31 }, "/31 is not a valid IPv4 network"},
		"v4 /32":              {func(in, s map[string]any) { s["subnetCidr"] = 32 }, "/32 is not a valid IPv4 network"},
		"v4 /33":              {func(in, s map[string]any) { s["subnetCidr"] = 33 }, "not a valid IPv4 network"},
		"v4 negative":         {func(in, s map[string]any) { s["subnetCidr"] = -1 }, "not a valid IPv4 network"},
		"v4 host bits":        {func(in, s map[string]any) { s["subnetIp"] = "10.8.1.1" }, "10.8.1.1/24 has host bits set; use the network address 10.8.1.0/24"},
		"v4 host bits /16":    {func(in, s map[string]any) { s["subnetIp"], s["subnetCidr"] = "10.8.1.0", 16 }, "has host bits set"},
		"v4 mapped":           {func(in, s map[string]any) { s["subnetIp"] = "::ffff:10.8.1.0" }, "not a valid IPv4 network"},
		"v6 garbage":          {func(in, s map[string]any) { s["ipv6Subnet"] = "nope" }, `its IPv6 subnet "nope" is not an IPv6 prefix`},
		"v6 empty":            {func(in, s map[string]any) { s["ipv6Subnet"] = "" }, "is not an IPv6 prefix"},
		"v6 bare address":     {func(in, s map[string]any) { s["ipv6Subnet"] = "fd86::" }, "is not an IPv6 prefix"},
		"v6 is v4":            {func(in, s map[string]any) { s["ipv6Subnet"] = "10.10.0.0/24" }, "is not an IPv6 prefix"},
		"v6 mapped v4":        {func(in, s map[string]any) { s["ipv6Subnet"] = "::ffff:10.10.0.0/120" }, "is not an IPv6 prefix"},
		"v6 /63":              {func(in, s map[string]any) { s["ipv6Subnet"] = "fd86::/63" }, "fd86::/63 must be /64 to /120"},
		"v6 /48":              {func(in, s map[string]any) { s["ipv6Subnet"] = "fd86::/48" }, "must be /64 to /120"},
		"v6 /121":             {func(in, s map[string]any) { s["ipv6Subnet"] = "fd86::/121" }, "fd86::/121 must be /64 to /120"},
		"v6 /128":             {func(in, s map[string]any) { s["ipv6Subnet"] = "fd86::2/128" }, "must be /64 to /120"},
		"v6 host bits":        {func(in, s map[string]any) { s["ipv6Subnet"] = "fd86::1/120" }, "fd86::1/120 has host bits set; use fd86::/120"},
		"external interface":  {func(in, s map[string]any) { s["externalInterface"] = "eth0" }, "externalInterface / ipv6ExternalInterface must be blank"},
		"v6 external":         {func(in, s map[string]any) { s["ipv6ExternalInterface"] = "eth0" }, "must be blank"},
		"header protection":   {func(in, s map[string]any) { s["headerProtectionKey"] = "k" }, "HeaderProtectionKey must be a base64 32-byte key"},
		"hpk small paddings":  {func(in, s map[string]any) { s["headerProtectionKey"] = testHPK() }, "S1, S2, S3 and S4 of at least 12"},
		"content padding":     {func(in, s map[string]any) { s["contentPaddingAddition"] = "x" }, "ContentPaddingAddition must be"},
		"rekey after":         {func(in, s map[string]any) { s["rekeyAfterTime"] = "120-180" }, "largest RekeyAfterTime (180)"},
		"rekey timeout":       {func(in, s map[string]any) { s["rekeyTimeout"] = "0" }, "RekeyTimeout must be"},
		"reject after":        {func(in, s map[string]any) { s["rejectAfterTime"] = "100" }, "smallest RejectAfterTime (100)"},
		"keepalive timeout":   {func(in, s map[string]any) { s["keepaliveTimeout"] = "0-5" }, "KeepaliveTimeout must be"},
		"max handshakes":      {func(in, s map[string]any) { s["maxHandshakeAttempts"] = "0" }, "MaxHandshakeAttempts must be"},
		"jc negative":         {func(in, s map[string]any) { s["jc"] = -1 }, "parameter Jc is negative"},
		"s4 negative":         {func(in, s map[string]any) { s["s4"] = -3 }, "parameter S4 is negative"},
		"jmin above jmax":     {func(in, s map[string]any) { s["jmin"], s["jmax"] = 100, 50 }, "not accepted by the Core: parameter Jmin must not exceed Jmax"},
		"s1+56 = s2":          {func(in, s map[string]any) { s["s1"], s["s2"] = 20, 76 }, "S1+56 must not equal S2"},
		"s1 too large":        {func(in, s map[string]any) { s["s1"] = 1553 }, "S1 must be between 0 and 1552"},
		"s3 too large":        {func(in, s map[string]any) { s["s3"] = 1637 }, "S3 must be between 0 and 1636"},
		"jc over uint32":      {func(in, s map[string]any) { s["jc"] = int64(1) << 32 }, "Jc must be an integer"},
		"h overlap":           {func(in, s map[string]any) { s["h1"], s["h2"] = "100-300", "200" }, "H1 and H2 overlap"},
		"h blank overlap":     {func(in, s map[string]any) { s["h1"], s["h2"] = "2", "" }, "H1 and H2 overlap"},
		"h not a number":      {func(in, s map[string]any) { s["h3"] = "x" }, "H3 must be an integer"},
		"i1 bad":              {func(in, s map[string]any) { s["i1"] = "<x 1>" }, "I1 uses unknown tag <x>"},
		"i5 bad":              {func(in, s map[string]any) { s["i5"] = "r 1" }, "I5 must be a sequence"},
		"h as number":         {func(in, s map[string]any) { s["h1"] = 1000 }, "settings"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			in := awgInbound(3, 51820, "10.8.1.0/24", "fd86::/120")
			tc.mut(in, serverOf(in))
			v, err := inspectOne(t, in)
			if err != nil || v.Fatal != "" {
				t.Fatalf("%+v %v", v, err)
			}
			if len(v.Engines) != 0 || len(v.Problems) != 1 {
				t.Fatalf("engines %v problems %q", v.Engines, v.Problems)
			}
			if !strings.HasPrefix(v.Problems[0], `engine "default" (inbound port 51820) is left out: `) || !strings.Contains(v.Problems[0], tc.want) {
				t.Fatalf("%q, want %q", v.Problems[0], tc.want)
			}
		})
	}
}

func TestBuildInfoAccepts(t *testing.T) {
	cases := map[string]struct {
		mut   func(s map[string]any)
		check func(e *Info) bool
	}{
		"v4 /8":           {func(s map[string]any) { s["subnetIp"], s["subnetCidr"] = "10.0.0.0", 8 }, func(e *Info) bool { return e.IPv4.Bits() == 8 }},
		"v4 /30":          {func(s map[string]any) { s["subnetIp"], s["subnetCidr"] = "10.8.1.4", 30 }, func(e *Info) bool { return e.IPv4.String() == "10.8.1.4/30" }},
		"v6 /64":          {func(s map[string]any) { s["ipv6Subnet"] = "fd86:1:2:3::/64" }, func(e *Info) bool { return e.IPv6.String() == "fd86:1:2:3::/64" }},
		"v6 /120":         {func(s map[string]any) { s["ipv6Subnet"] = "fd86::100/120" }, func(e *Info) bool { return e.IPv6.String() == "fd86::100/120" }},
		"v6 canonical":    {func(s map[string]any) { s["ipv6Subnet"] = "FD86:0::/120" }, func(e *Info) bool { return e.IPv6.String() == "fd86::/120" }},
		"v6 disabled":     {func(s map[string]any) { s["ipv6Enabled"], s["ipv6Subnet"] = false, "garbage" }, func(e *Info) bool { return !e.HasIPv6() }},
		"S3 and S4 zero":  {func(s map[string]any) {}, func(e *Info) bool { _, s3 := e.Params["S3"]; _, s4 := e.Params["S4"]; return !s3 && !s4 }},
		"S3 set, S4 zero": {func(s map[string]any) { s["s3"] = 49 }, func(e *Info) bool { _, s4 := e.Params["S4"]; return e.Params["S3"] == "49" && !s4 }},
		"S4 set, S3 zero": {func(s map[string]any) { s["s4"] = 15 }, func(e *Info) bool { _, s3 := e.Params["S3"]; return e.Params["S4"] == "15" && !s3 }},
		"jc zero kept":    {func(s map[string]any) { s["jc"], s["jmin"], s["jmax"] = 0, 0, 0 }, func(e *Info) bool { return e.Params["Jc"] == "0" && e.Params["Jmin"] == "0" }},
		"H blank omitted": {func(s map[string]any) { s["h1"], s["h2"], s["h3"], s["h4"] = "", "", "", "" }, func(e *Info) bool { return len(e.Params) == 5 }},
		"H canonical":     {func(s map[string]any) { s["h1"] = "0100-0200" }, func(e *Info) bool { return e.Params["H1"] == "100-200" }},
		"signatures": {func(s map[string]any) { s["i1"], s["i3"] = "<r 16>", "<b 0x01><t>" }, func(e *Info) bool {
			_, i2 := e.Params["I2"]
			return e.Params["I1"] == "<r 16>" && e.Params["I3"] == "<b 0x01><t>" && !i2 && len(e.Params) == 11
		}},
		"AmneziaWG 3.1": {func(s map[string]any) {
			s["s1"], s["s2"], s["s3"], s["s4"] = 20, 30, 40, 16
			s["headerProtectionKey"], s["contentPaddingAddition"] = testHPK(), "12-40"
			s["rekeyAfterTime"], s["rekeyTimeout"], s["rejectAfterTime"] = "110-130", "4-6", "170-220"
			s["keepaliveTimeout"], s["maxHandshakeAttempts"] = "9-14", "18"
			s["randomTrailers"], s["disableCookies"] = true, true
		}, func(e *Info) bool {
			return len(e.Params) == 20 && e.Params["HeaderProtectionKey"] == testHPK() && e.Params["RandomTrailers"] == "on" &&
				e.Params["DisableCookies"] == "on" && e.Params["RekeyTimeout"] == "4-6" && e.Params["MaxHandshakeAttempts"] == "18"
		}},
		"switches off omitted": {func(s map[string]any) { s["randomTrailers"], s["disableCookies"] = false, false }, func(e *Info) bool {
			_, rt := e.Params["RandomTrailers"]
			_, dc := e.Params["DisableCookies"]
			return !rt && !dc
		}},
		"listen and remark ignored": {func(s map[string]any) {}, func(e *Info) bool { return e.Tag == "inbound-51820" }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			in := awgInbound(3, 51820, "10.8.1.0/24", "fd86::/120")
			tc.mut(serverOf(in))
			v, err := inspectOne(t, in)
			if err != nil || len(v.Engines) != 1 || len(v.Problems) != 0 {
				t.Fatalf("%+v %v", v, err)
			}
			e := v.Engines[DefaultID]
			if !tc.check(e) {
				t.Fatalf("%+v", e)
			}
			// What is reported is what the Core accepts.
			if again, err := CheckParams(e.Params); err != nil || !maps.Equal(again, e.Params) {
				t.Fatalf("%v %v", again, err)
			}
		})
	}
}

func TestInspectOverlappingEngines(t *testing.T) {
	cases := map[string]struct {
		a, b       map[string]any
		bothUsable bool
	}{
		"v4 contains":         {awgInbound(3, 1, "10.8.0.0/16", ""), awgInbound(4, 2, "10.8.1.0/24", ""), false},
		"v4 contained":        {awgInbound(3, 1, "10.8.1.0/24", ""), awgInbound(4, 2, "10.8.0.0/16", ""), false},
		"v4 equal":            {awgInbound(3, 1, "10.8.1.0/24", ""), awgInbound(4, 2, "10.8.1.0/24", ""), false},
		"v6 overlap":          {awgInbound(3, 1, "10.8.1.0/24", "fd86::/64"), awgInbound(4, 2, "10.9.1.0/24", "fd86::/120"), false},
		"disjoint dual":       {awgInbound(3, 1, "10.8.1.0/24", "fd86::/120"), awgInbound(4, 2, "10.9.1.0/24", "fd86::100/120"), true},
		"adjacent v4":         {awgInbound(3, 1, "10.8.0.0/24", ""), awgInbound(4, 2, "10.8.1.0/24", ""), true},
		"v6 only on one side": {awgInbound(3, 1, "10.8.1.0/24", "fd86::/120"), awgInbound(4, 2, "10.9.1.0/24", ""), true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, c := newFakePanel(t)
			f.inbounds = []map[string]any{tc.b, tc.a}
			v, err := NewXUI(c, map[string]int{"a": 1, "b": 2}).Inspect(context.Background())
			if err != nil || v.Fatal != "" {
				t.Fatalf("%+v %v", v, err)
			}
			if tc.bothUsable {
				if len(v.Engines) != 2 || len(v.Problems) != 0 {
					t.Fatalf("%+v", v)
				}
				return
			}
			// Engines are taken in ID order: "a" wins, "b" is left out.
			if len(v.Engines) != 1 || v.Engines["a"] == nil || len(v.Problems) != 1 ||
				v.Problems[0] != `engine "b" is left out: its subnets overlap engine "a"'s` {
				t.Fatalf("%v %q", v.Engines, v.Problems)
			}
		})
	}
	// Two engine IDs on one port point at one inbound: the second overlaps.
	f, c := newFakePanel(t)
	f.inbounds = []map[string]any{awgInbound(3, 51820, "10.8.1.0/24", "")}
	v, err := NewXUI(c, map[string]int{"x": 51820, "y": 51820}).Inspect(context.Background())
	if err != nil || len(v.Engines) != 1 || v.Engines["x"] == nil || !hasProblem(v, `engine "y" is left out`) {
		t.Fatalf("%+v %v", v, err)
	}
	// A left-out engine does not block another one.
	bad := awgInbound(3, 1, "10.8.0.0/16", "")
	bad["enable"] = false
	f.inbounds = []map[string]any{bad, awgInbound(4, 2, "10.8.1.0/24", "")}
	v, err = NewXUI(c, map[string]int{"a": 1, "b": 2}).Inspect(context.Background())
	if err != nil || len(v.Engines) != 1 || v.Engines["b"] == nil || !hasProblem(v, `engine "a" (inbound port 1) is left out: the inbound is disabled`) {
		t.Fatalf("%+v %v", v, err)
	}
}

func TestClassify(t *testing.T) {
	if classify(nil) != nil {
		t.Fatal()
	}
	for _, tc := range []struct {
		in   error
		want error
	}{
		{fmt.Errorf("x: %w", xui.ErrUnavailable), ErrUnavailable},
		{context.DeadlineExceeded, ErrUnavailable},
		{fmt.Errorf("x: %w", xui.ErrUnauthorized), ErrPrecondition},
	} {
		if err := classify(tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%v: %v", tc.in, err)
		}
	}
	for _, in := range []error{xui.ErrNotFound, &xui.APIError{Msg: "x"}, context.Canceled} {
		if classify(in) != in { //nolint:errorlint // identity: classify must return these errors unchanged
			t.Errorf("%v changed", in)
		}
	}
}

func TestClients(t *testing.T) {
	f, x, _ := twoEngines(t)
	a, b := mustPeer(t, 1, "default", "10.8.1.2/32", "fd86::2/128"), mustPeer(t, 2, "alt", "10.9.0.2/32")
	ca := f.putPeer(a, defInbound)
	ca.Up, ca.Down = 100, 200
	cb := f.putPeer(b, altInbound)
	cb.AllowedIPs, cb.TotalGB = []string{"garbage"}, 5
	f.put(&fakeClient{Email: "alice", PublicKey: KeyString(testKey(50)), AllowedIPs: []string{"10.8.1.9/32"}, InboundIDs: []int{3}})
	f.put(&fakeClient{Email: "bob", PublicKey: KeyString(testKey(50)), InboundIDs: []int{3}})
	f.put(&fakeClient{Email: "rv-NOT-A-UUID", PublicKey: KeyString(testKey(51)), InboundIDs: []int{3}})
	f.put(&fakeClient{Email: "nokey", InboundIDs: []int{3}})

	managed, owners, err := x.Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(managed) != 2 {
		t.Fatalf("%v", managed)
	}
	m := managed[a.ID]
	if m.Email != Email(a.ID) || m.PublicKey != KeyString(a.PublicKey) || !m.IPsOK || !SameIPs(m.IPs, a.AllowedIPs) || !m.Enable ||
		!m.Unlimited || m.Rx != 100 || m.Tx != 200 || len(m.InboundIDs) != 1 || m.InboundIDs[0] != defInbound {
		t.Fatalf("%+v", m)
	}
	if mb := managed[b.ID]; mb.IPsOK || mb.Unlimited {
		t.Fatalf("%+v", mb)
	}
	// The first owner of a key wins; unmanaged clients count; no empty key.
	if owners[KeyString(testKey(50))] != "alice" || owners[KeyString(testKey(51))] != "rv-NOT-A-UUID" || len(owners) != 4 {
		t.Fatalf("%v", owners)
	}
	if _, ok := owners[""]; ok {
		t.Fatal("empty key has an owner")
	}

	f.status["/panel/api/clients/list"] = http.StatusServiceUnavailable
	if _, _, err := x.Clients(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
}

const comment = "RouteVPN peer, managed by routevpn-agent: do not edit"

func checkStored(t *testing.T, f *fakePanel, p Peer, inbound int) {
	t.Helper()
	c := f.client(Email(p.ID))
	if c == nil {
		t.Fatalf("%s not in the panel", Email(p.ID))
	}
	if c.SubID != p.ID || c.PublicKey != KeyString(p.PublicKey) || !slices.Equal(c.AllowedIPs, IPStrings(p.AllowedIPs)) || !c.Enable ||
		c.TotalGB != 0 || c.ExpiryTime != 0 || c.LimitIP != 0 || c.Comment != comment || !slices.Equal(c.InboundIDs, []int{inbound}) ||
		c.Devices != "" || c.Forwarded != "" || c.PSK != "" {
		t.Fatalf("stored %+v", c)
	}
}

func TestEnsureAddNoopUpdateMove(t *testing.T) {
	f, x, v := twoEngines(t)
	ctx := context.Background()
	p := mustPeer(t, 1, "default", "10.8.1.2/32", "fd86::2/128")

	created, err := x.Ensure(ctx, v, p)
	if err != nil || !created {
		t.Fatalf("add: %v %v", created, err)
	}
	checkStored(t, f, p, defInbound)
	if got := f.mutating(); !slices.Equal(got, []string{"POST /panel/api/clients/add"}) {
		t.Fatalf("%v", got)
	}
	if f.called("GET /panel/api/clients/get/"+Email(p.ID)) != 1 {
		t.Fatal("not verified")
	}

	f.resetCalls()
	created, err = x.Ensure(ctx, v, p)
	if err != nil || created || len(f.mutating()) != 0 {
		t.Fatalf("no-op: %v %v %v", created, err, f.mutating())
	}

	// Each difference is an update in place.
	for name, mut := range map[string]func(c *fakeClient){
		"key":         func(c *fakeClient) { c.PublicKey = KeyString(testKey(99)) },
		"addresses":   func(c *fakeClient) { c.AllowedIPs = []string{"10.8.1.3/32"} },
		"order":       func(c *fakeClient) { c.AllowedIPs = []string{"fd86::2/128", "10.8.1.2/32"} },
		"unparseable": func(c *fakeClient) { c.AllowedIPs = []string{"bad"} },
		"disabled":    func(c *fakeClient) { c.Enable = false },
		"quota":       func(c *fakeClient) { c.TotalGB = 1 << 30 },
		"expiry":      func(c *fakeClient) { c.ExpiryTime = 1700000000000 },
	} {
		f.mu.Lock()
		mut(f.clients[Email(p.ID)])
		f.mu.Unlock()
		f.resetCalls()
		created, err = x.Ensure(ctx, v, p)
		if err != nil || created {
			t.Fatalf("update %s: %v %v", name, created, err)
		}
		if got := f.mutating(); !slices.Equal(got, []string{"POST /panel/api/clients/update/" + Email(p.ID)}) {
			t.Fatalf("update %s: %v", name, got)
		}
		checkStored(t, f, p, defInbound)
	}

	// A new generation with a new key.
	p.PublicKey, p.Generation = testKey(77), 2
	f.resetCalls()
	if created, err = x.Ensure(ctx, v, p); err != nil || created {
		t.Fatalf("new key: %v %v", created, err)
	}
	checkStored(t, f, p, defInbound)

	// Moving to another engine deletes and creates again.
	moved := p
	moved.Engine, moved.AllowedIPs, moved.Generation = "alt", pfx("10.9.0.7/32"), 3
	f.resetCalls()
	created, err = x.Ensure(ctx, v, moved)
	if err != nil || !created {
		t.Fatalf("move: %v %v", created, err)
	}
	if got := f.mutating(); !slices.Equal(got, []string{"POST /panel/api/clients/del/" + Email(p.ID), "POST /panel/api/clients/add"}) {
		t.Fatalf("%v", got)
	}
	checkStored(t, f, moved, altInbound)

	// A client on several inbounds is moved too.
	f.mu.Lock()
	f.clients[Email(p.ID)].InboundIDs = []int{altInbound, defInbound}
	f.mu.Unlock()
	f.resetCalls()
	if created, err = x.Ensure(ctx, v, moved); err != nil || !created || len(f.mutating()) != 2 {
		t.Fatalf("multi-inbound: %v %v %v", created, err, f.mutating())
	}
	checkStored(t, f, moved, altInbound)

	// Fields the Agent never sets were added by hand: an update keeps them
	// (v3.12.0 keeps omitted fields), so the client is created again.
	for name, mut := range map[string]func(c *fakeClient){
		"device": func(c *fakeClient) {
			c.Devices = `[{"id":"x","name":"Phone","publicKey":"k","allowedIPs":["10.9.0.9/32"]}]`
		},
		"forwarding": func(c *fakeClient) { c.Forwarded = "80,443" },
		"psk":        func(c *fakeClient) { c.PSK = KeyString(testKey(5)) },
	} {
		f.mu.Lock()
		mut(f.clients[Email(p.ID)])
		f.mu.Unlock()
		f.resetCalls()
		created, err = x.Ensure(ctx, v, moved)
		if err != nil || !created {
			t.Fatalf("extras %s: %v %v", name, created, err)
		}
		if got := f.mutating(); !slices.Equal(got, []string{"POST /panel/api/clients/del/" + Email(p.ID), "POST /panel/api/clients/add"}) {
			t.Fatalf("extras %s: %v", name, got)
		}
		checkStored(t, f, moved, altInbound)
	}
	// An empty device list is no extra.
	f.mu.Lock()
	f.clients[Email(p.ID)].Devices = "[]"
	f.mu.Unlock()
	f.resetCalls()
	if created, err = x.Ensure(ctx, v, moved); err != nil || created || len(f.mutating()) != 0 {
		t.Fatalf("empty devices: %v %v %v", created, err, f.mutating())
	}
}

func TestEnsureRefusesBeforeAnyPanelCall(t *testing.T) {
	f, x, v := twoEngines(t)
	ctx := context.Background()
	for name, p := range map[string]Peer{
		"unknown engine":   mustPeer(t, 1, "nope", "10.8.1.2/32"),
		"outside subnet":   mustPeer(t, 1, "default", "10.99.0.2/32"),
		"engine address":   mustPeer(t, 1, "default", "10.8.1.1/32"),
		"broadcast":        mustPeer(t, 1, "default", "10.8.1.255/32"),
		"v6 on v4 engine":  mustPeer(t, 1, "alt", "10.9.0.2/32", "fd86::2/128"),
		"v6 outside":       mustPeer(t, 1, "default", "10.8.1.2/32", "fd99::2/128"),
		"other engine's":   mustPeer(t, 1, "alt", "10.8.1.2/32"),
		"v6 engine's addr": mustPeer(t, 1, "default", "10.8.1.2/32", "fd86::1/128"),
	} {
		f.resetCalls()
		created, err := x.Ensure(ctx, v, p)
		if !errors.Is(err, ErrPrecondition) || created {
			t.Errorf("%s: %v %v", name, created, err)
		}
		f.mu.Lock()
		n := len(f.calls)
		f.mu.Unlock()
		if n != 0 {
			t.Errorf("%s: %d panel calls", name, n)
		}
	}
}

func TestEnsureDuplicateKey(t *testing.T) {
	f, x, v := twoEngines(t)
	ctx := context.Background()
	f.put(&fakeClient{Email: "alice@example.com", PublicKey: KeyString(testKey(5)), AllowedIPs: []string{"10.8.1.200/32"},
		Enable: true, InboundIDs: []int{defInbound}})
	other := mustPeer(t, 6, "alt", "10.9.0.6/32")
	f.putPeer(other, altInbound)
	f.resetCalls()

	p := mustPeer(t, 1, "default", "10.8.1.2/32")
	p.PublicKey = testKey(5)
	if created, err := x.Ensure(ctx, v, p); !errors.Is(err, ErrInvalid) || created || !strings.Contains(err.Error(), "not managed by RouteVPN") {
		t.Fatalf("unmanaged owner: %v %v", created, err)
	}
	p.PublicKey = testKey(6)
	if created, err := x.Ensure(ctx, v, p); !errors.Is(err, ErrInvalid) || created || !strings.Contains(err.Error(), other.ID) {
		t.Fatalf("managed owner: %v %v", created, err)
	}
	if len(f.mutating()) != 0 || f.client(Email(p.ID)) != nil {
		t.Fatalf("%v", f.mutating())
	}
	// Its own key is no conflict.
	if created, err := x.Ensure(ctx, v, other); err != nil || created {
		t.Fatalf("own key: %v %v", created, err)
	}
}

func TestEnsureVerifyFailures(t *testing.T) {
	ctx := context.Background()
	t.Run("rewritten address on add", func(t *testing.T) {
		f, x, v := twoEngines(t)
		// 3x-ui silently re-allocates an address it does not like.
		f.onAdd = func(c *fakeClient) { c.Tunnel = []string{"10.8.1.77/32"} }
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		created, err := x.Ensure(ctx, v, p)
		if !errors.Is(err, ErrPrecondition) || !created || !strings.Contains(err.Error(), `holds "10.8.1.77/32"`) {
			t.Fatalf("%v %v", created, err)
		}
		if f.client(Email(p.ID)) != nil {
			t.Fatal("the just-created client was left behind")
		}
		if got := f.mutating(); !slices.Equal(got, []string{"POST /panel/api/clients/add", "POST /panel/api/clients/del/" + Email(p.ID)}) {
			t.Fatalf("%v", got)
		}
	})
	t.Run("stored disabled on add", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.onAdd = func(c *fakeClient) { c.Enable = false }
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		created, err := x.Ensure(ctx, v, p)
		if !errors.Is(err, ErrPrecondition) || !created || !strings.Contains(err.Error(), "did not store the client as sent") {
			t.Fatalf("%v %v", created, err)
		}
		if f.client(Email(p.ID)) != nil {
			t.Fatal("left behind")
		}
	})
	t.Run("stored with a device on add", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.onAdd = func(c *fakeClient) { c.Devices = `[{"id":"d"}]` }
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		created, err := x.Ensure(ctx, v, p)
		if !errors.Is(err, ErrPrecondition) || !created || !strings.Contains(err.Error(), "did not store the client as sent") {
			t.Fatalf("%v %v", created, err)
		}
		if f.client(Email(p.ID)) != nil {
			t.Fatal("left behind")
		}
	})
	t.Run("stored on another inbound", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.onAdd = func(c *fakeClient) { c.InboundIDs = []int{altInbound} }
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		created, err := x.Ensure(ctx, v, p)
		if !errors.Is(err, ErrPrecondition) || !created || !strings.Contains(err.Error(), "on inbounds [4], not 3") {
			t.Fatalf("%v %v", created, err)
		}
		if f.client(Email(p.ID)) != nil {
			t.Fatal("left behind")
		}
	})
	t.Run("move rewritten", func(t *testing.T) {
		f, x, v := twoEngines(t)
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.putPeer(p, defInbound)
		f.onAdd = func(c *fakeClient) { c.Tunnel = nil }
		p.Engine, p.AllowedIPs = "alt", pfx("10.9.0.2/32")
		created, err := x.Ensure(ctx, v, p)
		if !errors.Is(err, ErrPrecondition) || !created {
			t.Fatalf("%v %v", created, err)
		}
		if f.client(Email(p.ID)) != nil {
			t.Fatal("left behind")
		}
	})
	t.Run("update ignored: kept", func(t *testing.T) {
		f, x, v := twoEngines(t)
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		old := f.putPeer(p, defInbound)
		f.ignoreUpdates = true
		p.PublicKey = testKey(42)
		created, err := x.Ensure(ctx, v, p)
		if !errors.Is(err, ErrPrecondition) || created {
			t.Fatalf("%v %v", created, err)
		}
		// An existing client is not deleted for a failed update.
		if c := f.client(Email(p.ID)); c == nil || c.PublicKey != old.PublicKey {
			t.Fatalf("%+v", c)
		}
		if got := f.mutating(); !slices.Equal(got, []string{"POST /panel/api/clients/update/" + Email(p.ID)}) {
			t.Fatalf("%v", got)
		}
	})
	t.Run("verify read fails after add", func(t *testing.T) {
		f, x, v := twoEngines(t)
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.status["/panel/api/clients/get/"+Email(p.ID)] = http.StatusBadGateway
		created, err := x.Ensure(ctx, v, p)
		if !errors.Is(err, ErrUnavailable) || !created {
			t.Fatalf("%v %v", created, err)
		}
		if f.client(Email(p.ID)) != nil {
			t.Fatal("left behind")
		}
	})
	t.Run("verify reads not found", func(t *testing.T) {
		f, x, v := twoEngines(t)
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.failOn["/panel/api/clients/get/"+Email(p.ID)] = "record not found"
		if _, err := x.Ensure(ctx, v, p); !errors.Is(err, xui.ErrNotFound) {
			t.Fatalf("%v", err)
		}
	})
}

func TestEnsurePanelErrors(t *testing.T) {
	ctx := context.Background()
	p := mustPeer(t, 1, "default", "10.8.1.2/32")
	t.Run("list down", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.status["/panel/api/clients/list"] = http.StatusServiceUnavailable
		if _, err := x.Ensure(ctx, v, p); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("add refused", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.status["/panel/api/clients/add"] = http.StatusUnauthorized
		if created, err := x.Ensure(ctx, v, p); !errors.Is(err, ErrPrecondition) || created {
			t.Fatalf("%v %v", created, err)
		}
	})
	t.Run("add api error", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.failOn["/panel/api/clients/add"] = "address already in use"
		var api *xui.APIError
		if created, err := x.Ensure(ctx, v, p); !errors.As(err, &api) || created || api.Msg != "address already in use" {
			t.Fatalf("%v %v", created, err)
		}
	})
	t.Run("update down", func(t *testing.T) {
		f, x, v := twoEngines(t)
		c := f.putPeer(p, defInbound)
		c.Enable = false
		f.status["/panel/api/clients/update/"+Email(p.ID)] = http.StatusInternalServerError
		if created, err := x.Ensure(ctx, v, p); !errors.Is(err, ErrUnavailable) || created {
			t.Fatalf("%v %v", created, err)
		}
	})
	t.Run("move: delete fails", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.putPeer(p, altInbound)
		f.status["/panel/api/clients/del/"+Email(p.ID)] = http.StatusServiceUnavailable
		if created, err := x.Ensure(ctx, v, p); !errors.Is(err, ErrUnavailable) || created {
			t.Fatalf("%v %v", created, err)
		}
		if f.called("POST /panel/api/clients/add") != 0 {
			t.Fatal("added after a failed delete")
		}
	})
	t.Run("move: add fails", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.putPeer(p, altInbound)
		f.status["/panel/api/clients/add"] = http.StatusServiceUnavailable
		if created, err := x.Ensure(ctx, v, p); !errors.Is(err, ErrUnavailable) || created {
			t.Fatalf("%v %v", created, err)
		}
	})
}

func TestRemove(t *testing.T) {
	f, x, _ := twoEngines(t)
	ctx := context.Background()
	p := mustPeer(t, 1, "default", "10.8.1.2/32")
	f.putPeer(p, defInbound)
	f.put(&fakeClient{Email: "alice", InboundIDs: []int{3}})
	if removed, err := x.Remove(ctx, p.ID); err != nil || !removed {
		t.Fatalf("%v %v", removed, err)
	}
	if f.client(Email(p.ID)) != nil || f.client("alice") == nil {
		t.Fatal("wrong client removed")
	}
	if removed, err := x.Remove(ctx, p.ID); err != nil || removed {
		t.Fatalf("again: %v %v", removed, err)
	}
	// Only managed names are ever deleted.
	if removed, err := x.Remove(ctx, "alice"); err != nil || removed || f.client("alice") == nil {
		t.Fatalf("alice: %v %v", removed, err)
	}
	if !slices.Contains(f.mutating(), "POST /panel/api/clients/del/rv-alice") {
		t.Fatalf("%v", f.mutating())
	}
	f.status["/panel/api/clients/del/"+Email(p.ID)] = http.StatusServiceUnavailable
	if removed, err := x.Remove(ctx, p.ID); !errors.Is(err, ErrUnavailable) || removed {
		t.Fatalf("down: %v %v", removed, err)
	}
	f.status["/panel/api/clients/del/"+Email(p.ID)] = http.StatusForbidden
	if removed, err := x.Remove(ctx, p.ID); !errors.Is(err, ErrPrecondition) || removed {
		t.Fatalf("refused: %v %v", removed, err)
	}
	delete(f.status, "/panel/api/clients/del/"+Email(p.ID))
	f.failOn["/panel/api/clients/del/"+Email(p.ID)] = "client rv-x not found in any inbound"
	if removed, err := x.Remove(ctx, p.ID); err != nil || removed {
		t.Fatalf("not in any inbound: %v %v", removed, err)
	}
	f.failOn["/panel/api/clients/del/"+Email(p.ID)] = "database is locked"
	var api *xui.APIError
	if removed, err := x.Remove(ctx, p.ID); !errors.As(err, &api) || removed {
		t.Fatalf("api error: %v %v", removed, err)
	}
}

func TestReconcile(t *testing.T) {
	f, x, v := twoEngines(t)
	ctx := context.Background()

	// Clients the Agent does not manage, including look-alikes.
	unmanaged := []*fakeClient{
		{Email: "alice@example.com", PublicKey: KeyString(testKey(100)), AllowedIPs: []string{"10.8.1.250/32"}, Enable: true, InboundIDs: []int{defInbound}},
		{Email: "rv-not-a-uuid", PublicKey: KeyString(testKey(101)), AllowedIPs: []string{"10.8.1.251/32"}, Enable: true, InboundIDs: []int{defInbound}},
		{Email: "RV-" + testID(102), PublicKey: KeyString(testKey(102)), AllowedIPs: []string{"10.9.0.252/32"}, Enable: false, InboundIDs: []int{altInbound}},
		{Email: "rv-" + strings.ToUpper(testID(0xabc)), PublicKey: KeyString(testKey(103)), AllowedIPs: []string{"10.9.0.253/32"}, Enable: true, InboundIDs: []int{altInbound}},
	}
	for _, c := range unmanaged {
		f.put(c)
	}

	a := mustPeer(t, 1, "default", "10.8.1.2/32", "fd86::2/128") // in place
	b := mustPeer(t, 2, "default", "10.8.1.3/32")                // key changes
	c := mustPeer(t, 3, "alt", "10.9.0.3/32")                    // not desired
	d := mustPeer(t, 4, "alt", "10.9.0.4/32")                    // moves to default
	e := mustPeer(t, 5, "default", "10.8.1.5/32")                // its engine goes away
	g := mustPeer(t, 6, "default", "10.8.1.6/32")                // its address becomes invalid
	f.putPeer(a, defInbound)
	f.putPeer(b, defInbound)
	f.putPeer(c, altInbound)
	f.putPeer(d, altInbound)
	f.putPeer(e, defInbound)
	f.putPeer(g, defInbound)
	before := map[string]fakeClient{}
	for _, em := range f.emails() {
		before[em] = *f.client(em)
	}

	b2 := b
	b2.PublicKey, b2.Generation = testKey(22), 2
	d2 := d
	d2.Engine, d2.AllowedIPs, d2.Generation = "default", pfx("10.8.1.4/32", "fd86::4/128"), 2
	e2 := e
	e2.Engine = "gone"
	g2 := g
	g2.AllowedIPs = pfx("10.8.1.1/32")
	n := mustPeer(t, 7, "default", "10.8.1.7/32") // new, reusing the key of the removed c
	n.PublicKey = c.PublicKey
	dupUnmanaged := mustPeer(t, 8, "alt", "10.9.0.8/32") // alice's key
	dupUnmanaged.PublicKey = testKey(100)
	dupDesired := mustPeer(t, 9, "alt", "10.9.0.9/32") // a's key
	dupDesired.PublicKey = a.PublicKey
	twice := mustPeer(t, 10, "alt", "10.9.0.10/32")
	fresh := mustPeer(t, 11, "alt", "10.9.0.11/32")

	desired := []Peer{a, b2, d2, e2, g2, n, dupUnmanaged, dupDesired, twice, fresh, twice}
	f.resetCalls()
	out, err := x.Reconcile(ctx, v, desired)
	if err != nil {
		t.Fatal(err)
	}
	if out.Created != 3 || out.Updated != 1 || out.Removed != 1 || !slices.Equal(out.RemovedIDs, []string{c.ID}) {
		t.Fatalf("counts: %+v", out)
	}
	if !slices.Equal(out.Recreated, []string{d.ID, n.ID, fresh.ID}) {
		t.Fatalf("recreated %v", out.Recreated)
	}
	wantApplied := map[string]uint64{a.ID: 1, b.ID: 2, d.ID: 2, n.ID: 1, fresh.ID: 1}
	if !maps.Equal(out.Applied, wantApplied) {
		t.Fatalf("applied %v", out.Applied)
	}
	wantFailed := map[string]error{e.ID: ErrPrecondition, g.ID: ErrPrecondition, dupUnmanaged.ID: ErrInvalid, dupDesired.ID: ErrInvalid, twice.ID: ErrInvalid}
	if len(out.Failed) != len(wantFailed) {
		t.Fatalf("failed %v", out.Failed)
	}
	for id, want := range wantFailed {
		if !errors.Is(out.Failed[id], want) {
			t.Errorf("%s: %v, want %v", id, out.Failed[id], want)
		}
	}
	if !strings.Contains(out.Failed[twice.ID].Error(), "listed twice") || !strings.Contains(out.Failed[dupDesired.ID].Error(), a.ID) ||
		!strings.Contains(out.Failed[dupUnmanaged.ID].Error(), "not managed by RouteVPN") {
		t.Fatalf("%v", out.Failed)
	}

	// Unmanaged clients and the clients of failed desired peers are
	// exactly as they were.
	for _, em := range []string{unmanaged[0].Email, unmanaged[1].Email, unmanaged[2].Email, unmanaged[3].Email, Email(e.ID), Email(g.ID)} {
		got := f.client(em)
		if got == nil {
			t.Fatalf("%s removed", em)
		}
		want := before[em]
		if got.PublicKey != want.PublicKey || !slices.Equal(got.AllowedIPs, want.AllowedIPs) || got.Enable != want.Enable ||
			!slices.Equal(got.InboundIDs, want.InboundIDs) {
			t.Fatalf("%s changed: %+v -> %+v", em, want, got)
		}
	}
	if f.client(Email(c.ID)) != nil {
		t.Fatal("c not removed")
	}
	checkStored(t, f, a, defInbound)
	checkStored(t, f, b2, defInbound)
	checkStored(t, f, d2, defInbound)
	checkStored(t, f, n, defInbound)
	checkStored(t, f, fresh, altInbound)
	for _, p := range []Peer{dupUnmanaged, dupDesired, twice} {
		if f.client(Email(p.ID)) != nil {
			t.Fatalf("%s created", p.ID)
		}
	}

	// Removals (sorted), then moves, in one bulk delete; then one bulk
	// create; then the updates.
	if len(f.bulkDelEmails) != 1 || !slices.Equal(f.bulkDelEmails[0], []string{Email(c.ID), Email(d.ID)}) {
		t.Fatalf("bulk deletes %v", f.bulkDelEmails)
	}
	if got := f.mutating(); !slices.Equal(got, []string{"POST /panel/api/clients/bulkDel", "POST /panel/api/clients/bulkCreate",
		"POST /panel/api/clients/update/" + Email(b.ID)}) {
		t.Fatalf("%v", got)
	}
	if !slices.Equal(f.bulkCreates, []int{3}) {
		t.Fatalf("%v", f.bulkCreates)
	}
	for _, m := range f.mutating() {
		if strings.Contains(m, "alice") || strings.Contains(m, "not-a-uuid") {
			t.Fatalf("unmanaged client touched: %s", m)
		}
	}

	// A second run changes nothing and makes no change request at all.
	f.resetCalls()
	out, err = x.Reconcile(ctx, v, []Peer{a, b2, d2, e, g, n, fresh})
	if err != nil || out.Created+out.Updated+out.Removed != 0 || len(out.Applied) != 7 || len(out.Failed) != 0 ||
		len(out.Recreated) != 0 || len(f.mutating()) != 0 {
		t.Fatalf("second run: %+v %v %v", out, err, f.mutating())
	}

	// An empty desired set removes every managed client and only those.
	out, err = x.Reconcile(ctx, v, nil)
	if err != nil || out.Removed != 7 || len(out.Applied) != 0 {
		t.Fatalf("empty: %+v %v", out, err)
	}
	if got := f.emails(); len(got) != len(unmanaged) {
		t.Fatalf("left: %v", got)
	}
	for _, c := range unmanaged {
		if f.client(c.Email) == nil {
			t.Fatalf("%s removed", c.Email)
		}
	}
}

func TestReconcileChunks(t *testing.T) {
	f, c := newFakePanel(t)
	f.inbounds = []map[string]any{awgInbound(3, 51820, "10.68.0.0/16", "")}
	x := NewXUI(c, nil)
	v, err := x.Inspect(context.Background())
	if err != nil || len(v.Engines) != 1 {
		t.Fatalf("%+v %v", v, err)
	}
	addr := func(i int) string { return fmt.Sprintf("10.68.%d.%d/32", (i+2)/256, (i+2)%256) }
	// 501 managed extras and 2 managed peers that move from another
	// inbound: 503 deletes. 1201 new peers + 2 moved: 1203 creates.
	for i := range 501 {
		f.putPeer(mustPeer(t, 5000+i, DefaultID, addr(30000+i)), 3)
	}
	var desired []Peer
	for i := range 1201 {
		desired = append(desired, mustPeer(t, i+1, DefaultID, addr(i)))
	}
	for i := range 2 {
		p := mustPeer(t, 9000+i, DefaultID, addr(2000+i))
		f.putPeer(p, 99)
		desired = append(desired, p)
	}
	out, err := x.Reconcile(context.Background(), v, desired)
	if err != nil {
		t.Fatal(err)
	}
	if out.Created != 1203 || out.Removed != 501 || len(out.Applied) != 1203 || len(out.Failed) != 0 {
		t.Fatalf("created %d removed %d applied %d failed %v", out.Created, out.Removed, len(out.Applied), out.Failed)
	}
	if !slices.Equal(f.bulkDels, []int{500, 3}) || !slices.Equal(f.bulkCreates, []int{500, 500, 203}) {
		t.Fatalf("deletes %v creates %v", f.bulkDels, f.bulkCreates)
	}
	// The moves are deleted after the removals.
	last := f.bulkDelEmails[1]
	if last[1] != Email(testID(9000)) || last[2] != Email(testID(9001)) {
		t.Fatalf("%v", last)
	}
	if got := len(f.emails()); got != 1203 {
		t.Fatalf("%d clients", got)
	}
	// Exactly one chunk.
	f.resetCalls()
	out, err = x.Reconcile(context.Background(), v, desired[:500])
	if err != nil || out.Removed != 703 || !slices.Equal(f.bulkDels, []int{500, 203}) || len(f.bulkCreates) != 0 {
		t.Fatalf("%+v %v %v", out, err, f.bulkDels)
	}
}

func TestReconcileReadBack(t *testing.T) {
	ctx := context.Background()
	t.Run("created but not as sent", func(t *testing.T) {
		f, x, v := twoEngines(t)
		bad := mustPeer(t, 1, "default", "10.8.1.2/32")
		good := mustPeer(t, 2, "alt", "10.9.0.2/32")
		f.onAdd = func(c *fakeClient) {
			if c.Email == Email(bad.ID) {
				c.AllowedIPs = []string{"10.8.1.99/32"}
			}
		}
		out, err := x.Reconcile(ctx, v, []Peer{bad, good})
		if err != nil {
			t.Fatal(err)
		}
		if !errors.Is(out.Failed[bad.ID], ErrPrecondition) || out.Created != 1 || !slices.Equal(out.Recreated, []string{good.ID}) ||
			!maps.Equal(out.Applied, map[string]uint64{good.ID: 1}) {
			t.Fatalf("%+v", out)
		}
	})
	t.Run("a client created with rewritten addresses is deleted again", func(t *testing.T) {
		f, x, v := twoEngines(t)
		bad := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.onAdd = func(c *fakeClient) { c.AllowedIPs = []string{"10.8.1.99/32"} }
		out, err := x.Reconcile(ctx, v, []Peer{bad})
		if err != nil || !errors.Is(out.Failed[bad.ID], ErrPrecondition) {
			t.Fatalf("%+v %v", out, err)
		}
		f.mu.Lock()
		_, left := f.clients[Email(bad.ID)]
		f.mu.Unlock()
		if left {
			t.Fatal("the wrongly stored client was left serving")
		}
	})
	t.Run("nothing is created while a deleted client is still there", func(t *testing.T) {
		f, x, v := twoEngines(t)
		gone := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.putPeer(gone, defInbound)
		f.keepOnBulkDel[Email(gone.ID)] = true
		// A new peer with the same key: created before the old client is
		// really gone, 3x-ui would merge the two devices.
		fresh := mustPeer(t, 2, "default", "10.8.1.3/32")
		fresh.PublicKey = gone.PublicKey
		out, err := x.Reconcile(ctx, v, []Peer{fresh})
		if err == nil || !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "did not remove client "+Email(gone.ID)) {
			t.Fatalf("%+v %v", out, err)
		}
		f.mu.Lock()
		_, created := f.clients[Email(fresh.ID)]
		f.mu.Unlock()
		if created {
			t.Fatal("a client was created while its key was still held")
		}
	})
	t.Run("stored without an inbound", func(t *testing.T) {
		f, x, v := twoEngines(t)
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.onAdd = func(c *fakeClient) { c.InboundIDs = nil }
		out, err := x.Reconcile(ctx, v, []Peer{p})
		if err != nil || !errors.Is(out.Failed[p.ID], ErrPrecondition) || out.Created != 0 || len(out.Recreated) != 0 {
			t.Fatalf("%+v %v", out, err)
		}
	})
	t.Run("update ignored", func(t *testing.T) {
		f, x, v := twoEngines(t)
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.putPeer(p, defInbound)
		f.ignoreUpdates = true
		p.PublicKey, p.Generation = testKey(50), 2
		out, err := x.Reconcile(ctx, v, []Peer{p})
		if err != nil || !errors.Is(out.Failed[p.ID], ErrPrecondition) || out.Updated != 0 || len(out.Applied) != 0 {
			t.Fatalf("%+v %v", out, err)
		}
	})
	t.Run("not removed", func(t *testing.T) {
		f, x, v := twoEngines(t)
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.putPeer(p, defInbound)
		f.keepOnBulkDel[Email(p.ID)] = true
		if out, err := x.Reconcile(ctx, v, nil); err == nil || !strings.Contains(err.Error(), "did not remove client "+Email(p.ID)) {
			t.Fatalf("%+v %v", out, err)
		}
	})
}

func TestReconcilePanelErrors(t *testing.T) {
	ctx := context.Background()
	p := mustPeer(t, 1, "default", "10.8.1.2/32")
	q := mustPeer(t, 2, "alt", "10.9.0.2/32")
	t.Run("list down", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.status["/panel/api/clients/list"] = http.StatusServiceUnavailable
		if out, err := x.Reconcile(ctx, v, []Peer{p}); !errors.Is(err, ErrUnavailable) || out != nil {
			t.Fatalf("%+v %v", out, err)
		}
	})
	t.Run("bulk delete down", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.putPeer(q, altInbound)
		f.status["/panel/api/clients/bulkDel"] = http.StatusServiceUnavailable
		if out, err := x.Reconcile(ctx, v, []Peer{p}); !errors.Is(err, ErrUnavailable) || out != nil {
			t.Fatalf("%+v %v", out, err)
		}
		if f.called("POST /panel/api/clients/bulkCreate") != 0 {
			t.Fatal("created after a failed delete")
		}
	})
	t.Run("bulk create refused", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.status["/panel/api/clients/bulkCreate"] = http.StatusForbidden
		if out, err := x.Reconcile(ctx, v, []Peer{p}); !errors.Is(err, ErrPrecondition) || out != nil {
			t.Fatalf("%+v %v", out, err)
		}
	})
	t.Run("update down", func(t *testing.T) {
		f, x, v := twoEngines(t)
		c := f.putPeer(p, defInbound)
		c.Enable = false
		f.status["/panel/api/clients/update/"+Email(p.ID)] = http.StatusBadGateway
		if out, err := x.Reconcile(ctx, v, []Peer{p}); !errors.Is(err, ErrUnavailable) || out != nil {
			t.Fatalf("%+v %v", out, err)
		}
	})
	t.Run("update fails for one peer", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.putPeer(p, defInbound).Enable = false
		f.putPeer(q, altInbound).Enable = false
		f.failOn["/panel/api/clients/update/"+Email(p.ID)] = "database is locked"
		out, err := x.Reconcile(ctx, v, []Peer{p, q})
		if err != nil {
			t.Fatal(err)
		}
		var api *xui.APIError
		if !errors.As(out.Failed[p.ID], &api) || out.Updated != 1 || !maps.Equal(out.Applied, map[string]uint64{q.ID: 1}) {
			t.Fatalf("%+v", out)
		}
	})
	t.Run("update refused for one peer", func(t *testing.T) {
		f, x, v := twoEngines(t)
		f.putPeer(p, defInbound).Enable = false
		f.status["/panel/api/clients/update/"+Email(p.ID)] = http.StatusUnauthorized
		out, err := x.Reconcile(ctx, v, []Peer{p})
		if err != nil || !errors.Is(out.Failed[p.ID], ErrPrecondition) {
			t.Fatalf("%+v %v", out, err)
		}
	})
	t.Run("read-back down", func(t *testing.T) {
		f, x, v := twoEngines(t)
		calls := 0
		f.onAdd = func(*fakeClient) {
			calls++
			f.status["/panel/api/clients/list"] = http.StatusServiceUnavailable
		}
		if out, err := x.Reconcile(ctx, v, []Peer{p}); !errors.Is(err, ErrUnavailable) || out != nil || calls != 1 {
			t.Fatalf("%+v %v", out, err)
		}
	})
}

func TestHandshakes(t *testing.T) {
	f, x, v := twoEngines(t)
	a, b, c := testID(1), testID(2), testID(3)
	f.logs = []map[string]any{
		{"inboundId": defInbound, "tag": "inbound-51820", "email": Email(a), "allowedIPs": "10.8.1.2/32", "handshake": 1700000000123, "up": 11, "down": 22, "online": true},
		{"inboundId": altInbound, "tag": "inbound-51821", "email": Email(b), "allowedIPs": "10.9.0.2/32", "handshake": 0, "up": 0, "down": 0, "online": false},
		{"inboundId": 99, "tag": "inbound-99", "email": Email(c), "handshake": 5},           // not an engine inbound
		{"inboundId": defInbound, "tag": "inbound-51820", "email": "alice", "handshake": 6}, // unmanaged
		{"inboundId": defInbound, "tag": "inbound-51820", "email": "rv-nope", "handshake": 7},
		{"inboundId": defInbound, "tag": "inbound-51820", "email": "", "handshake": 8},
	}
	hs, _, err := x.Handshakes(context.Background(), v)
	if err != nil {
		t.Fatal(err)
	}
	want := []Handshake{
		{PeerID: a, InboundID: defInbound, UnixMilli: 1700000000123, Rx: 11, Tx: 22, Online: true},
		{PeerID: b, InboundID: altInbound},
	}
	if !slices.Equal(hs, want) {
		t.Fatalf("%+v", hs)
	}
	if f.called("POST /panel/api/server/amneziawglogs/10000") != 1 {
		t.Fatalf("%v", f.calls)
	}
	// No engines: nothing is reported.
	if hs, _, err := x.Handshakes(context.Background(), &View{}); err != nil || len(hs) != 0 {
		t.Fatalf("%+v %v", hs, err)
	}
	f.status["/panel/api/server/amneziawglogs/10000"] = http.StatusServiceUnavailable
	if hs, _, err := x.Handshakes(context.Background(), v); !errors.Is(err, ErrUnavailable) || hs != nil {
		t.Fatalf("%+v %v", hs, err)
	}
}

// A key already held by two clients: removing one of them must not let a
// new peer take the key while the other still holds it (3x-ui would merge
// the two into one device peer).
func TestKeyHeldByTwoClients(t *testing.T) {
	ctx := context.Background()
	t.Run("removed managed client listed before an unmanaged one", func(t *testing.T) {
		f, x, v := twoEngines(t)
		old := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.putPeer(old, defInbound)
		f.put(&fakeClient{Email: "alice", PublicKey: KeyString(old.PublicKey), AllowedIPs: []string{"10.8.1.200/32"}, Enable: true,
			InboundIDs: []int{defInbound}})
		n := mustPeer(t, 2, "default", "10.8.1.3/32")
		n.PublicKey = old.PublicKey
		out, err := x.Reconcile(ctx, v, []Peer{n})
		if err != nil {
			t.Fatal(err)
		}
		if !errors.Is(out.Failed[n.ID], ErrInvalid) || !strings.Contains(out.Failed[n.ID].Error(), "not managed by RouteVPN") ||
			out.Created != 0 || out.Removed != 1 {
			t.Fatalf("%+v", out)
		}
		if f.client(Email(n.ID)) != nil || f.client("alice") == nil {
			t.Fatal("the key was given to a second client")
		}
	})
	t.Run("removed managed client listed before a kept managed one", func(t *testing.T) {
		f, x, v := twoEngines(t)
		old := mustPeer(t, 1, "default", "10.8.1.2/32")
		kept := mustPeer(t, 2, "default", "10.8.1.3/32")
		kept.PublicKey = old.PublicKey
		f.putPeer(old, defInbound)
		f.putPeer(kept, defInbound)
		keptFailing := kept
		keptFailing.Engine = "gone" // desired, but cannot be applied now: kept as it is
		n := mustPeer(t, 3, "alt", "10.9.0.3/32")
		n.PublicKey = old.PublicKey
		out, err := x.Reconcile(ctx, v, []Peer{keptFailing, n})
		if err != nil {
			t.Fatal(err)
		}
		if !errors.Is(out.Failed[n.ID], ErrInvalid) || !strings.Contains(out.Failed[n.ID].Error(), kept.ID) || out.Created != 0 {
			t.Fatalf("%+v", out)
		}
		if f.client(Email(n.ID)) != nil || f.client(Email(kept.ID)) == nil {
			t.Fatal("the key was given to a second client")
		}
	})
	t.Run("ensure sees every owner", func(t *testing.T) {
		f, x, v := twoEngines(t)
		p := mustPeer(t, 1, "default", "10.8.1.2/32")
		f.putPeer(p, defInbound)
		f.put(&fakeClient{Email: "alice", PublicKey: KeyString(p.PublicKey), InboundIDs: []int{defInbound}})
		f.resetCalls()
		if _, err := x.Ensure(ctx, v, p); !errors.Is(err, ErrInvalid) || len(f.mutating()) != 0 {
			t.Fatalf("%v %v", err, f.mutating())
		}
	})
}

// Apply changes only the listed peers, in one bulk delete and one bulk
// create (one reset of the inbound's sessions instead of one per peer).
func TestApply(t *testing.T) {
	f, x, v := twoEngines(t)
	ctx := context.Background()
	alice := &fakeClient{Email: "alice@example.com", PublicKey: KeyString(testKey(100)), AllowedIPs: []string{"10.8.1.250/32"}, Enable: true, InboundIDs: []int{defInbound}}
	f.put(alice)
	keep := mustPeer(t, 1, "default", "10.8.1.2/32") // not listed: left alone
	gone := mustPeer(t, 2, "default", "10.8.1.3/32") // removed
	gone2 := mustPeer(t, 3, "alt", "10.9.0.3/32")    // removed
	same := mustPeer(t, 4, "default", "10.8.1.4/32") // ensured, already exact
	moved := mustPeer(t, 5, "alt", "10.9.0.5/32")    // ensured on another engine
	for _, p := range []Peer{keep, gone, same} {
		f.putPeer(p, defInbound)
	}
	f.putPeer(gone2, altInbound)
	f.putPeer(moved, altInbound)
	moved2 := moved
	moved2.Engine, moved2.AllowedIPs, moved2.Generation = "default", pfx("10.8.1.5/32"), 2
	n1 := mustPeer(t, 6, "default", "10.8.1.6/32")
	n2 := mustPeer(t, 7, "alt", "10.9.0.7/32")
	n3 := mustPeer(t, 8, "default", "10.8.1.8/32") // takes the key of the removed gone
	n3.PublicKey = gone.PublicKey
	bad := mustPeer(t, 9, "alt", "10.8.1.9/32") // outside alt's subnet
	missing := testID(99)                       // revoked, but has no client

	f.resetCalls()
	out, err := x.Apply(ctx, v, []Peer{same, moved2, n1, n2, n3, bad}, []string{gone.ID, gone2.ID, missing, gone.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.RemovedIDs, []string{gone.ID, gone2.ID}) || out.Removed != 2 {
		t.Fatalf("removed %v", out.RemovedIDs)
	}
	wantApplied := map[string]uint64{same.ID: 1, moved.ID: 2, n1.ID: 1, n2.ID: 1, n3.ID: 1}
	if !maps.Equal(out.Applied, wantApplied) {
		t.Fatalf("applied %v", out.Applied)
	}
	if len(out.Failed) != 1 || !errors.Is(out.Failed[bad.ID], ErrPrecondition) {
		t.Fatalf("failed %v", out.Failed)
	}
	if !slices.Equal(out.Recreated, []string{moved.ID, n1.ID, n2.ID, n3.ID}) {
		t.Fatalf("recreated %v", out.Recreated)
	}
	// One bulk delete (the removals, then the move) and one bulk create.
	if got := f.mutating(); !slices.Equal(got, []string{"POST /panel/api/clients/bulkDel", "POST /panel/api/clients/bulkCreate"}) {
		t.Fatalf("panel changes %v", got)
	}
	if len(f.bulkDelEmails) != 1 || !slices.Equal(f.bulkDelEmails[0], []string{Email(gone.ID), Email(gone2.ID), Email(moved.ID)}) {
		t.Fatalf("bulk delete %v", f.bulkDelEmails)
	}
	if !slices.Equal(f.bulkCreates, []int{4}) {
		t.Fatalf("bulk creates %v", f.bulkCreates)
	}
	checkStored(t, f, keep, defInbound)
	checkStored(t, f, same, defInbound)
	checkStored(t, f, moved2, defInbound)
	checkStored(t, f, n1, defInbound)
	checkStored(t, f, n2, altInbound)
	checkStored(t, f, n3, defInbound)
	if f.client(alice.Email) == nil || f.client(Email(gone.ID)) != nil || f.client(Email(gone2.ID)) != nil || f.client(Email(bad.ID)) != nil {
		t.Fatal("wrong clients removed or created")
	}

	// Nothing to do: no panel change at all.
	f.resetCalls()
	out, err = x.Apply(ctx, v, []Peer{same}, []string{gone.ID})
	if err != nil || len(f.mutating()) != 0 || len(out.RemovedIDs) != 0 || out.Applied[same.ID] != 1 {
		t.Fatalf("no-op: %+v %v %v", out, err, f.mutating())
	}

	// A peer both ensured and removed is refused before any change.
	f.resetCalls()
	if _, err := x.Apply(ctx, v, []Peer{same}, []string{same.ID}); !errors.Is(err, ErrInvalid) || len(f.mutating()) != 0 {
		t.Fatalf("ensured and removed: %v %v", err, f.mutating())
	}
}

// A managed client with fields added by hand (an extra WireGuard device,
// forwarded ports) is deleted and created again by a reconciliation: an
// update keeps fields it does not send.
func TestReconcileRecreatesExtras(t *testing.T) {
	f, x, v := twoEngines(t)
	ctx := context.Background()
	plain := mustPeer(t, 1, "default", "10.8.1.2/32")
	dev := mustPeer(t, 2, "default", "10.8.1.3/32")
	fwd := mustPeer(t, 3, "alt", "10.9.0.3/32")
	f.putPeer(plain, defInbound)
	f.putPeer(dev, defInbound).Devices = `[{"id":"d1","name":"Phone","publicKey":"x","allowedIPs":["10.8.1.99/32"]}]`
	f.putPeer(fwd, altInbound).Forwarded = "8080"
	f.resetCalls()
	out, err := x.Reconcile(ctx, v, []Peer{plain, dev, fwd})
	if err != nil {
		t.Fatal(err)
	}
	if out.Created != 2 || out.Updated != 0 || out.Removed != 0 || len(out.Failed) != 0 || len(out.Applied) != 3 {
		t.Fatalf("%+v", out)
	}
	if !slices.Equal(out.Recreated, []string{dev.ID, fwd.ID}) {
		t.Fatalf("recreated %v", out.Recreated)
	}
	if f.bulkDels[0] != 2 || f.bulkCreates[0] != 2 {
		t.Fatalf("bulk calls %v %v", f.bulkDels, f.bulkCreates)
	}
	checkStored(t, f, dev, defInbound)
	checkStored(t, f, fwd, altInbound)
	// The managed client view reports the extras.
	f.putPeer(plain, defInbound).PSK = KeyString(testKey(3))
	managed, _, err := x.Clients(ctx)
	if err != nil || !managed[plain.ID].Extras || managed[dev.ID].Extras {
		t.Fatalf("%+v %v", managed[plain.ID], err)
	}
}

// Device events: the newest line per engine inbound, as 3x-ui v3.12.0
// logs them (amneziawgnet/manager.go).
func TestDeviceEvents(t *testing.T) {
	f, x, v := twoEngines(t)
	fail := func(at string, id int) string {
		return fmt.Sprintf("%s WARNING - amneziawgnet: reconcile failed for inbound %d: amneziawgnet: bring up inbound %d: listen udp4 :51820: bind: address already in use", at, id, id)
	}
	f.events = []string{
		fail("2026/12/06 15:25:10", defInbound),
		"2026/12/06 15:25:05 INFO - amneziawgnet: something else about inbound 3",
		fmt.Sprintf("2026/12/06 15:25:04 INFO - amneziawgnet: started embedded interface awg2 for inbound %d", altInbound),
		fail("2026/12/06 15:25:00", altInbound), // older than the start
		fail("2026/12/06 15:25:00", 99),         // not an engine inbound
		fmt.Sprintf("2026/12/06 15:24:50 INFO - amneziawgnet: started embedded interface awg1 for inbound %d", defInbound),
	}
	_, devices, err := x.Handshakes(context.Background(), v)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]DeviceEvent{
		defInbound: {InboundID: defInbound, Failed: true, Line: f.events[0],
			Error: fmt.Sprintf("amneziawgnet: bring up inbound %d: listen udp4 :51820: bind: address already in use", defInbound)},
		altInbound: {InboundID: altInbound, Line: f.events[2]},
	}
	if !maps.Equal(devices, want) {
		t.Fatalf("%+v", devices)
	}
	// Stopped (the inbound lost its last client) counts as not failing.
	f.events = []string{fmt.Sprintf("2026/12/06 15:26:00 INFO - amneziawgnet: stopped embedded interface for removed inbound %d", defInbound), fail("2026/12/06 15:25:50", defInbound)}
	_, devices, _ = x.Handshakes(context.Background(), v)
	if d := devices[defInbound]; d.Failed || len(devices) != 1 {
		t.Fatalf("%+v", devices)
	}
	// Inbound 3 is not inbound 30, nor 4 inbound 41.
	f.events = []string{"2026/12/06 15:27:00 INFO - amneziawgnet: started embedded interface awg30 for inbound 30", fail("2026/12/06 15:26:59", 41)}
	if _, devices, _ = x.Handshakes(context.Background(), v); len(devices) != 0 {
		t.Fatalf("%+v", devices)
	}
}
