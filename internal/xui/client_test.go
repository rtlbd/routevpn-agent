package xui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// reply writes a 3x-ui API envelope.
func reply(w http.ResponseWriter, success bool, msg string, obj any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": success, "msg": msg, "obj": obj})
}

// recorded is one request the fake server saw.
type recorded struct {
	Method, Path, RawPath, Auth, Accept, CType string
	Body                                       []byte
}

type fake struct {
	mu   sync.Mutex
	reqs []recorded
	h    http.HandlerFunc
}

func newFake(t *testing.T, h http.HandlerFunc) (*fake, *Client) {
	t.Helper()
	f := &fake{h: h}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.reqs = append(f.reqs, recorded{Method: r.Method, Path: r.URL.Path, RawPath: r.URL.EscapedPath(),
			Auth: r.Header.Get("Authorization"), Accept: r.Header.Get("Accept"), CType: r.Header.Get("Content-Type"), Body: body})
		f.mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		f.h(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL+"/base/", "tok-123", 5*time.Second, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func (f *fake) last(t *testing.T) recorded {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		t.Fatal("no request")
	}
	return f.reqs[len(f.reqs)-1]
}

func (f *fake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func TestNewTrimsBaseAndRejectsBadURL(t *testing.T) {
	c, err := New("http://127.0.0.1:2053/panel-base///", "t", time.Second, testOwner())
	if err != nil || c.base != "http://127.0.0.1:2053/panel-base" {
		t.Fatalf("%v %v", c, err)
	}
	if _, err := New("http://[::1", "t", time.Second); err == nil {
		t.Fatal("accepted a malformed URL")
	}
}

func TestNoProxyConfigured(t *testing.T) {
	c, err := New("http://127.0.0.1:1", "t", time.Second, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := c.hc.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport %T must not use a proxy", c.hc.Transport)
	}
	if c.hc.Timeout != time.Second {
		t.Fatalf("timeout %v", c.hc.Timeout)
	}
}

func TestHeadersAndBasePath(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		reply(w, true, "", map[string]any{"panelVersion": "3.12.0", "uptime": 77,
			"xray": map[string]any{"state": "running", "errorMsg": "", "version": "26.1"}, "appStats": map[string]any{"uptime": 12}})
	})
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.PanelVersion != "3.12.0" || st.Uptime != 77 || st.Xray.State != "running" || st.Xray.Version != "26.1" || st.AppStats.Uptime != 12 {
		t.Fatalf("%+v", st)
	}
	r := f.last(t)
	if r.Method != http.MethodGet || r.Path != "/base/panel/api/server/status" {
		t.Fatalf("%s %s", r.Method, r.Path)
	}
	if r.Auth != "Bearer tok-123" || r.Accept != "application/json" || r.CType != "" || len(r.Body) != 0 {
		t.Fatalf("headers %+v", r)
	}
}

func TestSettings(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		reply(w, true, "", map[string]any{"webListen": "127.0.0.1", "subEnable": true, "subListen": "::1",
			"subJsonEnable": true, "subClashEnable": false, "ldapEnable": true, "ldapAutoDelete": true, "webPort": 2053})
	})
	s, err := c.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{WebListen: "127.0.0.1", SubEnable: true, SubListen: "::1", SubJSONEnable: true, LDAPEnable: true, LDAPAutoDelete: true}
	if *s != want {
		t.Fatalf("%+v", s)
	}
	if r := f.last(t); r.Method != http.MethodPost || r.Path != "/base/panel/api/setting/all" {
		t.Fatalf("%s %s", r.Method, r.Path)
	}
}

func TestStatusCodes(t *testing.T) {
	cases := []struct {
		code int
		want error
	}{
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrUnauthorized},
		{http.StatusMovedPermanently, ErrUnauthorized},
		{http.StatusFound, ErrUnauthorized},
		{http.StatusTemporaryRedirect, ErrUnauthorized},
		{http.StatusPermanentRedirect, ErrUnauthorized},
		{http.StatusNotModified, ErrUnauthorized},
		{http.StatusNotFound, ErrUnavailable},
		{http.StatusInternalServerError, ErrUnavailable},
		{http.StatusBadGateway, ErrUnavailable},
		{http.StatusServiceUnavailable, ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.code), func(t *testing.T) {
			_, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.code >= 300 && tc.code < 400 {
					w.Header().Set("Location", "/login")
				}
				w.WriteHeader(tc.code)
			})
			_, err := c.Status(context.Background())
			if !errors.Is(err, tc.want) {
				t.Fatalf("HTTP %d: %v, want %v", tc.code, err, tc.want)
			}
		})
	}
	// Other codes are plain errors, none of the classified ones.
	for _, code := range []int{http.StatusBadRequest, http.StatusTeapot, http.StatusNoContent, http.StatusCreated} {
		_, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
		_, err := c.Status(context.Background())
		if err == nil || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrNotFound) {
			t.Fatalf("HTTP %d: %v", code, err)
		}
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	var followed atomic.Int32
	_, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			followed.Add(1)
			reply(w, true, "", map[string]any{"panelVersion": "3.12.0"})
			return
		}
		http.Redirect(w, r, "/base/login", http.StatusFound)
	})
	_, err := c.Status(context.Background())
	if !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "redirected") {
		t.Fatalf("%v", err)
	}
	if followed.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
}

func TestSuccessFalse(t *testing.T) {
	cases := []struct {
		msg  string
		want error
	}{
		{"record not found", ErrNotFound},
		{"Something failed: record not found", ErrNotFound},
		{"client rv-x not found in any inbound", ErrNotFound},
		{"  email already exists  ", nil},
		{"", nil},
	}
	for _, tc := range cases {
		_, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { reply(w, false, tc.msg, nil) })
		err := c.DeleteClient(context.Background(), "rv-x")
		if tc.want != nil {
			if !errors.Is(err, tc.want) {
				t.Fatalf("%q: %v", tc.msg, err)
			}
			continue
		}
		var api *APIError
		if !errors.As(err, &api) || api.Msg != strings.TrimSpace(tc.msg) || errors.Is(err, ErrNotFound) {
			t.Fatalf("%q: %v", tc.msg, err)
		}
		if api.Error() != "3x-ui: "+strings.TrimSpace(tc.msg) {
			t.Fatalf("%q", api.Error())
		}
	}
}

func TestNotJSONAndBadObj(t *testing.T) {
	_, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "<html>login</html>") })
	if _, err := c.Status(context.Background()); err == nil || !strings.Contains(err.Error(), "not a JSON API response") {
		t.Fatalf("%v", err)
	}
	_, c = newFake(t, func(w http.ResponseWriter, r *http.Request) { reply(w, true, "", "a string, not an object") })
	if _, err := c.Status(context.Background()); err == nil || !strings.Contains(err.Error(), "unexpected response") {
		t.Fatalf("%v", err)
	}
	// obj null or absent is no error.
	_, c = newFake(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"success":true,"msg":""}`) })
	if list, err := c.Inbounds(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("%v %v", list, err)
	}
	_, c = newFake(t, func(w http.ResponseWriter, r *http.Request) { reply(w, true, "", nil) })
	if list, err := c.Clients(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("%v %v", list, err)
	}
}

func TestConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	c, err := New("http://"+addr, "secret-token", 2*time.Second, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Status(context.Background())
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), addr) {
		t.Fatalf("error leaks request details: %v", err)
	}
}

func TestTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	c, err := New(srv.URL, "t", 100*time.Millisecond, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
}

func TestTimeoutWhileReadingBody(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"success":true,`)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	c, err := New(srv.URL, "t", 200*time.Millisecond, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
}

func TestContextCancelled(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	c, err := New(srv.URL, "t", 10*time.Second, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Status(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	ctx, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err := c.Status(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

func TestBodyCap(t *testing.T) {
	if maxBody != 64<<20 {
		t.Fatalf("maxBody %d", maxBody)
	}
	// A response that never ends is cut at the cap: the client stops
	// reading and reports a malformed response instead of waiting for the
	// timeout or running out of memory.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"success":true,"msg":"","obj":"`)
		chunk := []byte(strings.Repeat("a", 1<<20))
		for {
			if _, err := w.Write(chunk); err != nil {
				return // the client hung up
			}
		}
	}))
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, "t", 60*time.Second, testOwner())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = c.Status(context.Background())
	if err == nil || errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "not a JSON API response") {
		t.Fatalf("%v after %s", err, time.Since(start))
	}
}

func TestInbounds(t *testing.T) {
	// The shape of /panel/api/inbounds/list in v3.12.0 (abridged).
	const body = `{"success":true,"msg":"","obj":[
	 {"id":3,"up":0,"down":0,"total":0,"remark":"awg","enable":true,"expiryTime":0,"listen":"","port":51820,"protocol":"amneziawg",
	  "settings":{"server":{"privateKey":"cHJpdmF0ZQ==","publicKey":"cHVibGlj","subnetIp":"10.8.1.0","subnetCidr":24,"mtu":1420,
	   "ipv6Enabled":true,"ipv6Subnet":"fd86::/120","jc":4,"jmin":40,"jmax":70,"s1":20,"s2":30,"s3":0,"s4":0,
	   "h1":"1000","h2":"2000","h3":"3000","h4":"4000","i1":"<r 16>","randomTrailers":false,"disableCookies":false,"kernelMode":true},"clients":[]},
	  "tag":"inbound-51820","sniffing":{},"originNodeGuid":"d1417400-aaa5-4d45-9e91-9401e4a404f7"},
	 {"id":4,"enable":false,"remark":"old","listen":"0.0.0.0","port":51821,"protocol":"amneziawg",
	  "settings":"{\"server\":{\"publicKey\":\"b2xk\",\"subnetIp\":\"10.9.0.0\",\"subnetCidr\":16,\"jc\":3,\"headerProtectionKey\":\"k\",\"randomTrailers\":true}}",
	  "tag":"inbound-51821"},
	 {"id":5,"enable":true,"port":443,"protocol":"vless","settings":{"clients":[]},"tag":"vless","nodeId":2}
	]}`
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) })
	list, err := c.Inbounds(context.Background())
	if err != nil || len(list) != 3 {
		t.Fatalf("%v %v", list, err)
	}
	if r := f.last(t); r.Method != http.MethodGet || r.Path != "/base/panel/api/inbounds/list" {
		t.Fatalf("%s %s", r.Method, r.Path)
	}
	in := list[0]
	if in.ID != 3 || !in.Enable || in.Port != 51820 || in.Protocol != "amneziawg" || in.Tag != "inbound-51820" || in.Remark != "awg" {
		t.Fatalf("%+v", in)
	}
	s, err := in.AWG()
	if err != nil {
		t.Fatal(err)
	}
	if s.PublicKey != "cHVibGlj" || s.SubnetIP != "10.8.1.0" || s.SubnetCIDR != 24 || s.MTU != 1420 || !s.IPv6Enabled ||
		s.IPv6Subnet != "fd86::/120" || s.Jc != 4 || s.Jmin != 40 || s.Jmax != 70 || s.S1 != 20 || s.S2 != 30 ||
		s.H1 != "1000" || s.H4 != "4000" || s.I1 != "<r 16>" || s.RandomTrailers || s.HeaderProtectionKey != "" || !s.KernelMode {
		t.Fatalf("%+v", s)
	}
	if in.NodeID != nil || list[2].NodeID == nil || *list[2].NodeID != 2 {
		t.Fatalf("node IDs: %v %v", in.NodeID, list[2].NodeID)
	}
	// Settings given as a JSON string (older builds).
	s2, err := list[1].AWG()
	if err != nil {
		t.Fatal(err)
	}
	if s2.PublicKey != "b2xk" || s2.SubnetIP != "10.9.0.0" || s2.SubnetCIDR != 16 || s2.Jc != 3 || s2.HeaderProtectionKey != "k" || !s2.RandomTrailers {
		t.Fatalf("%+v", s2)
	}
	if list[1].Enable || list[1].Listen != "0.0.0.0" {
		t.Fatalf("%+v", list[1])
	}
	// No server block.
	if _, err := list[2].AWG(); err == nil || !strings.Contains(err.Error(), "no server settings") {
		t.Fatalf("%v", err)
	}
}

func TestClientExtras(t *testing.T) {
	for raw, want := range map[string]bool{
		`{}`:                                false,
		`{"wireguardDevices":null}`:         false,
		`{"wireguardDevices":[]}`:           false,
		`{"wireguardDevices":[ ]}`:          false,
		`{"wireguardDevices":{}}`:           true, // not a list: treated as set
		`{"wireguardDevices":"x"}`:          true,
		`{"wireguardDevices":[{"id":"x"}]}`: true,
		`{"forwardedPorts":""}`:             false,
		`{"forwardedPorts":"80"}`:           true,
		`{"preSharedKey":""}`:               false,
		`{"preSharedKey":"a2V5"}`:           true,
	} {
		var r ClientRecord
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		if got := r.ClientExtras.Any(); got != want {
			t.Errorf("%s: Any() = %v, want %v", raw, got, want)
		}
	}
}

func TestAPITokensAndNodes(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/base/panel/api/setting/apiTokens":
			_, _ = io.WriteString(w, `{"success":true,"obj":[{"id":1,"name":"routevpn-agent","enabled":true,"createdAt":1,"scope":"admin","expiresAt":0},`+
				`{"id":2,"name":"m","enabled":false,"scope":"node-sync"}]}`)
		case "/base/panel/api/nodes/list":
			_, _ = io.WriteString(w, `{"success":true,"obj":[{"id":1,"name":"de-1","address":"de1.example.com","port":2053}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	toks, err := c.APITokens(context.Background())
	if err != nil || len(toks) != 2 || toks[0] != (APIToken{Name: "routevpn-agent", Enabled: true, Scope: "admin"}) ||
		toks[1] != (APIToken{Name: "m", Scope: "node-sync"}) {
		t.Fatalf("%+v %v", toks, err)
	}
	if r := f.last(t); r.Method != http.MethodGet {
		t.Fatal(r.Method)
	}
	nodes, err := c.Nodes(context.Background())
	if err != nil || len(nodes) != 1 || nodes[0].Name != "de-1" || nodes[0].Address != "de1.example.com" {
		t.Fatalf("%+v %v", nodes, err)
	}
}

func TestAWGDecodeErrors(t *testing.T) {
	for name, raw := range map[string]string{
		"absent":             ``,
		"null":               `null`,
		"number":             `42`,
		"bad JSON in string": `"{\"server\":"`,
		"string of array":    `"[1,2]"`,
		"wrong field type":   `{"server":{"subnetCidr":"24"}}`,
		"server null":        `{"server":null}`,
		"empty object":       `{}`,
		"empty string":       `""`,
	} {
		in := Inbound{ID: 9, Settings: json.RawMessage(raw)}
		if s, err := in.AWG(); err == nil || !strings.Contains(err.Error(), "inbound 9") {
			t.Errorf("%s: %+v %v", name, s, err)
		}
	}
}

func TestClientsList(t *testing.T) {
	const body = `{"success":true,"msg":"","obj":[
	 {"id":1,"email":"rv-2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10","subId":"2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10","publicKey":"a2V5","allowedIPs":"10.8.1.2/32,fd86::2/128",
	  "enable":true,"totalGB":0,"expiryTime":0,"limitIp":0,"inboundIds":[3],"traffic":{"up":10,"down":20,"total":0}},
	 {"email":"alice","enable":false,"totalGB":1073741824,"expiryTime":1700000000000,"inboundIds":[3,4]}
	]}`
	_, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) })
	list, err := c.Clients(context.Background())
	if err != nil || len(list) != 2 {
		t.Fatalf("%v %v", list, err)
	}
	a := list[0]
	if a.Email != "rv-2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10" || a.SubID != "2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10" || a.PublicKey != "a2V5" ||
		a.AllowedIPs != "10.8.1.2/32,fd86::2/128" || !a.Enable || a.TotalGB != 0 || len(a.InboundIDs) != 1 || a.InboundIDs[0] != 3 ||
		a.Traffic == nil || a.Traffic.Up != 10 || a.Traffic.Down != 20 {
		t.Fatalf("%+v", a)
	}
	b := list[1]
	if b.Enable || b.TotalGB != 1073741824 || b.ExpiryTime != 1700000000000 || b.Traffic != nil || len(b.InboundIDs) != 2 {
		t.Fatalf("%+v", b)
	}
}

func TestGetClient(t *testing.T) {
	const body = `{"success":true,"msg":"","obj":{"client":{"email":"rv-a","subId":"a","publicKey":"a2V5","allowedIPs":"10.8.1.2/32",
	  "enable":true,"totalGB":0,"expiryTime":0},"inboundIds":[3],"tunnelAllowedIPs":{"3":"10.8.1.2/32,fd86::2/128"}}}`
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) })
	d, err := c.GetClient(context.Background(), "rv-a")
	if err != nil {
		t.Fatal(err)
	}
	if d.Client.Email != "rv-a" || d.Client.PublicKey != "a2V5" || !d.Client.Enable || len(d.InboundIDs) != 1 || d.InboundIDs[0] != 3 ||
		d.TunnelAllowedIPs["3"] != "10.8.1.2/32,fd86::2/128" || len(d.TunnelAllowedIPs) != 1 {
		t.Fatalf("%+v", d)
	}
	if r := f.last(t); r.Method != http.MethodGet || r.Path != "/base/panel/api/clients/get/rv-a" {
		t.Fatalf("%s %s", r.Method, r.Path)
	}
	// The email is one escaped path segment.
	_, _ = c.GetClient(context.Background(), "a/b c?d")
	if r := f.last(t); r.RawPath != "/base/panel/api/clients/get/a%2Fb%20c%3Fd" {
		t.Fatalf("%s", r.RawPath)
	}

	_, c = newFake(t, func(w http.ResponseWriter, r *http.Request) { reply(w, false, "record not found", nil) })
	if _, err := c.GetClient(context.Background(), "rv-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return m
}

// checkSpec checks a client object as sent: every field present, the
// limits at 0 and enable true, even when the caller left them unset.
func checkSpec(t *testing.T, m map[string]any, email string) {
	t.Helper()
	for _, k := range []string{"email", "subId", "publicKey", "allowedIPs", "enable", "totalGB", "expiryTime", "limitIp", "comment"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("field %s missing from %v", k, m)
		}
	}
	if m["email"] != email || m["enable"] != true || m["totalGB"] != float64(0) || m["expiryTime"] != float64(0) || m["limitIp"] != float64(0) {
		t.Fatalf("%v", m)
	}
}

func spec(email string) ClientSpec {
	return ClientSpec{Email: email, SubID: "sub", PublicKey: "a2V5", AllowedIPs: []string{"10.8.1.2/32", "fd86::2/128"}, Enable: true, Comment: "c"}
}

func TestAddUpdateDelete(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { reply(w, true, "ok", nil) })
	ctx := context.Background()
	if err := c.AddClient(ctx, spec("rv-a"), 7); err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if r.Method != http.MethodPost || r.Path != "/base/panel/api/clients/add" || r.CType != "application/json" {
		t.Fatalf("%+v", r)
	}
	m := decode(t, r.Body)
	ids, _ := m["inboundIds"].([]any)
	if len(ids) != 1 || ids[0] != float64(7) {
		t.Fatalf("%v", m)
	}
	client, _ := m["client"].(map[string]any)
	checkSpec(t, client, "rv-a")
	if ips, _ := client["allowedIPs"].([]any); len(ips) != 2 || ips[0] != "10.8.1.2/32" || ips[1] != "fd86::2/128" {
		t.Fatalf("%v", client)
	}

	if err := c.UpdateClient(ctx, spec("rv-b")); err != nil {
		t.Fatal(err)
	}
	r = f.last(t)
	if r.Method != http.MethodPost || r.Path != "/base/panel/api/clients/update/rv-b" || r.CType != "application/json" {
		t.Fatalf("%+v", r)
	}
	checkSpec(t, decode(t, r.Body), "rv-b")

	if err := c.DeleteClient(ctx, "rv-c"); err != nil {
		t.Fatal(err)
	}
	r = f.last(t)
	if r.Method != http.MethodPost || r.Path != "/base/panel/api/clients/del/rv-c" || len(r.Body) != 0 || r.CType != "" {
		t.Fatalf("%+v", r)
	}
}

func TestAddAWGInbound(t *testing.T) {
	// The answer of /panel/api/inbounds/add in v3.12.0 (abridged): the
	// inbound as stored, with the key pair the panel generated.
	const answer = `{"success":true,"msg":"Inbound created","obj":{"id":9,"up":0,"down":0,"total":0,"remark":"routevpn",
	 "enable":true,"expiryTime":0,"listen":"","port":51820,"protocol":"amneziawg","tag":"inbound-51820",
	 "settings":{"server":{"privateKey":"cHJpdmF0ZQ==","publicKey":"cHVibGlj","subnetIp":"10.70.0.0","subnetCidr":24,"mtu":1420,
	  "ipv6Enabled":false,"jc":5,"jmin":44,"jmax":300,"s1":17,"s2":120,"s3":0,"s4":0,"h1":"7","h2":"8","h3":"9","h4":"10",
	  "kernelMode":false},"clients":[]}}}`
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, answer) })
	server := NewAWGServer{SubnetIP: "10.70.0.0", SubnetCIDR: 24, Jc: 5, Jmin: 44, Jmax: 300, S1: 17, S2: 120,
		H1: "7", H2: "8", H3: "9", H4: "10", PrimaryDNS: "1.1.1.1"}
	in, err := c.AddAWGInbound(context.Background(), "routevpn", 51820, server)
	if err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if r.Method != http.MethodPost || r.Path != "/base/panel/api/inbounds/add" || r.CType != "application/json" {
		t.Fatalf("%+v", r)
	}
	// Exactly the fields of the body known to work against the real panel
	// (test/e2e/run.py), plus kernelMode.
	want := `{"enable":true,"remark":"routevpn","listen":"","port":51820,"protocol":"amneziawg","settings":{"server":{` +
		`"subnetIp":"10.70.0.0","subnetCidr":24,"ipv6Enabled":false,"kernelMode":false,"jc":5,"jmin":44,"jmax":300,` +
		`"s1":17,"s2":120,"s3":0,"s4":0,"h1":"7","h2":"8","h3":"9","h4":"10","primaryDns":"1.1.1.1","secondaryDns":"",` +
		`"randomTrailers":false,"disableCookies":false},"clients":[]}}`
	if string(r.Body) != want {
		t.Fatalf("body:\n%s\nwant:\n%s", r.Body, want)
	}
	if in.ID != 9 || in.Port != 51820 || in.Protocol != "amneziawg" || in.Tag != "inbound-51820" || !in.Enable {
		t.Fatalf("%+v", in)
	}
	s, err := in.AWG()
	if err != nil || s.PublicKey != "cHVibGlj" || s.SubnetIP != "10.70.0.0" || s.SubnetCIDR != 24 || s.Jmax != 300 {
		t.Fatalf("%+v %v", s, err)
	}

	// A refusal (a port in use, say) is an APIError with the panel's message.
	_, c = newFake(t, func(w http.ResponseWriter, r *http.Request) { reply(w, false, "Port already exists: 51820", nil) })
	var apiErr *APIError
	if _, err := c.AddAWGInbound(context.Background(), "routevpn", 51820, server); !errors.As(err, &apiErr) ||
		!strings.Contains(apiErr.Msg, "Port already exists") {
		t.Fatalf("%v", err)
	}
}

// The zero values the panel relies on are sent even when not set: an
// omitted enable disables a client; non-zero limits make 3x-ui remove it.
func TestClientSpecAlwaysSendsZeroLimits(t *testing.T) {
	raw, err := json.Marshal(ClientSpec{Email: "rv-x", Enable: true})
	if err != nil {
		t.Fatal(err)
	}
	checkSpec(t, decode(t, raw), "rv-x")
}

func TestBulkCreate(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		reply(w, true, "", map[string]any{"created": 1, "skipped": []map[string]any{{"email": "rv-b", "reason": "email already exists"}}})
	})
	created, skipped, err := c.BulkCreate(context.Background(), []BulkItem{{Spec: spec("rv-a"), InboundID: 3}, {Spec: spec("rv-b"), InboundID: 4}})
	if err != nil || created != 1 || len(skipped) != 1 || skipped[0] != (Skipped{Email: "rv-b", Reason: "email already exists"}) {
		t.Fatalf("%d %v %v", created, skipped, err)
	}
	r := f.last(t)
	if r.Method != http.MethodPost || r.Path != "/base/panel/api/clients/bulkCreate" || r.CType != "application/json" {
		t.Fatalf("%+v", r)
	}
	var body []map[string]any
	if err := json.Unmarshal(r.Body, &body); err != nil || len(body) != 2 {
		t.Fatalf("%s %v", r.Body, err)
	}
	for i, want := range []struct {
		email string
		id    float64
	}{{"rv-a", 3}, {"rv-b", 4}} {
		ids, _ := body[i]["inboundIds"].([]any)
		if len(ids) != 1 || ids[0] != want.id {
			t.Fatalf("%v", body[i])
		}
		client, _ := body[i]["client"].(map[string]any)
		checkSpec(t, client, want.email)
	}
	// An empty batch is an empty array, not null.
	if _, _, err := c.BulkCreate(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if r := f.last(t); string(r.Body) != "[]" {
		t.Fatalf("%s", r.Body)
	}
}

func TestBulkDelete(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		reply(w, true, "", map[string]any{"deleted": 2, "skipped": []any{}})
	})
	deleted, skipped, err := c.BulkDelete(context.Background(), []string{"rv-a", "rv-b"})
	if err != nil || deleted != 2 || len(skipped) != 0 {
		t.Fatalf("%d %v %v", deleted, skipped, err)
	}
	r := f.last(t)
	if r.Method != http.MethodPost || r.Path != "/base/panel/api/clients/bulkDel" || r.CType != "application/json" {
		t.Fatalf("%+v", r)
	}
	m := decode(t, r.Body)
	emails, _ := m["emails"].([]any)
	if len(m) != 2 || len(emails) != 2 || emails[0] != "rv-a" || emails[1] != "rv-b" || m["keepTraffic"] != false {
		t.Fatalf("%v", m)
	}

	_, c = newFake(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	if _, _, err := c.BulkDelete(context.Background(), []string{"rv-a"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v", err)
	}
}

func TestAmneziaWGLogs(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) {
		reply(w, true, "", map[string]any{"running": true, "peers": []map[string]any{
			{"inboundId": 3, "tag": "inbound-51820", "email": "rv-a", "allowedIPs": "10.8.1.2/32", "handshake": 1700000000123,
				"up": 5, "down": 6, "online": true, "endpoint": "198.51.100.1:5000"}}})
	})
	ctx := context.Background()
	logs, err := c.AmneziaWGLogs(ctx, 50, "")
	if err != nil || !logs.Running || len(logs.Peers) != 1 {
		t.Fatalf("%+v %v", logs, err)
	}
	p := logs.Peers[0]
	if p != (AWGPeer{InboundID: 3, Tag: "inbound-51820", Email: "rv-a", AllowedIPs: "10.8.1.2/32", Handshake: 1700000000123, Up: 5, Down: 6, Online: true}) {
		t.Fatalf("%+v", p)
	}
	r := f.last(t)
	if r.Method != http.MethodPost || r.Path != "/base/panel/api/server/amneziawglogs/50" || len(r.Body) != 0 || r.CType != "" {
		t.Fatalf("%+v", r)
	}

	for count, want := range map[int]string{0: "10000", -5: "10000", 1: "1", MaxLogPeers: "10000", MaxLogPeers + 1: "10000", 1 << 40: "10000"} {
		if _, err := c.AmneziaWGLogs(ctx, count, ""); err != nil {
			t.Fatal(err)
		}
		if r := f.last(t); r.Path != "/base/panel/api/server/amneziawglogs/"+want {
			t.Fatalf("count %d: %s", count, r.Path)
		}
	}

	if _, err := c.AmneziaWGLogs(ctx, 10, "inbound-51820"); err != nil {
		t.Fatal(err)
	}
	r = f.last(t)
	form, err := url.ParseQuery(string(r.Body))
	if err != nil || r.CType != "application/x-www-form-urlencoded" || form.Get("filter") != "inbound-51820" || len(form) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestEveryCallSendsToken(t *testing.T) {
	f, c := newFake(t, func(w http.ResponseWriter, r *http.Request) { reply(w, true, "", nil) })
	ctx := context.Background()
	_, _ = c.Status(ctx)
	_, _ = c.Settings(ctx)
	_, _ = c.Inbounds(ctx)
	_, _ = c.Clients(ctx)
	_, _ = c.GetClient(ctx, "rv-a")
	_ = c.AddClient(ctx, spec("rv-a"), 1)
	_ = c.UpdateClient(ctx, spec("rv-a"))
	_ = c.DeleteClient(ctx, "rv-a")
	_, _, _ = c.BulkCreate(ctx, nil)
	_, _, _ = c.BulkDelete(ctx, nil)
	_, _ = c.AmneziaWGLogs(ctx, 1, "x")
	_, _ = c.AddAWGInbound(ctx, "routevpn", 51820, NewAWGServer{})
	if f.count() != 12 {
		t.Fatalf("%d requests", f.count())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.reqs {
		if r.Auth != "Bearer tok-123" || r.Accept != "application/json" {
			t.Fatalf("%s: %+v", r.Path, r)
		}
	}
}

// testOwner trusts sockets of the test's own user (the panel is a test
// server, not root's 3x-ui).
func testOwner() Option { return WithPanelOwner(uint32(os.Getuid())) }
