package engine

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/xui"
)

// fakePanel is an in-memory 3x-ui v3.12.0 with just the endpoints the
// adapter uses. Response shapes follow the real panel (see
// xui_integration_test.go and the xui package).
type fakePanel struct {
	t   *testing.T
	url string
	mu  sync.Mutex

	version    string
	xrayState  string
	xrayError  string
	xrayUptime uint64
	settings   map[string]any
	inbounds   []map[string]any
	tokens     []map[string]any // API tokens (metadata)
	nodes      []map[string]any // nodes this panel manages

	clients map[string]*fakeClient
	order   []string // emails in creation order
	logs    []map[string]any
	events  []string // amneziawglogs events, newest first

	// calls records "METHOD path" for every request.
	calls []string
	// bulkCreates and bulkDels record the size of each bulk request,
	// bulkDelEmails the emails of each bulk delete.
	bulkCreates, bulkDels []int
	bulkDelEmails         [][]string

	// addedInbounds are the bodies of /panel/api/inbounds/add requests,
	// updatedInbounds those of /panel/api/inbounds/update/:id.
	addedInbounds   []map[string]any
	updatedInbounds []map[string]any
	// ignoreInboundUpdates makes inbound updates succeed without changing
	// anything.
	ignoreInboundUpdates bool

	// xrayTemplate replaces defaultXrayTemplate when set.
	xrayTemplate string

	// Faults.
	status map[string]int    // path -> HTTP status to answer with
	failOn map[string]string // path -> success:false message
	// onAdd, when set, may change a client right after a single or bulk
	// add (3x-ui re-allocates addresses outside the subnet, for example).
	onAdd func(c *fakeClient)
	// ignoreUpdates makes updates succeed without changing anything.
	ignoreUpdates bool
	// keepOnBulkDel lists emails a bulk delete reports as deleted but keeps.
	keepOnBulkDel map[string]bool
}

type fakeClient struct {
	Email, SubID, PublicKey, Comment string
	AllowedIPs                       []string
	Tunnel                           []string // what the engine holds
	Enable                           bool
	TotalGB, ExpiryTime              int64
	LimitIP                          int
	InboundIDs                       []int
	Up, Down                         uint64
	// Extras the Agent never sets. An update keeps Devices and PSK (v3.12.0
	// keeps omitted fields) and sets Forwarded from the request.
	Devices        string // raw JSON of wireguardDevices; "" is null
	Forwarded, PSK string
}

func newFakePanel(t *testing.T) (*fakePanel, *xui.Client) {
	t.Helper()
	f := &fakePanel{
		t: t, version: "3.12.0", xrayState: "running", xrayUptime: 1234,
		settings: map[string]any{"webListen": "127.0.0.1", "webPort": 2053, "subEnable": false, "subListen": "",
			"subJsonEnable": false, "subClashEnable": false, "ldapEnable": false, "ldapAutoDelete": false},
		tokens:  []map[string]any{{"id": 1, "name": "routevpn-agent", "enabled": true, "scope": "admin", "expiresAt": 0}},
		nodes:   []map[string]any{},
		clients: map[string]*fakeClient{}, status: map[string]int{}, failOn: map[string]string{}, keepOnBulkDel: map[string]bool{},
	}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	c, err := xui.New(srv.URL, "test-token", 10*time.Second, xui.WithPanelOwner(uint32(os.Getuid())))
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func (f *fakePanel) reply(w http.ResponseWriter, ok bool, msg string, obj any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": ok, "msg": msg, "obj": obj})
}

func (f *fakePanel) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := r.URL.Path
	f.calls = append(f.calls, r.Method+" "+path)
	if r.Header.Get("Authorization") != "Bearer test-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if code := f.status[path]; code != 0 {
		w.WriteHeader(code)
		return
	}
	if msg, ok := f.failOn[path]; ok {
		f.reply(w, false, msg, nil)
		return
	}
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	switch {
	case get && path == "/panel/api/server/status":
		f.reply(w, true, "", map[string]any{"panelVersion": f.version, "uptime": 99,
			"xray":     map[string]any{"state": f.xrayState, "errorMsg": f.xrayError, "version": "26.1.0"},
			"appStats": map[string]any{"threads": 10, "mem": 1, "uptime": f.xrayUptime}})
	case post && path == "/panel/api/setting/all":
		f.reply(w, true, "", f.settings)
	case post && path == "/panel/api/xray/":
		tpl := f.xrayTemplate
		if tpl == "" {
			tpl = defaultXrayTemplate
		}
		doc, _ := json.Marshal(map[string]any{"xraySetting": json.RawMessage(tpl), "inboundTags": []string{}})
		f.reply(w, true, "", string(doc))
	case get && path == "/panel/api/setting/apiTokens":
		f.reply(w, true, "", f.tokens)
	case get && path == "/panel/api/nodes/list":
		f.reply(w, true, "", f.nodes)
	case get && path == "/panel/api/inbounds/list":
		f.reply(w, true, "", f.inbounds)
	case get && strings.HasPrefix(path, "/panel/api/inbounds/get/"):
		if in := f.inboundByID(strings.TrimPrefix(path, "/panel/api/inbounds/get/")); in != nil {
			f.reply(w, true, "", in)
			return
		}
		f.reply(w, false, "record not found", nil)
	case post && strings.HasPrefix(path, "/panel/api/inbounds/update/"):
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.reply(w, false, "bad request", nil)
			return
		}
		f.updatedInbounds = append(f.updatedInbounds, body)
		in := f.inboundByID(strings.TrimPrefix(path, "/panel/api/inbounds/update/"))
		if in == nil {
			f.reply(w, false, "record not found", nil)
			return
		}
		if !f.ignoreInboundUpdates {
			f.updateInbound(in, body)
		}
		f.reply(w, true, "Inbound updated", in)
	case post && path == "/panel/api/inbounds/add":
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.reply(w, false, "bad request", nil)
			return
		}
		f.addedInbounds = append(f.addedInbounds, body)
		var stored map[string]any // a copy: addInbound fills in defaults
		raw, _ := json.Marshal(body)
		_ = json.Unmarshal(raw, &stored)
		in, msg := f.addInbound(stored)
		if msg != "" {
			f.reply(w, false, msg, nil)
			return
		}
		f.reply(w, true, "Inbound created", in)
	case get && path == "/panel/api/clients/list":
		list := []map[string]any{}
		for _, e := range f.order {
			list = append(list, f.listRecord(f.clients[e]))
		}
		f.reply(w, true, "", list)
	case get && strings.HasPrefix(path, "/panel/api/clients/get/"):
		c := f.clients[strings.TrimPrefix(path, "/panel/api/clients/get/")]
		if c == nil {
			f.reply(w, false, "record not found", nil)
			return
		}
		tunnel := map[string]string{}
		for _, id := range c.InboundIDs {
			tunnel[strconv.Itoa(id)] = strings.Join(c.Tunnel, ",")
		}
		f.reply(w, true, "", map[string]any{"client": map[string]any{"email": c.Email, "subId": c.SubID, "publicKey": c.PublicKey,
			"allowedIPs": strings.Join(c.AllowedIPs, ","), "enable": c.Enable, "totalGB": c.TotalGB, "expiryTime": c.ExpiryTime,
			"wireguardDevices": c.devices(), "forwardedPorts": c.Forwarded, "preSharedKey": c.PSK},
			"inboundIds": c.InboundIDs, "tunnelAllowedIPs": tunnel})
	case post && path == "/panel/api/clients/add":
		var body struct {
			Client     xui.ClientSpec `json:"client"`
			InboundIDs []int          `json:"inboundIds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.reply(w, false, "bad request", nil)
			return
		}
		if msg := f.add(body.Client, body.InboundIDs); msg != "" {
			f.reply(w, false, msg, nil)
			return
		}
		f.reply(w, true, "Client added", nil)
	case post && strings.HasPrefix(path, "/panel/api/clients/update/"):
		email := strings.TrimPrefix(path, "/panel/api/clients/update/")
		var sp xui.ClientSpec
		if err := json.NewDecoder(r.Body).Decode(&sp); err != nil {
			f.reply(w, false, "bad request", nil)
			return
		}
		c := f.clients[email]
		if c == nil {
			f.reply(w, false, "record not found", nil)
			return
		}
		if !f.ignoreUpdates {
			c.SubID, c.PublicKey, c.AllowedIPs, c.Tunnel = sp.SubID, sp.PublicKey, sp.AllowedIPs, sp.AllowedIPs
			c.Enable, c.TotalGB, c.ExpiryTime, c.LimitIP, c.Comment = sp.Enable, sp.TotalGB, sp.ExpiryTime, sp.LimitIP, sp.Comment
			c.Forwarded = sp.ForwardedPorts
		}
		f.reply(w, true, "Client updated", nil)
	case post && strings.HasPrefix(path, "/panel/api/clients/del/"):
		email := strings.TrimPrefix(path, "/panel/api/clients/del/")
		if f.clients[email] == nil {
			f.reply(w, false, "record not found", nil)
			return
		}
		f.remove(email)
		f.reply(w, true, "Client deleted", nil)
	case post && path == "/panel/api/clients/bulkCreate":
		var body []struct {
			Client     xui.ClientSpec `json:"client"`
			InboundIDs []int          `json:"inboundIds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.reply(w, false, "bad request", nil)
			return
		}
		f.bulkCreates = append(f.bulkCreates, len(body))
		created, skipped := 0, []map[string]string{}
		for _, it := range body {
			if msg := f.add(it.Client, it.InboundIDs); msg != "" {
				skipped = append(skipped, map[string]string{"email": it.Client.Email, "reason": msg})
				continue
			}
			created++
		}
		f.reply(w, true, "", map[string]any{"created": created, "skipped": skipped})
	case post && path == "/panel/api/clients/bulkDel":
		var body struct {
			Emails      []string `json:"emails"`
			KeepTraffic *bool    `json:"keepTraffic"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.KeepTraffic == nil || *body.KeepTraffic {
			f.reply(w, false, "bad request", nil)
			return
		}
		f.bulkDels = append(f.bulkDels, len(body.Emails))
		f.bulkDelEmails = append(f.bulkDelEmails, body.Emails)
		deleted, skipped := 0, []map[string]string{}
		for _, e := range body.Emails {
			if f.clients[e] == nil {
				skipped = append(skipped, map[string]string{"email": e, "reason": "not found"})
				continue
			}
			if !f.keepOnBulkDel[e] {
				f.remove(e)
			}
			deleted++
		}
		f.reply(w, true, "", map[string]any{"deleted": deleted, "skipped": skipped})
	case post && strings.HasPrefix(path, "/panel/api/server/amneziawglogs/"):
		n, err := strconv.Atoi(strings.TrimPrefix(path, "/panel/api/server/amneziawglogs/"))
		if err != nil || n < 1 || n > xui.MaxLogPeers {
			f.reply(w, false, "bad count", nil)
			return
		}
		_ = r.ParseForm()
		peers := []map[string]any{}
		for _, p := range f.logs {
			if tag := r.PostForm.Get("filter"); tag != "" && p["tag"] != tag {
				continue
			}
			if len(peers) < n {
				peers = append(peers, p)
			}
		}
		events := []string{}
		for _, e := range f.events {
			if len(events) < n {
				events = append(events, e)
			}
		}
		f.reply(w, true, "", map[string]any{"running": true, "peers": peers, "events": events})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakePanel) listRecord(c *fakeClient) map[string]any {
	return map[string]any{"email": c.Email, "subId": c.SubID, "publicKey": c.PublicKey, "allowedIPs": strings.Join(c.AllowedIPs, ","),
		"enable": c.Enable, "totalGB": c.TotalGB, "expiryTime": c.ExpiryTime, "limitIp": c.LimitIP, "inboundIds": c.InboundIDs,
		"wireguardDevices": c.devices(), "forwardedPorts": c.Forwarded, "preSharedKey": c.PSK,
		"traffic": map[string]any{"up": c.Up, "down": c.Down, "total": 0}}
}

func (c *fakeClient) devices() json.RawMessage {
	if c.Devices == "" {
		return json.RawMessage("null")
	}
	return json.RawMessage(c.Devices)
}

func (f *fakePanel) add(sp xui.ClientSpec, inboundIDs []int) string {
	if sp.Email == "" {
		return "email is required"
	}
	if f.clients[sp.Email] != nil {
		return "email already exists: " + sp.Email
	}
	c := &fakeClient{Email: sp.Email, SubID: sp.SubID, PublicKey: sp.PublicKey, Comment: sp.Comment,
		AllowedIPs: append([]string(nil), sp.AllowedIPs...), Tunnel: append([]string(nil), sp.AllowedIPs...),
		Enable: sp.Enable, TotalGB: sp.TotalGB, ExpiryTime: sp.ExpiryTime, LimitIP: sp.LimitIP, Forwarded: sp.ForwardedPorts,
		InboundIDs: append([]int(nil), inboundIDs...)}
	if f.onAdd != nil {
		f.onAdd(c)
	}
	f.clients[c.Email] = c
	f.order = append(f.order, c.Email)
	return ""
}

// addInbound stores an inbound like v3.12.0: a new ID and tag, and for
// AmneziaWG a generated key pair and the defaults of the fields not sent.
func (f *fakePanel) addInbound(body map[string]any) (map[string]any, string) {
	port, _ := body["port"].(float64)
	id := 1
	for _, in := range f.inbounds {
		if in["port"] == int(port) || in["port"] == port {
			return nil, fmt.Sprintf("Port already exists: %v", port)
		}
		if n, _ := in["id"].(int); n >= id {
			id = n + 1
		}
	}
	in := map[string]any{"id": id, "up": 0, "down": 0, "total": 0, "expiryTime": 0, "tag": fmt.Sprintf("inbound-%d", int(port)),
		"sniffing": map[string]any{}}
	for k, v := range body {
		in[k] = v
	}
	in["port"] = int(port)
	if body["protocol"] == "amneziawg" {
		settings, _ := body["settings"].(map[string]any)
		server, _ := settings["server"].(map[string]any)
		defaults := map[string]any{"privateKey": base64.StdEncoding.EncodeToString(testKey(0xffe)), "publicKey": serverKey,
			"mtu": 1420, "externalInterface": "", "ipv6Subnet": "", "ipv6ExternalInterface": "", "kernelMode": false,
			"i1": "", "i2": "", "i3": "", "i4": "", "i5": "", "headerProtectionKey": "", "contentPaddingAddition": "",
			"rekeyAfterTime": "", "rekeyTimeout": "", "rejectAfterTime": "", "keepaliveTimeout": "", "maxHandshakeAttempts": ""}
		for k, v := range defaults {
			if _, ok := server[k]; !ok {
				server[k] = v
			}
		}
	}
	f.inbounds = append(f.inbounds, in)
	return in, ""
}

func (f *fakePanel) remove(email string) {
	delete(f.clients, email)
	for i, e := range f.order {
		if e == email {
			f.order = append(f.order[:i], f.order[i+1:]...)
			break
		}
	}
}

// put stores a client directly (setup the Agent did not do).
func (f *fakePanel) put(c *fakeClient) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.Tunnel == nil {
		c.Tunnel = c.AllowedIPs
	}
	if f.clients[c.Email] == nil {
		f.order = append(f.order, c.Email)
	}
	f.clients[c.Email] = c
}

// putPeer stores the client the Agent would create for p on inbound.
func (f *fakePanel) putPeer(p Peer, inbound int) *fakeClient {
	c := &fakeClient{Email: Email(p.ID), SubID: p.ID, PublicKey: KeyString(p.PublicKey), AllowedIPs: IPStrings(p.AllowedIPs),
		Enable: true, Comment: comment, InboundIDs: []int{inbound}}
	f.put(c)
	return c
}

func (f *fakePanel) client(email string) *fakeClient {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.clients[email]; c != nil {
		cp := *c
		return &cp
	}
	return nil
}

func (f *fakePanel) emails() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.order...)
}

// mutating returns the calls that change state, in order.
func (f *fakePanel) mutating() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if strings.Contains(c, "/clients/add") || strings.Contains(c, "/clients/update/") || strings.Contains(c, "/clients/del/") ||
			strings.Contains(c, "/clients/bulk") {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakePanel) resetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.bulkCreates, f.bulkDels, f.bulkDelEmails = nil, nil, nil, nil
}

func (f *fakePanel) called(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// serverKey is a valid 32-byte base64 server key.
var serverKey = base64.StdEncoding.EncodeToString(testKey(0xfff))

// awgInbound is an AmneziaWG inbound as /panel/api/inbounds/list returns
// it. v6 is "" for an IPv4-only inbound.
func awgInbound(id, port int, v4 string, v6 string) map[string]any {
	ip, cidr, _ := strings.Cut(v4, "/")
	n, _ := strconv.Atoi(cidr)
	server := map[string]any{
		"privateKey": base64.StdEncoding.EncodeToString(testKey(0xffe)), "publicKey": serverKey,
		"subnetIp": ip, "subnetCidr": n, "mtu": 1420, "primaryDns": "1.1.1.1", "secondaryDns": "",
		"externalInterface": "", "ipv6Enabled": v6 != "", "ipv6Subnet": v6, "ipv6ExternalInterface": "",
		"jc": 4, "jmin": 40, "jmax": 70, "s1": 20, "s2": 30, "s3": 0, "s4": 0,
		"h1": "1000", "h2": "2000", "h3": "3000", "h4": "4000", "i1": "", "i2": "", "i3": "", "i4": "", "i5": "",
		"headerProtectionKey": "", "contentPaddingAddition": "", "rekeyAfterTime": "", "rekeyTimeout": "",
		"rejectAfterTime": "", "keepaliveTimeout": "", "maxHandshakeAttempts": "",
		"randomTrailers": false, "disableCookies": false, "kernelMode": false,
	}
	return map[string]any{"id": id, "up": 0, "down": 0, "total": 0, "remark": fmt.Sprintf("awg-%d", port), "enable": true,
		"expiryTime": 0, "listen": "", "port": port, "protocol": "amneziawg", "tag": fmt.Sprintf("inbound-%d", port),
		"settings": map[string]any{"server": server, "clients": []any{}}, "sniffing": map[string]any{}}
}

func (f *fakePanel) inboundByID(id string) map[string]any {
	n, err := strconv.Atoi(id)
	if err != nil {
		return nil
	}
	for _, in := range f.inbounds {
		if v, ok := in["id"].(int); ok && v == n {
			return in
		}
		if v, ok := in["id"].(float64); ok && int(v) == n {
			return in
		}
	}
	return nil
}

// updateInbound stores an update as v3.12.0 does: the stored clients and
// enable flag stay, every other field comes from the body.
func (f *fakePanel) updateInbound(in, body map[string]any) {
	settings, _ := body["settings"].(map[string]any)
	if s, ok := body["settings"].(string); ok {
		_ = json.Unmarshal([]byte(s), &settings)
	}
	clients := in["settings"].(map[string]any)["clients"]
	for k, v := range body {
		if k != "id" && k != "enable" {
			in[k] = v
		}
	}
	settings["clients"] = clients
	in["settings"] = settings
}

func serverOf(in map[string]any) map[string]any {
	return in["settings"].(map[string]any)["server"].(map[string]any)
}

func vlessInbound(id, port int) map[string]any {
	return map[string]any{"id": id, "enable": true, "remark": "vless", "listen": "", "port": port, "protocol": "vless",
		"tag": fmt.Sprintf("inbound-%d", port), "settings": map[string]any{"clients": []any{}, "decryption": "none"}}
}

// defaultXrayTemplate is 3x-ui v3.12.0's default routing and outbounds (the same as v3.10.0's).
const defaultXrayTemplate = `{"routing":{"domainStrategy":"AsIs","rules":[
 {"inboundTag":["api"],"outboundTag":"api","type":"field"},
 {"ip":["geoip:private"],"outboundTag":"blocked","type":"field"},
 {"outboundTag":"blocked","protocol":["bittorrent"],"type":"field"}]},
"outbounds":[
 {"protocol":"freedom","settings":{"finalRules":[{"action":"block","ip":["geoip:private"]},{"action":"allow"}]},"tag":"direct"},
 {"protocol":"blackhole","settings":{},"tag":"blocked"}]}`
