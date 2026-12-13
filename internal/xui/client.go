// Package xui is a client for the parts of the 3x-ui v3.12.0 panel API the
// Agent uses. The panel is on loopback; every request carries an admin
// Bearer token. Behaviour of the panel this code relies on was observed
// against the real v3.12.0 (docs/3x-ui.md).
package xui

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SupportedVersion is the only panel version the Agent manages.
const SupportedVersion = "3.12.0"

// Errors the adapter tells apart.
var (
	// ErrUnavailable: the panel did not answer (down, restarting).
	ErrUnavailable = errors.New("3x-ui unavailable")
	// ErrUnauthorized: the token was refused (wrong, deleted, or not admin scope).
	ErrUnauthorized = errors.New("3x-ui refused the API token")
	// ErrNotFound: the panel reports "record not found".
	ErrNotFound = errors.New("3x-ui: not found")
)

// APIError is a request the panel answered with success:false.
type APIError struct{ Msg string }

func (e *APIError) Error() string { return "3x-ui: " + e.Msg }

// Client talks to one panel.
type Client struct {
	base  string // scheme://host:port/basepath (no trailing slash)
	token string
	hc    *http.Client

	ownerUID   uint32 // who must own the panel's socket (root)
	procNet    string
	serverName string
	roots      *x509.CertPool
}

// New returns a client for the panel at baseURL (including its base path).
// Every new connection is checked to lead to a socket of the panel's user
// before the token is sent (see WithPanelOwner).
func New(baseURL, token string, timeout time.Duration, opts ...Option) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	c := &Client{base: strings.TrimRight(u.String(), "/"), token: token, procNet: "/proc/net"}
	for _, o := range opts {
		o(c)
	}
	c.hc = &http.Client{
		Timeout: timeout,
		// The panel is local; never use a proxy, never follow
		// redirects (a redirect means a login page, not the API).
		Transport: &http.Transport{Proxy: nil, DialContext: c.dialChecked, MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: c.serverName, RootCAs: c.roots}},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
}

type envelope struct {
	Success bool            `json:"success"`
	Msg     string          `json:"msg"`
	Obj     json.RawMessage `json:"obj"`
}

// maxBody bounds a response: 20 000 clients' records fit easily.
const maxBody = 64 << 20

func (c *Client) do(ctx context.Context, method, path string, body any, form url.Values, out any) error {
	var rd io.Reader
	ctype := ""
	switch {
	case body != nil:
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd, ctype = bytes.NewReader(raw), "application/json"
	case form != nil:
		rd, ctype = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if c.serverName != "" {
		req.Host = c.serverName
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ue *url.Error
		if errors.Is(err, ErrUntrustedPanel) && errors.As(err, &ue) {
			return ue.Err // says who holds the port; nothing was sent
		}
		// Never wrap err: a url.Error repeats the URL, which is harmless,
		// but keep the message short and free of request details.
		return fmt.Errorf("%w: %s %s", ErrUnavailable, method, path)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("%w: reading %s: %w", ErrUnavailable, path, err)
	}
	switch {
	case resp.StatusCode == http.StatusForbidden && len(bytes.TrimSpace(raw)) == 0:
		// 3x-ui's domain check answers an empty 403 to a wrong Host.
		return fmt.Errorf("%w (HTTP 403 on %s: if the panel has a domain set, put it in XUI_SERVER_NAME)", ErrUnauthorized, path)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w (HTTP %d on %s)", ErrUnauthorized, resp.StatusCode, path)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return fmt.Errorf("%w (redirected on %s: wrong base path?)", ErrUnauthorized, path)
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w: HTTP 404 on %s (wrong XUI_URL base path?)", ErrUnavailable, path)
	case resp.StatusCode >= 500:
		return fmt.Errorf("%w: HTTP %d on %s", ErrUnavailable, resp.StatusCode, path)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("3x-ui: HTTP %d on %s", resp.StatusCode, path)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("3x-ui: %s: not a JSON API response", path)
	}
	if !env.Success {
		if strings.Contains(env.Msg, "record not found") || strings.Contains(env.Msg, "not found in any inbound") {
			return ErrNotFound
		}
		return &APIError{Msg: strings.TrimSpace(env.Msg)}
	}
	if out != nil && len(env.Obj) > 0 && string(env.Obj) != "null" {
		if err := json.Unmarshal(env.Obj, out); err != nil {
			return fmt.Errorf("3x-ui: %s: unexpected response: %w", path, err)
		}
	}
	return nil
}

// Status is the part of /panel/api/server/status the Agent reads.
type Status struct {
	PanelVersion string `json:"panelVersion"`
	Uptime       uint64 `json:"uptime"` // host uptime, seconds
	Xray         struct {
		State    string `json:"state"`
		ErrorMsg string `json:"errorMsg"`
		Version  string `json:"version"`
	} `json:"xray"`
	AppStats struct {
		// Uptime is the Xray process's uptime in seconds (0 when it is not
		// running). Xray restarts with the panel service and to apply
		// client and inbound changes.
		Uptime uint64 `json:"uptime"`
	} `json:"appStats"`
}

// Status returns the panel's status.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	var s Status
	return &s, c.do(ctx, http.MethodGet, "/panel/api/server/status", nil, nil, &s)
}

// Settings is the part of the panel settings that decides whether the
// panel is safe to manage.
type Settings struct {
	WebListen      string `json:"webListen"`
	SubEnable      bool   `json:"subEnable"`
	SubListen      string `json:"subListen"`
	SubJSONEnable  bool   `json:"subJsonEnable"`
	SubClashEnable bool   `json:"subClashEnable"`
	LDAPEnable     bool   `json:"ldapEnable"`
	LDAPAutoDelete bool   `json:"ldapAutoDelete"`
}

// Settings returns the panel settings.
func (c *Client) Settings(ctx context.Context) (*Settings, error) {
	var s Settings
	return &s, c.do(ctx, http.MethodPost, "/panel/api/setting/all", nil, nil, &s)
}

// XrayTemplate returns the panel's Xray configuration template (the
// routing and outbounds every generated configuration starts from).
func (c *Client) XrayTemplate(ctx context.Context) (json.RawMessage, error) {
	var obj string // the panel returns it as a JSON document in a string
	if err := c.do(ctx, http.MethodPost, "/panel/api/xray/", nil, nil, &obj); err != nil {
		return nil, err
	}
	var doc struct {
		XraySetting json.RawMessage `json:"xraySetting"`
	}
	if err := json.Unmarshal([]byte(obj), &doc); err != nil || len(doc.XraySetting) == 0 {
		return nil, fmt.Errorf("%w: unexpected Xray template from 3x-ui", ErrUnavailable)
	}
	return doc.XraySetting, nil
}

// IsLoopbackHost tells whether a listen address is loopback only (an empty
// address means all interfaces).
func IsLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// Secure binds the panel to 127.0.0.1 and turns a subscription server that
// listens beyond loopback off, changing no other setting (the others are
// sent back exactly as read). It returns what it changed; 3x-ui applies
// the change when it restarts.
func (c *Client) Secure(ctx context.Context) ([]string, error) {
	var all map[string]json.RawMessage
	if err := c.do(ctx, http.MethodPost, "/panel/api/setting/all", nil, nil, &all); err != nil {
		return nil, err
	}
	var cur Settings
	raw, err := json.Marshal(all)
	if err == nil {
		err = json.Unmarshal(raw, &cur)
	}
	if err != nil || all["webListen"] == nil || all["subEnable"] == nil {
		return nil, fmt.Errorf("%w: unexpected settings from 3x-ui", ErrUnavailable)
	}
	var changed []string
	if !IsLoopbackHost(cur.WebListen) {
		all["webListen"] = json.RawMessage(`"127.0.0.1"`)
		changed = append(changed, "the panel now listens on 127.0.0.1 only")
	}
	if cur.SubEnable && !IsLoopbackHost(cur.SubListen) {
		all["subEnable"] = json.RawMessage(`false`)
		changed = append(changed, "the subscription server is off")
	}
	if len(changed) == 0 {
		return nil, nil
	}
	return changed, c.do(ctx, http.MethodPost, "/panel/api/setting/update", all, nil, nil)
}

// Inbound is one inbound as listed by the panel.
type Inbound struct {
	ID       int             `json:"id"`
	Enable   bool            `json:"enable"`
	Remark   string          `json:"remark"`
	Listen   string          `json:"listen"`
	Port     int             `json:"port"`
	Protocol string          `json:"protocol"`
	Tag      string          `json:"tag"`
	Settings json.RawMessage `json:"settings"`
	// NodeID is set for an inbound that runs on another 3x-ui this panel
	// manages as a node (3x-ui's multi-node mode); nil for this panel's own.
	NodeID *int `json:"nodeId"`
}

// AWGSettings is an AmneziaWG inbound's settings (server block only).
type AWGSettings struct {
	Server *AWGServer `json:"server"`
}

// AWGServer is the interface-level configuration of an AmneziaWG inbound.
// The private key is deliberately not decoded.
type AWGServer struct {
	PublicKey  string `json:"publicKey"`
	SubnetIP   string `json:"subnetIp"`
	SubnetCIDR int    `json:"subnetCidr"`
	MTU        int    `json:"mtu"`

	ExternalInterface string `json:"externalInterface"`
	// KernelMode runs the inbound on the AmneziaWG kernel module instead of
	// the panel's embedded userspace device; its traffic then no longer
	// passes through Xray.
	KernelMode            bool   `json:"kernelMode"`
	IPv6Enabled           bool   `json:"ipv6Enabled"`
	IPv6Subnet            string `json:"ipv6Subnet"`
	IPv6ExternalInterface string `json:"ipv6ExternalInterface"`

	Jc   int64  `json:"jc"`
	Jmin int64  `json:"jmin"`
	Jmax int64  `json:"jmax"`
	S1   int64  `json:"s1"`
	S2   int64  `json:"s2"`
	S3   int64  `json:"s3"`
	S4   int64  `json:"s4"`
	H1   string `json:"h1"`
	H2   string `json:"h2"`
	H3   string `json:"h3"`
	H4   string `json:"h4"`
	I1   string `json:"i1"`
	I2   string `json:"i2"`
	I3   string `json:"i3"`
	I4   string `json:"i4"`
	I5   string `json:"i5"`

	// The AmneziaWG "3.1" fields. They must be blank or false: their
	// support in the official clients is not verified (ADR-0006).
	HeaderProtectionKey    string `json:"headerProtectionKey"`
	ContentPaddingAddition string `json:"contentPaddingAddition"`
	RekeyAfterTime         string `json:"rekeyAfterTime"`
	RekeyTimeout           string `json:"rekeyTimeout"`
	RejectAfterTime        string `json:"rejectAfterTime"`
	KeepaliveTimeout       string `json:"keepaliveTimeout"`
	MaxHandshakeAttempts   string `json:"maxHandshakeAttempts"`
	RandomTrailers         bool   `json:"randomTrailers"`
	DisableCookies         bool   `json:"disableCookies"`
}

// AWG decodes an AmneziaWG inbound's settings. The panel sends them as an
// object; older builds sent a JSON string, which is accepted too.
func (in *Inbound) AWG() (*AWGServer, error) {
	raw := in.Settings
	var s string
	if json.Unmarshal(raw, &s) == nil {
		raw = json.RawMessage(s)
	}
	var st AWGSettings
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("inbound %d: settings: %w", in.ID, err)
	}
	if st.Server == nil {
		return nil, fmt.Errorf("inbound %d: no server settings", in.ID)
	}
	return st.Server, nil
}

// NewAWGServer is the server block of an AmneziaWG inbound to create. The
// panel generates the key pair. Fields that are not here keep the panel's
// defaults; the AmneziaWG 3.1 options are sent blank or false (ADR-0006)
// and the I1..I5 signature packets are left out.
type NewAWGServer struct {
	SubnetIP    string `json:"subnetIp"`
	SubnetCIDR  int    `json:"subnetCidr"`
	IPv6Enabled bool   `json:"ipv6Enabled"`
	KernelMode  bool   `json:"kernelMode"`

	Jc   int64  `json:"jc"`
	Jmin int64  `json:"jmin"`
	Jmax int64  `json:"jmax"`
	S1   int64  `json:"s1"`
	S2   int64  `json:"s2"`
	S3   int64  `json:"s3"`
	S4   int64  `json:"s4"`
	H1   string `json:"h1"`
	H2   string `json:"h2"`
	H3   string `json:"h3"`
	H4   string `json:"h4"`

	PrimaryDNS     string `json:"primaryDns"`
	SecondaryDNS   string `json:"secondaryDns"`
	RandomTrailers bool   `json:"randomTrailers"`
	DisableCookies bool   `json:"disableCookies"`
}

// newInbound is the body of /panel/api/inbounds/add for an AmneziaWG
// inbound, in the shape the real v3.12.0 accepts (test/e2e/run.py).
type newInbound struct {
	Enable   bool   `json:"enable"`
	Remark   string `json:"remark"`
	Listen   string `json:"listen"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Settings struct {
		Server  NewAWGServer      `json:"server"`
		Clients []json.RawMessage `json:"clients"`
	} `json:"settings"`
}

// AddAWGInbound creates an enabled AmneziaWG inbound on all interfaces
// with no clients, and returns it as the panel stored it (with the
// server's public key).
func (c *Client) AddAWGInbound(ctx context.Context, remark string, port int, server NewAWGServer) (*Inbound, error) {
	body := newInbound{Enable: true, Remark: remark, Port: port, Protocol: "amneziawg"}
	body.Settings.Server = server
	body.Settings.Clients = []json.RawMessage{} // [], not null
	var out Inbound
	if err := c.do(ctx, http.MethodPost, "/panel/api/inbounds/add", body, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// APIToken is an API token's metadata (the panel never returns the value).
type APIToken struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Scope   string `json:"scope"`
}

// APITokens lists the panel's API tokens.
func (c *Client) APITokens(ctx context.Context) ([]APIToken, error) {
	var out []APIToken
	return out, c.do(ctx, http.MethodGet, "/panel/api/setting/apiTokens", nil, nil, &out)
}

// Node is another 3x-ui this panel manages (3x-ui's multi-node mode).
type Node struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// Nodes lists the nodes this panel manages.
func (c *Client) Nodes(ctx context.Context) ([]Node, error) {
	var out []Node
	return out, c.do(ctx, http.MethodGet, "/panel/api/nodes/list", nil, nil, &out)
}

// Inbounds lists every inbound.
func (c *Client) Inbounds(ctx context.Context) ([]Inbound, error) {
	var out []Inbound
	return out, c.do(ctx, http.MethodGet, "/panel/api/inbounds/list", nil, nil, &out)
}

// InboundRaw returns one inbound exactly as the panel sends it, so that an
// update can send every field back unchanged.
func (c *Client) InboundRaw(ctx context.Context, id int) (json.RawMessage, error) {
	var out json.RawMessage
	return out, c.do(ctx, http.MethodGet, "/panel/api/inbounds/get/"+strconv.Itoa(id), nil, nil, &out)
}

// UpdateInboundRaw saves an inbound (/panel/api/inbounds/update/:id). The
// body is a whole inbound as InboundRaw returned it, changed where needed:
// v3.12.0 keeps the stored clients and enable flag whatever the body says,
// and takes every other inbound field from the body.
func (c *Client) UpdateInboundRaw(ctx context.Context, id int, body json.RawMessage) error {
	return c.do(ctx, http.MethodPost, "/panel/api/inbounds/update/"+strconv.Itoa(id), body, nil, nil)
}

// Traffic is a client's persistent traffic record (bytes). Up is what the
// client sent, Down what it received.
type Traffic struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

// ClientRecord is one client as listed.
type ClientRecord struct {
	Email      string   `json:"email"`
	SubID      string   `json:"subId"`
	PublicKey  string   `json:"publicKey"`
	AllowedIPs string   `json:"allowedIPs"`
	Enable     bool     `json:"enable"`
	TotalGB    int64    `json:"totalGB"`
	ExpiryTime int64    `json:"expiryTime"`
	InboundIDs []int    `json:"inboundIds"`
	Traffic    *Traffic `json:"traffic"`
	ClientExtras
}

// ClientExtras are client fields the Agent never sets. Any of them on a
// managed client was added by hand: extra WireGuard devices (more keys with
// access), forwarded ports, or a preshared key the device does not have.
type ClientExtras struct {
	WireguardDevices json.RawMessage `json:"wireguardDevices"`
	ForwardedPorts   string          `json:"forwardedPorts"`
	PreSharedKey     string          `json:"preSharedKey"`
}

// Any reports whether any extra is set. A device list that is not an
// empty JSON array or null counts as set.
func (e ClientExtras) Any() bool {
	if len(e.WireguardDevices) > 0 {
		var devices []json.RawMessage
		if json.Unmarshal(e.WireguardDevices, &devices) != nil || len(devices) > 0 {
			return true
		}
	}
	return e.ForwardedPorts != "" || e.PreSharedKey != ""
}

// Clients lists every client of the panel.
func (c *Client) Clients(ctx context.Context) ([]ClientRecord, error) {
	var out []ClientRecord
	return out, c.do(ctx, http.MethodGet, "/panel/api/clients/list", nil, nil, &out)
}

// ClientDetail is one client read back by email.
type ClientDetail struct {
	Client struct {
		Email      string `json:"email"`
		SubID      string `json:"subId"`
		PublicKey  string `json:"publicKey"`
		AllowedIPs string `json:"allowedIPs"`
		Enable     bool   `json:"enable"`
		TotalGB    int64  `json:"totalGB"`
		ExpiryTime int64  `json:"expiryTime"`
		ClientExtras
	} `json:"client"`
	InboundIDs []int `json:"inboundIds"`
	// TunnelAllowedIPs is what the engine actually holds, per inbound ID
	// (comma-separated, in order).
	TunnelAllowedIPs map[string]string `json:"tunnelAllowedIPs"`
}

// GetClient reads a client back; ErrNotFound when there is none.
func (c *Client) GetClient(ctx context.Context, email string) (*ClientDetail, error) {
	var d ClientDetail
	return &d, c.do(ctx, http.MethodGet, "/panel/api/clients/get/"+url.PathEscape(email), nil, nil, &d)
}

// ClientSpec is a full client definition. Every field the Agent relies on
// is always sent, with its value even when it is zero: enable, the limits
// at 0 (3x-ui removes or disables a client that reaches them), and the
// public key (without one, 3x-ui generates a private key). An update keeps
// any field that is omitted and clears one sent empty or zero (v3.12.0).
type ClientSpec struct {
	Email      string   `json:"email"`
	SubID      string   `json:"subId"`
	PublicKey  string   `json:"publicKey"`
	AllowedIPs []string `json:"allowedIPs"`
	Enable     bool     `json:"enable"`
	TotalGB    int64    `json:"totalGB"`
	ExpiryTime int64    `json:"expiryTime"`
	LimitIP    int      `json:"limitIp"`
	Comment    string   `json:"comment"`
	// ForwardedPorts is always sent empty: since v3.12.0 an update keeps an
	// omitted field, and "" withdraws any forwards.
	ForwardedPorts string `json:"forwardedPorts"`
}

type addBody struct {
	Client     ClientSpec `json:"client"`
	InboundIDs []int      `json:"inboundIds"`
}

// AddClient creates a client on one inbound.
func (c *Client) AddClient(ctx context.Context, spec ClientSpec, inboundID int) error {
	return c.do(ctx, http.MethodPost, "/panel/api/clients/add", addBody{Client: spec, InboundIDs: []int{inboundID}}, nil, nil)
}

// UpdateClient replaces a client.
func (c *Client) UpdateClient(ctx context.Context, spec ClientSpec) error {
	return c.do(ctx, http.MethodPost, "/panel/api/clients/update/"+url.PathEscape(spec.Email), spec, nil, nil)
}

// DeleteClient removes a client from every inbound; ErrNotFound when there
// was none.
func (c *Client) DeleteClient(ctx context.Context, email string) error {
	return c.do(ctx, http.MethodPost, "/panel/api/clients/del/"+url.PathEscape(email), nil, nil, nil)
}

// Skipped is an item a bulk call did not process.
type Skipped struct {
	Email  string `json:"email"`
	Reason string `json:"reason"`
}

// BulkCreate creates several clients. Note: unlike AddClient, the panel
// does not check addresses against the inbound's subnets here, so callers
// must (docs/3x-ui.md).
func (c *Client) BulkCreate(ctx context.Context, items []BulkItem) (created int, skipped []Skipped, err error) {
	body := make([]addBody, len(items))
	for i, it := range items {
		body[i] = addBody{Client: it.Spec, InboundIDs: []int{it.InboundID}}
	}
	var out struct {
		Created int       `json:"created"`
		Skipped []Skipped `json:"skipped"`
	}
	err = c.do(ctx, http.MethodPost, "/panel/api/clients/bulkCreate", body, nil, &out)
	return out.Created, out.Skipped, err
}

// BulkItem is one client for BulkCreate.
type BulkItem struct {
	Spec      ClientSpec
	InboundID int
}

// BulkDelete removes several clients.
func (c *Client) BulkDelete(ctx context.Context, emails []string) (deleted int, skipped []Skipped, err error) {
	var out struct {
		Deleted int       `json:"deleted"`
		Skipped []Skipped `json:"skipped"`
	}
	err = c.do(ctx, http.MethodPost, "/panel/api/clients/bulkDel", map[string]any{"emails": emails, "keepTraffic": false}, nil, &out)
	return out.Deleted, out.Skipped, err
}

// AWGPeer is a live AmneziaWG peer as the running engine reports it.
type AWGPeer struct {
	InboundID  int    `json:"inboundId"`
	Tag        string `json:"tag"`
	Email      string `json:"email"`
	AllowedIPs string `json:"allowedIPs"`
	Handshake  int64  `json:"handshake"` // unix ms; 0 = never
	Up         uint64 `json:"up"`        // live device counters, reset on peer changes
	Down       uint64 `json:"down"`
	Online     bool   `json:"online"`
}

// AWGLogs is the live engine state.
type AWGLogs struct {
	Running bool      `json:"running"`
	Peers   []AWGPeer `json:"peers"`
	// Events are the panel's own log lines about AmneziaWG, newest first
	// ("2026/12/06 15:25:10 WARNING - amneziawgnet: ...").
	Events []string `json:"events"`
}

// MaxLogPeers is the most peers one amneziawglogs call returns.
const MaxLogPeers = 10000

// AmneziaWGLogs returns live peers and AmneziaWG log lines (at most count
// of each, 1..MaxLogPeers), optionally only those of one inbound tag.
func (c *Client) AmneziaWGLogs(ctx context.Context, count int, tag string) (*AWGLogs, error) {
	if count < 1 || count > MaxLogPeers {
		count = MaxLogPeers
	}
	var form url.Values
	if tag != "" {
		form = url.Values{"filter": {tag}}
	}
	var out AWGLogs
	return &out, c.do(ctx, http.MethodPost, "/panel/api/server/amneziawglogs/"+strconv.Itoa(count), nil, form, &out)
}
