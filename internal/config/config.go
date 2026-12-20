// Package config loads the Agent's configuration: one plain KEY=value file
// (default /etc/routevpn-agent/agent.conf), written by `routevpn-agent
// enroll` or by hand. Docs: docs/configuration.md.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultPath is where the installer writes the configuration.
const DefaultPath = "/etc/routevpn-agent/agent.conf"

// Config is the validated configuration.
type Config struct {
	// CoreAddr is the node gateway, host:port (default port 9443).
	CoreAddr string
	// CoreServerName is the name checked against the gateway's
	// certificate; the host part of CoreAddr by default.
	CoreServerName string
	// CoreCAFile is the RouteVPN root CA bundle. Only it is trusted.
	CoreCAFile string

	// XUIURL is the 3x-ui panel, including its base path, on loopback.
	XUIURL string
	// XUITokenFile holds the 3x-ui API token (admin scope).
	XUITokenFile string
	// XUIServerName is the panel's own name (its domain) when it has one:
	// sent as the Host header (3x-ui's webDomain check) and checked
	// against an https panel's certificate. The connection still goes to
	// XUIURL's loopback address.
	XUIServerName string
	// XUICAFile verifies an https panel's certificate instead of the
	// system's roots (a private CA).
	XUICAFile string
	// Engines maps engine IDs to AmneziaWG inbound ports. Empty means:
	// the only AmneziaWG inbound is the engine "default".
	Engines map[string]int

	StateDir string
	LogLevel string

	HandshakeInterval time.Duration
	UsageInterval     time.Duration
	DriftInterval     time.Duration
	// BatchWindow is how long peer commands are gathered before they are
	// applied together: every client change on a 3x-ui inbound resets the
	// sessions of all its clients, once per change. 0 applies each command
	// at once.
	BatchWindow time.Duration
	XUITimeout  time.Duration

	// EngineBackend is BackendAWG with the direct AmneziaWG engine
	// (docs/architecture.md#amneziawg-engine), empty with 3x-ui (the
	// default, also for ENGINE_BACKEND=xui).
	EngineBackend string
	// AWG is the direct engine's configuration; zero with BackendXUI.
	AWG AWGConfig
}

var serverNamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$`)

// EngineIDPattern is the Core's rule for engine IDs.
var EngineIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

var keys = map[string]bool{
	"CORE_ADDR": true, "CORE_SERVER_NAME": true, "CORE_CA_FILE": true,
	"XUI_URL": true, "XUI_TOKEN_FILE": true, "XUI_SERVER_NAME": true, "XUI_CA_FILE": true, "ENGINES": true,
	"STATE_DIR": true, "LOG_LEVEL": true,
	"HANDSHAKE_INTERVAL": true, "USAGE_INTERVAL": true, "DRIFT_INTERVAL": true, "XUI_TIMEOUT": true, "BATCH_WINDOW": true,
	"ENGINE_BACKEND": true, "AWG_ENGINES": true, "AWG_CONF_DIR": true, "AWG_SOCKET_DIR": true, "AWG_ENGINE_USER": true,
	"AWG_UAPI_GROUP": true, "AWG_BATCH_SIZE": true, "AWG_UAPI_TIMEOUT": true, "AWG_VERSION_FILE": true,
}

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator's configuration file
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	values, err := Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	cfg, err := FromValues(values)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// Parse reads KEY=value lines. Blank lines and lines starting with # are
// ignored; values may be wrapped in double quotes. Unknown or repeated keys
// are errors, so a typo never silently falls back to a default.
func Parse(text string) (map[string]string, error) { return parseKeys(text, keys) }

// parseKeys is Parse with the allowed key set.
func parseKeys(text string, keys map[string]bool) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected KEY=value", n)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) {
			v = v[1 : len(v)-1]
		}
		if !keys[k] {
			return nil, fmt.Errorf("line %d: unknown key %q", n, k)
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("line %d: %s is set twice", n, k)
		}
		out[k] = v
	}
	return out, sc.Err()
}

// FromValues applies defaults and validates. Every problem is reported.
func FromValues(v map[string]string) (*Config, error) {
	var errs []error
	get := func(k, def string) string {
		if s, ok := v[k]; ok && s != "" {
			return s
		}
		return def
	}
	dur := func(k string, def, lo, hi time.Duration) time.Duration {
		s := get(k, "")
		if s == "" {
			return def
		}
		d, err := time.ParseDuration(s)
		if err != nil || d < lo || d > hi {
			errs = append(errs, fmt.Errorf("%s: must be a duration between %s and %s", k, lo, hi))
			return def
		}
		return d
	}
	backend := get("ENGINE_BACKEND", BackendXUI)
	awg := backend == BackendAWG
	if backend != BackendXUI && !awg {
		errs = append(errs, errors.New("ENGINE_BACKEND: must be xui or awg"))
	}
	// With the direct engine peer commands cost no session reset, so they
	// are applied at once unless BATCH_WINDOW says otherwise.
	batchDefault := time.Second
	// Each drift check reads every 3x-ui client over the panel API; on the
	// direct engine it is a local UAPI read, and on a revision sync node it
	// is what removes a key no peer names (ADR-0048 decision 2) between
	// the 15-minute local reconciles.
	driftDefault := 5 * time.Minute
	if awg {
		batchDefault = 0
		driftDefault = time.Minute
	}
	c := &Config{
		CoreAddr:          get("CORE_ADDR", ""),
		CoreServerName:    get("CORE_SERVER_NAME", ""),
		CoreCAFile:        get("CORE_CA_FILE", "/etc/routevpn-agent/core-ca.pem"),
		XUIURL:            get("XUI_URL", ""),
		XUITokenFile:      get("XUI_TOKEN_FILE", "/etc/routevpn-agent/xui-token"),
		XUIServerName:     get("XUI_SERVER_NAME", ""),
		XUICAFile:         get("XUI_CA_FILE", ""),
		StateDir:          get("STATE_DIR", "/var/lib/routevpn-agent"),
		LogLevel:          get("LOG_LEVEL", "info"),
		HandshakeInterval: dur("HANDSHAKE_INTERVAL", 15*time.Second, 5*time.Second, 10*time.Minute),
		UsageInterval:     dur("USAGE_INTERVAL", 60*time.Second, 10*time.Second, time.Hour),
		DriftInterval:     dur("DRIFT_INTERVAL", driftDefault, 30*time.Second, 24*time.Hour),
		// The Core waits 20 s for a command's result.
		BatchWindow: dur("BATCH_WINDOW", batchDefault, 0, 5*time.Second),
		XUITimeout:  dur("XUI_TIMEOUT", 10*time.Second, time.Second, 2*time.Minute),
	}

	if c.CoreAddr == "" {
		errs = append(errs, errors.New("CORE_ADDR: required (the node gateway, host:port)"))
	} else {
		host, port, err := net.SplitHostPort(c.CoreAddr)
		if err != nil {
			// A bare host gets the default gateway port.
			host, port = c.CoreAddr, "9443"
			if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
				host = host[1 : len(host)-1] // "[2001:db8::1]"
			}
			c.CoreAddr = net.JoinHostPort(host, port)
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 || host == "" {
			errs = append(errs, errors.New("CORE_ADDR: must be host:port"))
		}
		if c.CoreServerName == "" {
			c.CoreServerName = host
		}
	}

	if awg {
		c.EngineBackend = BackendAWG
		// None of the 3x-ui keys means anything to the direct engine: a
		// mixed file is a mistake, never silently half-applied.
		for _, k := range sortedKeys(v) {
			if strings.HasPrefix(k, "XUI_") || k == "ENGINES" {
				errs = append(errs, fmt.Errorf("%s: not used with ENGINE_BACKEND=awg; remove it", k))
			}
		}
		c.XUITokenFile = ""
		c.AWG, errs = awgFromValues(get, errs)
		c.AWG.UAPITimeout = dur("AWG_UAPI_TIMEOUT", 30*time.Second, time.Second, 2*time.Minute)
	} else {
		for _, k := range sortedKeys(v) {
			if strings.HasPrefix(k, "AWG_") {
				errs = append(errs, fmt.Errorf("%s: only with ENGINE_BACKEND=awg", k))
			}
		}
		if c.XUIURL == "" {
			errs = append(errs, errors.New("XUI_URL: required (the 3x-ui panel URL including its base path, on 127.0.0.1)"))
		} else if err := CheckPanelURL(c.XUIURL); err != nil {
			errs = append(errs, fmt.Errorf("XUI_URL: %w", err))
		}
	}

	if awg {
		c.XUIServerName, c.XUICAFile = "", ""
	}
	if c.XUIServerName != "" && !serverNamePattern.MatchString(c.XUIServerName) {
		errs = append(errs, errors.New("XUI_SERVER_NAME: must be a host name or an IP address"))
	}
	if c.XUICAFile != "" && !strings.HasPrefix(c.XUIURL, "https://") {
		errs = append(errs, errors.New("XUI_CA_FILE: only for an https:// XUI_URL"))
	}
	if s := get("ENGINES", ""); s != "" && !awg {
		m, err := ParseEngines(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("ENGINES: %w", err))
		}
		c.Engines = m
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, errors.New("LOG_LEVEL: must be debug, info, warn or error"))
	}
	if !strings.HasPrefix(c.StateDir, "/") {
		errs = append(errs, errors.New("STATE_DIR: must be an absolute path"))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

// CheckPanelURL accepts only http(s) URLs to a loopback address: the panel
// and its API must never be reachable from outside the node (ADR-0006).
func CheckPanelURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be an http:// or https:// URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must not contain credentials, a query or a fragment")
	}
	host := u.Hostname()
	if host == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return errors.New("must point at a loopback address (127.0.0.1 or ::1): the panel must not be reachable from the network")
	}
	return nil
}

// ParseEngines reads "default=51820,alt=51821".
func ParseEngines(s string) (map[string]int, error) {
	m := map[string]int{}
	ports := map[int]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, p, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("%q: expected engine=port", part)
		}
		id = strings.TrimSpace(id)
		if !EngineIDPattern.MatchString(id) {
			return nil, fmt.Errorf("%q: engine IDs are 1-32 of a-z, 0-9, _ and -, starting with a letter or digit", id)
		}
		port, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%q: the port must be 1-65535", part)
		}
		if _, dup := m[id]; dup {
			return nil, fmt.Errorf("engine %q is listed twice", id)
		}
		if other, dup := ports[port]; dup {
			return nil, fmt.Errorf("port %d is listed for %q and %q", port, other, id)
		}
		m[id], ports[port] = port, id
	}
	if len(m) == 0 {
		return nil, errors.New("no engines listed")
	}
	if len(m) > 16 {
		return nil, errors.New("at most 16 engines")
	}
	return m, nil
}

// FormatEngines is the inverse of ParseEngines, in a stable order.
func FormatEngines(m map[string]int) string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("%s=%d", id, m[id])
	}
	return strings.Join(parts, ",")
}

// ReadSecretFile reads a token file and refuses one other users can read.
func ReadSecretFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: readable by other users (mode %o); run: chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // a secret file named by the configuration
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return "", fmt.Errorf("%s: empty", path)
	}
	return s, nil
}
