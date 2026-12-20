package config

// The direct AmneziaWG engine (ENGINE_BACKEND=awg): the AWG_* keys of
// agent.conf and the per-engine files AWG_CONF_DIR/<interface>.conf that
// install.sh writes (root:root 0644). Docs: docs/configuration.md.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Engine backends.
const (
	BackendXUI = "xui"
	BackendAWG = "awg"
)

// Defaults and limits of the awg keys.
const (
	DefaultAWGConfDir    = "/etc/routevpn-agent/awg"
	DefaultAWGSocketDir  = "/run/amneziawg"
	DefaultAWGEngineUser = "routevpn-awg"
	DefaultAWGUAPIGroup  = "routevpn-uapi"
	DefaultAWGBatchSize  = 256
	MaxAWGBatchSize      = 1000
	DefaultAWGMTU        = 1420
	MinAWGMTU            = 1280
	MaxAWGMTU            = 1420
	// MaxAWGEngines is the most engine interfaces (rvawg0..rvawg15).
	MaxAWGEngines = 16

	// DefaultAWGVersionFile is the file install.sh writes beside the
	// engine binary ($AWG_BIN.version): "<tag> <commit>\n".
	DefaultAWGVersionFile = "/usr/local/libexec/routevpn/amneziawg-go.version"
)

// AWGFleetIPv4 is the phase 1 fleet range: the node's network baseline
// (routevpn-netbase, deploy/) forwards customer traffic only from and to
// it, so every engine's IPv4 subnet must lie inside it.
var AWGFleetIPv4 = netip.MustParsePrefix("10.200.0.0/16")

// AWGInterfacePattern is the engine interface name rule; the number must
// also be 0..15 without a leading zero.
var AWGInterfacePattern = regexp.MustCompile(`^rvawg[0-9]{1,2}$`)

// AWGConfig is the direct engine's configuration.
type AWGConfig struct {
	// Engines in AWG_ENGINES order. LoadAWGEngines fills the fields read
	// from the per-engine files.
	Engines    []AWGEngine
	ConfDir    string
	SocketDir  string
	EngineUser string
	UAPIGroup  string
	BatchSize  int
	// VersionFile names the pinned engine release (install.sh's
	// "<tag> <commit>" line); the heartbeat reports its tag.
	VersionFile string
	// UAPITimeout bounds one engine (UAPI) operation.
	UAPITimeout time.Duration
}

// AWGEngine is one engine interface.
type AWGEngine struct {
	ID        string
	Interface string
	// InboundID is a synthetic, stable 1..16: the position in AWG_ENGINES.
	InboundID int
	// From AWG_CONF_DIR/<Interface>.conf.
	ListenPort int
	IPv4       netip.Prefix
	IPv6       netip.Prefix // zero when absent
	MTU        int
}

// awgFromValues reads the AWG_* keys but AWG_UAPI_TIMEOUT (FromValues).
func awgFromValues(get func(k, def string) string, errs []error) (AWGConfig, []error) {
	a := AWGConfig{
		ConfDir:     get("AWG_CONF_DIR", DefaultAWGConfDir),
		SocketDir:   get("AWG_SOCKET_DIR", DefaultAWGSocketDir),
		EngineUser:  get("AWG_ENGINE_USER", DefaultAWGEngineUser),
		UAPIGroup:   get("AWG_UAPI_GROUP", DefaultAWGUAPIGroup),
		BatchSize:   DefaultAWGBatchSize,
		VersionFile: get("AWG_VERSION_FILE", DefaultAWGVersionFile),
	}
	if s := get("AWG_ENGINES", ""); s == "" {
		errs = append(errs, errors.New("AWG_ENGINES: required with ENGINE_BACKEND=awg (id=rvawgN,...)"))
	} else if e, err := ParseAWGEngines(s); err != nil {
		errs = append(errs, fmt.Errorf("AWG_ENGINES: %w", err))
	} else {
		a.Engines = e
	}
	for _, kv := range [][2]string{{"AWG_CONF_DIR", a.ConfDir}, {"AWG_SOCKET_DIR", a.SocketDir}, {"AWG_VERSION_FILE", a.VersionFile}} {
		if !strings.HasPrefix(kv[1], "/") || filepath.Clean(kv[1]) != kv[1] {
			errs = append(errs, fmt.Errorf("%s: must be a clean absolute path", kv[0]))
		}
	}
	for _, kv := range [][2]string{{"AWG_ENGINE_USER", a.EngineUser}, {"AWG_UAPI_GROUP", a.UAPIGroup}} {
		if !systemName.MatchString(kv[1]) {
			errs = append(errs, fmt.Errorf("%s: must be a system user or group name", kv[0]))
		}
	}
	if a.EngineUser == "root" {
		errs = append(errs, errors.New("AWG_ENGINE_USER: the engine must not run as root"))
	}
	if s := get("AWG_BATCH_SIZE", ""); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > MaxAWGBatchSize {
			errs = append(errs, fmt.Errorf("AWG_BATCH_SIZE: must be an integer between 1 and %d", MaxAWGBatchSize))
		} else {
			a.BatchSize = n
		}
	}
	return a, errs
}

var systemName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ParseAWGEngines reads "default=rvawg0,alt=rvawg1".
func ParseAWGEngines(s string) ([]AWGEngine, error) {
	var out []AWGEngine
	ids, ifaces := map[string]bool{}, map[string]bool{}
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, iface, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("%q: expected engine=rvawgN", part)
		}
		id, iface = strings.TrimSpace(id), strings.TrimSpace(iface)
		if !EngineIDPattern.MatchString(id) {
			return nil, fmt.Errorf("%q: engine IDs are 1-32 of a-z, 0-9, _ and -, starting with a letter or digit", id)
		}
		if !ValidAWGInterface(iface) {
			return nil, fmt.Errorf("%q: the interface must be rvawg0 to rvawg15", iface)
		}
		if ids[id] {
			return nil, fmt.Errorf("engine %q is listed twice", id)
		}
		if ifaces[iface] {
			return nil, fmt.Errorf("interface %s is listed twice", iface)
		}
		ids[id], ifaces[iface] = true, true
		out = append(out, AWGEngine{ID: id, Interface: iface, InboundID: len(out) + 1})
	}
	if len(out) == 0 {
		return nil, errors.New("no engines listed")
	}
	if len(out) > MaxAWGEngines {
		return nil, fmt.Errorf("at most %d engines", MaxAWGEngines)
	}
	return out, nil
}

// ValidAWGInterface reports whether name is rvawg0..rvawg15.
func ValidAWGInterface(name string) bool {
	if !AWGInterfacePattern.MatchString(name) {
		return false
	}
	num := strings.TrimPrefix(name, "rvawg")
	n, err := strconv.Atoi(num)
	return err == nil && n >= 0 && n < MaxAWGEngines && strconv.Itoa(n) == num
}

var awgConfKeys = map[string]bool{"LISTEN_PORT": true, "IPV4_SUBNET": true, "IPV6_SUBNET": true, "MTU": true}

// ParseAWGEngineConf reads one per-engine file into e (ListenPort, IPv4,
// IPv6, MTU). The syntax is agent.conf's; unknown or repeated keys fail.
func ParseAWGEngineConf(text string, e *AWGEngine) error {
	v, err := parseKeys(text, awgConfKeys)
	if err != nil {
		return err
	}
	var errs []error
	if s := v["LISTEN_PORT"]; s == "" {
		errs = append(errs, errors.New("LISTEN_PORT: required"))
	} else if p, err := strconv.Atoi(s); err != nil || p < 1 || p > 65535 {
		errs = append(errs, errors.New("LISTEN_PORT: must be 1-65535"))
	} else {
		e.ListenPort = p
	}
	if s := v["IPV4_SUBNET"]; s == "" {
		errs = append(errs, errors.New("IPV4_SUBNET: required"))
	} else if p, err := ParseAWGIPv4Subnet(s); err != nil {
		errs = append(errs, fmt.Errorf("IPV4_SUBNET: %w", err))
	} else {
		e.IPv4 = p
	}
	e.IPv6 = netip.Prefix{}
	if s := v["IPV6_SUBNET"]; s != "" {
		if p, err := ParseAWGIPv6Subnet(s); err != nil {
			errs = append(errs, fmt.Errorf("IPV6_SUBNET: %w", err))
		} else {
			e.IPv6 = p
		}
	}
	e.MTU = DefaultAWGMTU
	if s := v["MTU"]; s != "" {
		if n, err := strconv.Atoi(s); err != nil || n < MinAWGMTU || n > MaxAWGMTU {
			errs = append(errs, fmt.Errorf("MTU: must be %d-%d", MinAWGMTU, MaxAWGMTU))
		} else {
			e.MTU = n
		}
	}
	return errors.Join(errs...)
}

// ParseAWGIPv4Subnet applies the Core's IPAM rules for an engine subnet
// (the same as engine.ParseSubnet: a network address, /16 to /29) and
// requires it inside AWGFleetIPv4.
func ParseAWGIPv4Subnet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, fmt.Errorf("%q is not a CIDR prefix such as 10.200.0.0/24", s)
	case !p.Addr().Is4():
		return netip.Prefix{}, fmt.Errorf("%s is not an IPv4 prefix", p)
	case p.Bits() < 16 || p.Bits() > 29:
		return netip.Prefix{}, fmt.Errorf("%s: the prefix length must be /16 to /29", p)
	case p != p.Masked():
		return netip.Prefix{}, fmt.Errorf("%s has host bits set: use the network address %s", p, p.Masked())
	case !(AWGFleetIPv4.Bits() <= p.Bits() && AWGFleetIPv4.Contains(p.Addr())):
		return netip.Prefix{}, fmt.Errorf("%s must lie inside the fleet range %s", p, AWGFleetIPv4)
	}
	return p, nil
}

var ula = netip.MustParsePrefix("fc00::/7")

// ParseAWGIPv6Subnet accepts a unique local (fc00::/7) network, /64 to
// /120.
func ParseAWGIPv6Subnet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, fmt.Errorf("%q is not a CIDR prefix such as fd00:200::/64", s)
	case !p.Addr().Is6() || p.Addr().Is4In6() || p.Addr().Zone() != "":
		return netip.Prefix{}, fmt.Errorf("%s is not a plain IPv6 prefix", p)
	case p.Bits() < 64 || p.Bits() > 120:
		return netip.Prefix{}, fmt.Errorf("%s: the prefix length must be /64 to /120", p)
	case p != p.Masked():
		return netip.Prefix{}, fmt.Errorf("%s has host bits set: use the network address %s", p, p.Masked())
	case !ula.Contains(p.Addr()):
		return netip.Prefix{}, fmt.Errorf("%s must be a unique local (fc00::/7) prefix", p)
	}
	return p, nil
}

// LoadAWGEngines reads AWG_CONF_DIR/<interface>.conf for every engine of
// c and checks the engines together: unique ports, subnets that do not
// overlap. A file that others can write is refused (install.sh writes
// them root:root 0644).
func LoadAWGEngines(c *Config) error {
	if c.EngineBackend != BackendAWG {
		return nil
	}
	var errs []error
	for i := range c.AWG.Engines {
		e := &c.AWG.Engines[i]
		path := filepath.Join(c.AWG.ConfDir, e.Interface+".conf")
		raw, err := readConfFile(path)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := ParseAWGEngineConf(string(raw), e); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return CheckAWGEngines(c.AWG.Engines)
}

// CheckAWGEngines checks loaded engines together.
func CheckAWGEngines(es []AWGEngine) error {
	var errs []error
	for i, a := range es {
		for _, b := range es[i+1:] {
			if a.ListenPort == b.ListenPort {
				errs = append(errs, fmt.Errorf("engines %q and %q both use LISTEN_PORT %d", a.ID, b.ID, a.ListenPort))
			}
			if a.IPv4.Overlaps(b.IPv4) {
				errs = append(errs, fmt.Errorf("engines %q and %q have overlapping IPv4 subnets %s and %s", a.ID, b.ID, a.IPv4, b.IPv4))
			}
			if a.IPv6.IsValid() && b.IPv6.IsValid() && a.IPv6.Overlaps(b.IPv6) {
				errs = append(errs, fmt.Errorf("engines %q and %q have overlapping IPv6 subnets %s and %s", a.ID, b.ID, a.IPv6, b.IPv6))
			}
		}
	}
	return errors.Join(errs...)
}

func readConfFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("engine configuration %s: not a regular file", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("engine configuration %s: writable by other users (mode %o); run: chmod 644 %s", path, fi.Mode().Perm(), path)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // a file under AWG_CONF_DIR named by the configuration
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %w", err)
	}
	return raw, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
