package deploy_test

// Static checks of the systemd units in deploy/ (docs/security.md). CI's
// systemd-analyze step only runs where systemd-analyze is installed; these
// run with `make test` everywhere.

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"
)

// serviceSection returns the [Service] directives of a unit file, each key
// with its values in file order (a key may repeat).
func serviceSection(t *testing.T, path string) map[string][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string][]string{}
	section := ""
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "["):
			section = line
		case section == "[Service]":
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("%s: not KEY=value: %q", path, line)
			}
			out[k] = append(out[k], v)
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// single returns the one value of key, failing when it is absent or repeated.
func single(t *testing.T, unit map[string][]string, path, key string) string {
	t.Helper()
	v := unit[key]
	if len(v) != 1 {
		t.Fatalf("%s: want exactly one %s= line, have %d (%q)", path, key, len(v), v)
	}
	return v[0]
}

// capSet returns the sorted capability names of a capability directive.
func capSet(v string) []string {
	f := strings.Fields(v)
	slices.Sort(f)
	return f
}

// The AmneziaWG engine binds its own UDP listen port (set by the Agent over
// UAPI); ports below 1024, such as the fleet's UDP 443, need
// CAP_NET_BIND_SERVICE in the bounding and the ambient set, and nothing in
// the sandbox may take it away again.
func TestAWGUnitCapabilities(t *testing.T) {
	const path = "routevpn-awg@.service"
	u := serviceSection(t, path)
	want := []string{"CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE"}
	for _, key := range []string{"CapabilityBoundingSet", "AmbientCapabilities"} {
		if got := capSet(single(t, u, path, key)); !slices.Equal(got, want) {
			t.Errorf("%s: %s=%s, want exactly %s", path, key, strings.Join(got, " "), strings.Join(want, " "))
		}
	}
	for key, want := range map[string]string{"User": "routevpn-awg", "NoNewPrivileges": "yes", "PrivateUsers": "no", "PrivateNetwork": "no"} {
		if got := single(t, u, path, key); got != want {
			t.Errorf("%s: %s=%s, want %s", path, key, got, want)
		}
	}
	// Would refuse or confine the engine's bind() of its UDP port.
	for _, key := range []string{"SocketBindDeny", "SocketBindAllow", "IPAddressDeny", "IPAddressAllow", "RestrictNetworkInterfaces"} {
		if v, ok := u[key]; ok {
			t.Errorf("%s: %s=%q would restrict the engine's UDP socket", path, key, v)
		}
	}
	families := strings.Fields(single(t, u, path, "RestrictAddressFamilies"))
	for _, af := range []string{"AF_INET", "AF_INET6"} {
		if !slices.Contains(families, af) {
			t.Errorf("%s: RestrictAddressFamilies lacks %s", path, af)
		}
	}
}

// test/awg/supervise.sh runs the engine in the test containers as the unit
// does; it must grant the same capabilities.
func TestSuperviseMirrorsAWGUnit(t *testing.T) {
	b, err := os.ReadFile("../test/awg/supervise.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, flag := range []string{"--inh-caps=", "--ambient-caps=", "--bounding-set="} {
		if want := flag + "-all,+net_admin,+net_bind_service "; !strings.Contains(s, want) {
			t.Errorf("test/awg/supervise.sh: no %q (the unit's CAP_NET_ADMIN CAP_NET_BIND_SERVICE)", want)
		}
	}
}

// The Agent itself holds no capability (CLAUDE.md §7).
func TestAgentUnitHasNoCapabilities(t *testing.T) {
	const path = "routevpn-agent.service"
	u := serviceSection(t, path)
	for _, key := range []string{"CapabilityBoundingSet", "AmbientCapabilities"} {
		if got := single(t, u, path, key); got != "" {
			t.Errorf("%s: %s=%s, want empty", path, key, got)
		}
	}
}
