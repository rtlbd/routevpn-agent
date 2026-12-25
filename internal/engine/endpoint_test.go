package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

func TestEndpointIP(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.77":                             "192.0.2.77",
		"::ffff:192.0.2.77":                      "192.0.2.77",
		"2001:DB8:0:0::7":                        "2001:db8::7",
		"2001:db8:1111:2222:3333:4444:5555:6666": "2001:db8:1111:2222:3333:4444:5555:6666",
		"fe80::1%eth0":                           "",
		"::ffff:192.0.2.77%eth0":                 "",
	} {
		e := NewEndpointIP(netip.MustParseAddr(in))
		if e.Reveal() != want || e.Known() != (want != "") {
			t.Errorf("%s: %q known=%v, want %q", in, e.Reveal(), e.Known(), want)
		}
	}
	if e := NewEndpointIP(netip.Addr{}); e != (EndpointIP{}) || e.Known() || e.Reveal() != "" {
		t.Error("the zero address is not unknown")
	}
}

// The address never prints, logs or marshals, alone or in a Handshake.
func TestEndpointIPRedacted(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.77")
	h := Handshake{PeerID: testID(1), UnixMilli: 1, EndpointIP: NewEndpointIP(addr)}
	var out strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x", "%X"} {
		for _, v := range []any{h.EndpointIP, &h.EndpointIP, h, &h, []Handshake{h}, []*EndpointIP{&h.EndpointIP}, map[string]Handshake{"h": h}} {
			fmt.Fprintf(&out, verb+"\n", v)
		}
	}
	var logs bytes.Buffer
	for _, l := range []*slog.Logger{slog.New(slog.NewTextHandler(&logs, nil)), slog.New(slog.NewJSONHandler(&logs, nil))} {
		l.Info("x", slog.Any("ip", h.EndpointIP), slog.Any("ptr", &h.EndpointIP), slog.Any("h", h), slog.Any("hs", []Handshake{h}))
	}
	j, err := json.Marshal([]any{h, h.EndpointIP, map[EndpointIP]int{h.EndpointIP: 1}})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.ToLower(out.String() + logs.String() + string(j))
	if !strings.Contains(got, endpointRedacted) {
		t.Fatalf("nothing redacted in %s", got)
	}
	// As text, hex, and the integers a netip.Addr holds.
	raw := fmt.Sprintf("%+v", struct{ a netip.Addr }{addr})
	hi := strings.Trim(strings.Fields(raw)[1], "lo:{}")
	for _, leak := range []string{"192.0.2", "c000024d", "c0, 0x0", hi} {
		if leak == "" || strings.Contains(got, leak) {
			t.Fatalf("%q printed (raw form %s)", leak, raw)
		}
	}
}
