package engine

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// testID is a deterministic canonical UUID.
func testID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012x", n) }

// testKey is a deterministic, non-zero 32-byte key.
func testKey(n int) []byte {
	k := bytes.Repeat([]byte{0xa5}, 32)
	k[0], k[1], k[2] = byte(n), byte(n>>8), byte(n>>16)
	return k
}

// testHPK is a header protection key built at run time (no key material
// in the sources).
func testHPK() string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(k)
}

func mustPeer(t *testing.T, n int, engineID string, ips ...string) Peer {
	t.Helper()
	p, err := ParsePeer(testID(n), testKey(n), ips, 1, engineID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func pfx(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

func TestValidPeerID(t *testing.T) {
	for id, want := range map[string]bool{
		"2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10":   true,
		"00000000-0000-0000-0000-000000000000":   true,
		"2B6F0CC9-0D6B-4D1E-9C1A-2F5C6A3B8E10":   false,
		"2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e1":    false,
		"2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e100":  false,
		"2b6f0cc90d6b4d1e9c1a2f5c6a3b8e10":       false,
		"{2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10}": false,
		"2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e1g":   false,
		" 2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10":  false,
		"2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10\n": false,
		"":                                       false,
	} {
		if ValidPeerID(id) != want {
			t.Errorf("%q: want %v", id, want)
		}
	}
}

func TestEmail(t *testing.T) {
	id := "2b6f0cc9-0d6b-4d1e-9c1a-2f5c6a3b8e10"
	if Email(id) != "rv-"+id || EmailPrefix != "rv-" {
		t.Fatal(Email(id))
	}
	if PeerIDFromEmail(Email(id)) != id {
		t.Fatal("round trip")
	}
	for _, e := range []string{
		id,                          // no prefix
		"RV-" + id,                  // prefix is case-sensitive
		"rv-" + strings.ToUpper(id), // not canonical
		"rv-",
		"rv-rv-" + id,
		"rv-" + id + "x",
		"x-rv-" + id,
		"alice@example.com",
		"",
	} {
		if got := PeerIDFromEmail(e); got != "" {
			t.Errorf("%q: %q", e, got)
		}
	}
}

func TestParsePeer(t *testing.T) {
	id := testID(1)
	k := testKey(1)
	p, err := ParsePeer(id, k, []string{"10.8.1.2/32"}, 7, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != id || !bytes.Equal(p.PublicKey, k) || p.Generation != 7 || p.Engine != DefaultID || !SameIPs(p.AllowedIPs, pfx("10.8.1.2/32")) {
		t.Fatalf("%+v", p)
	}
	// The key is copied.
	k[5] ^= 0xff
	if bytes.Equal(p.PublicKey, k) {
		t.Fatal("the key aliases the caller's slice")
	}

	p, err = ParsePeer(id, testKey(1), []string{"10.8.1.2/32", "fd86::2/128"}, 1, "alt")
	if err != nil || p.Engine != "alt" || !SameIPs(p.AllowedIPs, pfx("10.8.1.2/32", "fd86::2/128")) {
		t.Fatalf("%+v %v", p, err)
	}
	// IPv6 is canonicalised.
	p, err = ParsePeer(id, testKey(1), []string{"10.8.1.2/32", "FD86:0::0002/128"}, 1, "")
	if err != nil || p.AllowedIPs[1].String() != "fd86::2/128" {
		t.Fatalf("%+v %v", p, err)
	}

	short, long, zero := make([]byte, 31), make([]byte, 33), make([]byte, 32)
	short[0], long[0] = 1, 1
	cases := map[string]struct {
		id  string
		key []byte
		ips []string
		gen uint64
	}{
		"upper-case id":      {strings.ToUpper(testID(0xabc)), testKey(1), []string{"10.8.1.2/32"}, 1},
		"not a uuid":         {"peer-1", testKey(1), []string{"10.8.1.2/32"}, 1},
		"empty id":           {"", testKey(1), []string{"10.8.1.2/32"}, 1},
		"short key":          {id, short, []string{"10.8.1.2/32"}, 1},
		"long key":           {id, long, []string{"10.8.1.2/32"}, 1},
		"nil key":            {id, nil, []string{"10.8.1.2/32"}, 1},
		"zero key":           {id, zero, []string{"10.8.1.2/32"}, 1},
		"generation 0":       {id, testKey(1), []string{"10.8.1.2/32"}, 0},
		"no address":         {id, testKey(1), nil, 1},
		"three addresses":    {id, testKey(1), []string{"10.8.1.2/32", "fd86::2/128", "fd86::3/128"}, 1},
		"v4 not /32":         {id, testKey(1), []string{"10.8.1.2/24"}, 1},
		"v4 /31":             {id, testKey(1), []string{"10.8.1.2/31"}, 1},
		"v6 first":           {id, testKey(1), []string{"fd86::2/128"}, 1},
		"v6 first, v4 next":  {id, testKey(1), []string{"fd86::2/128", "10.8.1.2/32"}, 1},
		"two v4":             {id, testKey(1), []string{"10.8.1.2/32", "10.8.1.3/32"}, 1},
		"v6 not /128":        {id, testKey(1), []string{"10.8.1.2/32", "fd86::2/64"}, 1},
		"bare address":       {id, testKey(1), []string{"10.8.1.2"}, 1},
		"garbage":            {id, testKey(1), []string{"x"}, 1},
		"mapped v4 /128":     {id, testKey(1), []string{"::ffff:10.8.1.2/128"}, 1},
		"mapped v4 /32":      {id, testKey(1), []string{"::ffff:10.8.1.2/32"}, 1},
		"mapped v4 as v6":    {id, testKey(1), []string{"10.8.1.2/32", "::ffff:10.8.1.3/128"}, 1},
		"zone":               {id, testKey(1), []string{"10.8.1.2/32", "fe80::1%eth0/128"}, 1},
		"empty string":       {id, testKey(1), []string{""}, 1},
		"v4 with whitespace": {id, testKey(1), []string{" 10.8.1.2/32"}, 1},
	}
	for name, c := range cases {
		if p, err := ParsePeer(c.id, c.key, c.ips, c.gen, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
}

func TestCheckPlacement(t *testing.T) {
	dual := &Info{ID: "default", IPv4: netip.MustParsePrefix("10.8.1.0/24"), IPv6: netip.MustParsePrefix("fd86::/120")}
	v4only := &Info{ID: "alt", IPv4: netip.MustParsePrefix("10.9.0.0/16")}
	small := &Info{ID: "small", IPv4: netip.MustParsePrefix("10.7.0.0/30")}
	big := &Info{ID: "big", IPv4: netip.MustParsePrefix("10.0.0.0/8"), IPv6: netip.MustParsePrefix("fd00::/64")}
	cases := []struct {
		e    *Info
		ips  []string
		want string // "" = accepted
	}{
		{dual, []string{"10.8.1.2/32"}, ""},
		{dual, []string{"10.8.1.254/32"}, ""},
		{dual, []string{"10.8.1.2/32", "fd86::2/128"}, ""},
		{dual, []string{"10.8.1.2/32", "fd86::ff/128"}, ""}, // no broadcast in IPv6
		{dual, []string{"10.8.1.0/32"}, "network address"},
		{dual, []string{"10.8.1.1/32"}, "own address"},
		{dual, []string{"10.8.1.255/32"}, "broadcast"},
		{dual, []string{"10.8.2.2/32"}, "outside"},
		{dual, []string{"192.168.1.2/32"}, "outside"},
		{dual, []string{"10.8.1.2/32", "fd86::/128"}, "network address"},
		{dual, []string{"10.8.1.2/32", "fd86::1/128"}, "own address"},
		{dual, []string{"10.8.1.2/32", "fd86::100/128"}, "outside"},
		{dual, []string{"10.8.1.2/32", "fd87::2/128"}, "outside"},
		{v4only, []string{"10.9.0.2/32"}, ""},
		{v4only, []string{"10.9.255.254/32"}, ""},
		{v4only, []string{"10.9.1.0/32"}, ""}, // .0 inside a /16 is a host
		{v4only, []string{"10.9.0.255/32"}, ""},
		{v4only, []string{"10.9.255.255/32"}, "broadcast"},
		{v4only, []string{"10.9.0.2/32", "fd86::2/128"}, "no IPv6 subnet"},
		{small, []string{"10.7.0.2/32"}, ""},
		{small, []string{"10.7.0.3/32"}, "broadcast"},
		{small, []string{"10.7.0.4/32"}, "outside"},
		{big, []string{"10.255.255.254/32", "fd00::ffff:ffff:ffff:ffff/128"}, ""},
		{big, []string{"10.255.255.255/32"}, "broadcast"},
		{big, []string{"10.0.0.1/32"}, "own address"},
		{&Info{ID: "none"}, []string{"10.8.1.2/32"}, "outside"},
	}
	for _, c := range cases {
		p, err := ParsePeer(testID(1), testKey(1), c.ips, 1, c.e.ID)
		if err != nil {
			t.Fatal(err)
		}
		err = CheckPlacement(p, c.e)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s %v: %v", c.e.ID, c.ips, err)
		case c.want != "" && (!errors.Is(err, ErrPrecondition) || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s %v: %v, want %q", c.e.ID, c.ips, err, c.want)
		}
	}
}

func TestLastAddr(t *testing.T) {
	for in, want := range map[string]string{
		"10.8.1.0/24":   "10.8.1.255",
		"10.8.1.77/24":  "10.8.1.255",
		"10.0.0.0/8":    "10.255.255.255",
		"10.7.0.0/30":   "10.7.0.3",
		"10.7.0.5/32":   "10.7.0.5",
		"0.0.0.0/0":     "255.255.255.255",
		"172.16.0.0/12": "172.31.255.255",
	} {
		if got := lastAddr(netip.MustParsePrefix(in)); got.String() != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestKeyStringAndIPStrings(t *testing.T) {
	if KeyString(make([]byte, 32)) != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
		t.Fatal(KeyString(make([]byte, 32)))
	}
	if got := IPStrings(pfx("10.8.1.2/32", "fd86::2/128")); len(got) != 2 || got[0] != "10.8.1.2/32" || got[1] != "fd86::2/128" {
		t.Fatal(got)
	}
	if got := IPStrings(nil); got == nil || len(got) != 0 {
		t.Fatalf("%#v", got)
	}
}

func TestParseIPList(t *testing.T) {
	ok := map[string][]netip.Prefix{
		"":                                   nil,
		"   ":                                nil,
		"10.8.1.2/32":                        pfx("10.8.1.2/32"),
		"10.8.1.2/32,fd86::2/128":            pfx("10.8.1.2/32", "fd86::2/128"),
		" 10.8.1.2/32 , fd86::2/128 ":        pfx("10.8.1.2/32", "fd86::2/128"),
		"fd86::2/128,10.8.1.2/32":            pfx("fd86::2/128", "10.8.1.2/32"),
		"FD86:0:0::2/128":                    pfx("fd86::2/128"),
		"::ffff:10.8.1.2/32":                 pfx("10.8.1.2/32"),
		"10.8.1.0/24":                        pfx("10.8.1.0/24"),
		"10.8.1.2/32,10.8.1.2/32":            pfx("10.8.1.2/32", "10.8.1.2/32"),
		"10.8.1.2/32,fd86::2/128,1.2.3.4/32": pfx("10.8.1.2/32", "fd86::2/128", "1.2.3.4/32"),
	}
	for in, want := range ok {
		got, good := ParseIPList(in)
		if !good || !SameIPs(got, want) {
			t.Errorf("%q: %v %v", in, got, good)
		}
	}
	for _, in := range []string{"x", "10.8.1.2", "10.8.1.2/32,", ",10.8.1.2/32", "10.8.1.2/32;fd86::2/128", "10.8.1.2/33", "10.8.1.2/32,,fd86::2/128"} {
		if got, good := ParseIPList(in); good || got != nil {
			t.Errorf("%q: %v %v", in, got, good)
		}
	}
}

func TestSameIPs(t *testing.T) {
	a := pfx("10.8.1.2/32", "fd86::2/128")
	cases := []struct {
		b    []netip.Prefix
		want bool
	}{
		{pfx("10.8.1.2/32", "fd86::2/128"), true},
		{pfx("fd86::2/128", "10.8.1.2/32"), false},
		{pfx("10.8.1.2/32"), false},
		{pfx("10.8.1.2/32", "fd86::3/128"), false},
		{pfx("10.8.1.2/32", "fd86::2/127"), false},
		{nil, false},
	}
	for _, c := range cases {
		if SameIPs(a, c.b) != c.want || SameIPs(c.b, a) != c.want {
			t.Errorf("%v vs %v: want %v", a, c.b, c.want)
		}
	}
	if !SameIPs(nil, []netip.Prefix{}) {
		t.Fatal("nil and empty differ")
	}
}

func TestInfoHasIPv6(t *testing.T) {
	if (&Info{}).HasIPv6() || !(&Info{IPv6: netip.MustParsePrefix("fd86::/120")}).HasIPv6() {
		t.Fatal()
	}
}
