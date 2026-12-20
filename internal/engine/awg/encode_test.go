package awg

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// U7: the encoder's guard.
func TestEncoderGuard(t *testing.T) {
	k := hexKey(peerKey(1))
	for name, f := range map[string]func(w *encoder){
		"newline in value":         func(w *encoder) { w.line("i1", "<b 0x01>\nreplace_peers=true") },
		"carriage return":          func(w *encoder) { w.line("i1", "a\rb") },
		"NUL":                      func(w *encoder) { w.line("i1", "a\x00") },
		"unknown key":              func(w *encoder) { w.line("bogus", "1") },
		"endpoint":                 func(w *encoder) { w.line("public_key", k); w.line("endpoint", "192.0.2.1:1") },
		"fwmark":                   func(w *encoder) { w.line("fwmark", "1") },
		"protocol_version":         func(w *encoder) { w.line("public_key", k); w.line("protocol_version", "1") },
		"replace_peers":            func(w *encoder) { w.line(replacePeers, "true") },
		"non-zero preshared key":   func(w *encoder) { w.line("public_key", k); w.line("preshared_key", k) },
		"keepalive on":             func(w *encoder) { w.line("public_key", k); w.line("persistent_keepalive_interval", "25") },
		"remove=false":             func(w *encoder) { w.line("public_key", k); w.line("remove", "false") },
		"device key after a peer":  func(w *encoder) { w.line("public_key", k); w.uint("jc", 1) },
		"peer key before a peer":   func(w *encoder) { w.flag("remove") },
		"private_key as text":      func(w *encoder) { w.line("private_key", k) },
		"private_key not first":    func(w *encoder) { w.uint("jc", 1); var s secretKey; w.privateKey(&s) },
		"peer with a secret":       func(w *encoder) { var s secretKey; w.privateKey(&s); w.line("public_key", k) },
		"peer with hpk":            func(w *encoder) { w.hexKey("header_protection_key", peerKey(2)); w.line("public_key", k) },
		"bad public key":           func(w *encoder) { w.line("public_key", "zz") },
		"subnet as allowed_ip":     func(w *encoder) { w.line("public_key", k); w.allowedIP(netip.MustParsePrefix("10.0.0.0/24"), false) },
		"non-canonical allowed_ip": func(w *encoder) { w.line("public_key", k); w.line("allowed_ip", "10.0.0.01/32") },
		"key with '='":             func(w *encoder) { w.line("jc=1\njmin", "2") },
	} {
		w := &encoder{}
		f(w)
		if _, err := w.bytes(); !errors.Is(err, errEncode) {
			t.Errorf("%s: accepted", name)
		}
	}
	// replace_peers only from Wipe's encoder, and only as a device line.
	w := &encoder{wipe: true}
	w.line(replacePeers, "true")
	if b, err := w.bytes(); err != nil || string(b) != "replace_peers=true\n" {
		t.Fatalf("wipe: %q %v", b, err)
	}
}

// Golden: the bytes of each operation kind.
func TestEncodeOpsGolden(t *testing.T) {
	k := peerKey(1)
	w := &encoder{}
	encodeOp(w, &op{kind: opRemove, key: k})
	encodeOp(w, &op{kind: opCreate, key: k, ips: []netip.Prefix{netip.MustParsePrefix("10.200.0.2/32"), netip.MustParsePrefix("fd00::2/128")}})
	encodeOp(w, &op{kind: opUpdate, key: k, add: []netip.Prefix{netip.MustParsePrefix("10.200.0.3/32")},
		del: []netip.Prefix{netip.MustParsePrefix("10.200.0.2/32")}, fixPSK: true, fixKA: true})
	b, err := w.bytes()
	if err != nil {
		t.Fatal(err)
	}
	h := hexKey(k)
	want := "public_key=" + h + "\nremove=true\n" +
		"public_key=" + h + "\nreplace_allowed_ips=true\nallowed_ip=10.200.0.2/32\nallowed_ip=fd00::2/128\n" +
		"public_key=" + h + "\nupdate_only=true\nallowed_ip=10.200.0.3/32\nallowed_ip=-10.200.0.2/32\n" +
		"preshared_key=" + zeroKeyHex + "\npersistent_keepalive_interval=0\n"
	if string(b) != want {
		t.Fatalf("got\n%s\nwant\n%s", b, want)
	}
}

// replace_peers is written by Wipe only: every set any other operation
// sends is checked (golden over the whole adapter).
func TestReplacePeersOnlyInWipe(t *testing.T) {
	h := newHarness(t, 2)
	runAllOperations(t, h)
	for i, f := range h.fake {
		sets := f.allSets()
		if len(sets) == 0 {
			t.Fatalf("engine %d saw no set", i)
		}
		for _, s := range sets {
			if strings.Contains(s, "replace_peers") {
				t.Fatalf("replace_peers outside Wipe: %q", s)
			}
		}
	}
	before := h.fake[0].setCount()
	if err := h.e.Wipe(t.Context(), "e0"); err != nil {
		t.Fatal(err)
	}
	sets := h.fake[0].allSets()[before:]
	if len(sets) != 1 || sets[0] != "replace_peers=true\n\n" {
		t.Fatalf("wipe sent %q", sets)
	}
}
