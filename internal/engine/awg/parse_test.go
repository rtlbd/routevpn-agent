package awg

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

func parseString(s string, opt parseOpts) (*devState, error) {
	return parseGet(newLineReader(strings.NewReader(s), maxGetBytes), opt)
}

func TestParseGet(t *testing.T) {
	priv := serverKey(1)
	pub := pubOf(priv)
	a, b := peerKey(1), peerKey(2)
	psk := peerKey(3)
	reply := "private_key=" + hexKey(priv) + "\nlisten_port=41000\nfwmark=7\njc=4\njmin=40\njmax=70\ns1=50\ns2=100\n" +
		"h1=1\nh2=2\nh3=3\nh4=4\ni1=<b 0x01>\nrandom_trailers=0\ndisable_cookies=1\n" +
		"public_key=" + hexKey(a) + "\npreshared_key=" + zeroKeyHex + "\nprotocol_version=1\nendpoint=192.0.2.1:5000\n" +
		"last_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\ntx_bytes=10\nrx_bytes=20\nallowed_ip=10.200.0.2/32\n" +
		"public_key=" + hexKey(b) + "\npreshared_key=" + hexKey(psk) + "\nprotocol_version=1\nlast_handshake_time_sec=0\n" +
		"last_handshake_time_nsec=0\ntx_bytes=0\nrx_bytes=0\npersistent_keepalive_interval=25\nallowed_ip=10.200.0.3/32\nallowed_ip=fd00::3/128\n" +
		"errno=0\n\n"
	st, err := parseString(reply, parseOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if !st.hasKey || st.public != pub || st.private != nil || st.listenPort != 41000 {
		t.Fatalf("device %+v", st)
	}
	if len(st.peers) != 2 || st.peers[0].rx != 20 || st.peers[0].tx != 10 || st.peers[0].hasPSK || st.peers[0].hsSec != 1700000000 {
		t.Fatalf("peer a %+v", st.peers[0])
	}
	if !st.peers[1].hasPSK || !st.peers[1].keepalive || len(st.peers[1].ips) != 2 || st.owner[st.peers[1].ips[1]] != b {
		t.Fatalf("peer b %+v", st.peers[1])
	}
	params, err := paramsFromDevice(st.params)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "50", "S2": "100", "I1": "<b 0x01>", "DisableCookies": "on"}
	if fmt.Sprint(params) != fmt.Sprint(want) {
		t.Fatalf("params %v", params)
	}
	// keepPrivate keeps the key for PrivateKey.
	st, err = parseString(reply, parseOpts{keepPrivate: true})
	if err != nil || st.private == nil || [32]byte(*st.private) != priv {
		t.Fatalf("keepPrivate: %v", err)
	}
	// Nothing of the secrets is in what a printer sees.
	dump := fmt.Sprintf("%v %+v %#v", st, *st, st.private)
	for _, secret := range []string{hexKey(priv), hexKey(psk), "192.0.2.1"} {
		if strings.Contains(dump, secret) {
			t.Fatalf("dump holds %s", secret)
		}
	}
}

func TestParseGetErrors(t *testing.T) {
	long := strings.Repeat("x", maxLine+1)
	cases := map[string]string{
		"blank before errno": "listen_port=1\n\n",
		"no '='":             "listen_port\nerrno=0\n\n",
		"bad key":            "public_key=zz\nerrno=0\n\n",
		"duplicate peer":     "public_key=" + hexKey(peerKey(1)) + "\npublic_key=" + hexKey(peerKey(1)) + "\nerrno=0\n\n",
		"bad address":        "public_key=" + hexKey(peerKey(1)) + "\nallowed_ip=10.0.0.300/32\nerrno=0\n\n",
		"long line":          "i1=" + long + "\nerrno=0\n\n",
		"data after errno":   "errno=0\nlisten_port=1\n\n",
		"engine errno":       "errno=-22\n\n",
		"truncated":          "listen_port=1\n",
		"bad private key":    "private_key=" + strings.Repeat("g", 64) + "\nerrno=0\n\n",
		"control char":       "i1=\x01\nerrno=0\n\n",
		"bad switch":         "random_trailers=2\nerrno=0\n\n",
		"bad nsec":           "public_key=" + hexKey(peerKey(1)) + "\nlast_handshake_time_nsec=1000000000\nerrno=0\n\n",
	}
	for name, in := range cases {
		st, err := parseString(in, parseOpts{})
		if name == "bad switch" && err == nil {
			_, err = paramsFromDevice(st.params)
		}
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if !errors.Is(err, engine.ErrPrecondition) && !errors.Is(err, engine.ErrUnavailable) && name != "bad switch" {
			t.Errorf("%s: unclassified %v", name, err)
		}
		if strings.Contains(err.Error(), "ggggggg") || strings.Contains(err.Error(), "xxxxxxx") {
			t.Errorf("%s: value in error %v", name, err)
		}
	}
	// The peer cap.
	var b strings.Builder
	for n := range 4 {
		b.WriteString("public_key=" + hexKey(peerKey(n)) + "\n")
	}
	b.WriteString("errno=0\n\n")
	if _, err := parseString(b.String(), parseOpts{maxPeers: 3}); err == nil || !strings.Contains(err.Error(), "more than 3 peers") {
		t.Fatalf("peer cap: %v", err)
	}
}

// endless is an engine that never stops talking.
type endless struct{ line []byte }

func (e *endless) Read(p []byte) (int, error) {
	n := 0
	for n+len(e.line) <= len(p) {
		n += copy(p[n:], e.line)
	}
	return n, nil
}

func TestParseGetSizeCap(t *testing.T) {
	r := io.MultiReader(strings.NewReader("public_key="+hexKey(peerKey(1))+"\n"), &endless{line: []byte("allowed_ip=10.0.0.1/32\n")})
	_, err := parseGet(newLineReader(r, maxGetBytes), parseOpts{})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("size cap: %v", err)
	}
}

// G1: secrets never print.
func TestSecretRedacted(t *testing.T) {
	var k secretKey
	for i := range k {
		k[i] = 0xab
	}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", slog.Any("key", k), slog.Any("ptr", &k))
	j, _ := json.Marshal(struct{ K secretKey }{k})
	out := fmt.Sprintf("%v %s %x %X %#v %+v %q", k, k, k, k, k, k, k) + buf.String() + string(j)
	if strings.Contains(strings.ToLower(out), "abab") || strings.Contains(out, "171") {
		t.Fatalf("secret printed: %s", out)
	}
	k.wipe()
	if !k.isZero() {
		t.Fatal("not wiped")
	}
}

// FuzzParseGet: the parser never panics, honours its caps, and an error
// never carries a value from the input (G2).
func FuzzParseGet(f *testing.F) {
	f.Add([]byte("private_key=" + hexKey(serverKey(1)) + "\nlisten_port=1\njc=1\npublic_key=" + hexKey(peerKey(1)) +
		"\npreshared_key=" + zeroKeyHex + "\nallowed_ip=10.0.0.2/32\nrx_bytes=1\nerrno=0\n\n"))
	f.Add([]byte("errno=-22\n\n"))
	f.Add([]byte("public_key=00\n"))
	f.Add([]byte("h1=1-2\ni1=<b 0x00>\nheader_protection_key=" + hexKey(peerKey(9)) + "\nerrno=0\n\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, keep := range []bool{false, true} {
			st, err := parseGet(newLineReader(bytes.NewReader(in), maxGetBytes), parseOpts{keepPrivate: keep, maxPeers: 64})
			if err != nil {
				msg := err.Error()
				for _, line := range bytes.Split(in, []byte("\n")) {
					_, v, ok := bytes.Cut(line, []byte("="))
					if ok && len(v) >= 12 && strings.Contains(msg, string(v)) {
						t.Fatalf("error %q carries a value", msg)
					}
				}
				continue
			}
			if len(st.peers) > 64 {
				t.Fatal("peer cap ignored")
			}
			if !keep && st.private != nil {
				t.Fatal("private key kept")
			}
			for _, p := range st.peers {
				for _, ip := range p.ips {
					if st.owner[ip] == ([32]byte{}) && p.key != ([32]byte{}) {
						t.Fatal("owner index")
					}
				}
			}
			_, _ = paramsFromDevice(st.params)
			_ = hex.EncodeToString(st.public[:])
		}
	})
}
