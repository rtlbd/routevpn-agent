package awg

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// The UAPI subset the Agent writes (U7). Anything else is refused by the
// encoder's guard before a byte reaches an engine: never endpoint, fwmark
// or protocol_version, and replace_peers only from Wipe.
var (
	allowedDeviceKeys = map[string]bool{
		"private_key": true, "listen_port": true,
		"jc": true, "jmin": true, "jmax": true, "s1": true, "s2": true, "s3": true, "s4": true,
		"h1": true, "h2": true, "h3": true, "h4": true, "header_protection_key": true,
		"i1": true, "i2": true, "i3": true, "i4": true, "i5": true,
		"content_padding_addition": true, "rekey_after_time": true, "rekey_timeout": true,
		"reject_after_time": true, "keepalive_timeout": true, "max_handshake_attempts": true,
		"random_trailers": true, "disable_cookies": true,
	}
	allowedPeerKeys = map[string]bool{
		"public_key": true, "remove": true, "update_only": true, "replace_allowed_ips": true,
		"allowed_ip": true, "preshared_key": true, "persistent_keepalive_interval": true,
	}
)

// replacePeers is the one device line that drops every peer of an engine.
// Only Wipe's encoder may write it.
const replacePeers = "replace_peers"

var zeroKeyHex = strings.Repeat("0", 64)

// encoder builds the lines of one set operation. Values are formatted only
// from typed data ([32]byte keys, netip.Prefix, integers, canonical
// parameters); line checks the result against the allowlist anyway.
type encoder struct {
	b       []byte
	peers   int  // public_key lines written
	secrets bool // private_key or header_protection_key written
	wipe    bool // replace_peers allowed (Wipe)
	err     error
}

func (w *encoder) fail(format string, a ...any) {
	if w.err == nil {
		w.err = fmt.Errorf("%w: %s", errEncode, fmt.Sprintf(format, a...))
	}
}

var errEncode = errors.New("refused to encode")

// line is the guard every line goes through: the key must be allowlisted
// for its section, device lines must precede the first public_key, and
// the value must be one line with the form its key allows.
func (w *encoder) line(key, value string) {
	if w.err != nil {
		return
	}
	if strings.ContainsAny(value, "\n\r\x00") || strings.ContainsAny(key, "\n\r\x00=") {
		w.fail("a line holds a control character")
		return
	}
	switch {
	case key == replacePeers:
		if !w.wipe || w.peers > 0 || value != "true" {
			w.fail("replace_peers outside Wipe")
			return
		}
	case key == "private_key":
		w.fail("private_key is written by privateKey only")
		return
	case key == "public_key":
		if !isHex32(value) {
			w.fail("public_key is not a hex key")
			return
		}
		if w.secrets {
			// U9: secrets travel in a device-only set.
			w.fail("a peer in the same set as a secret")
			return
		}
		w.peers++
	case allowedDeviceKeys[key]:
		if w.peers > 0 {
			w.fail("device key %s after a peer", key)
			return
		}
		if key == "header_protection_key" {
			w.secrets = true
		}
	case allowedPeerKeys[key]:
		if w.peers == 0 {
			w.fail("peer key %s before any public_key", key)
			return
		}
		if !peerValueOK(key, value) {
			w.fail("peer key %s has a value the Agent never sends", key)
			return
		}
	default:
		w.fail("key %q is not allowed", key)
		return
	}
	w.b = append(w.b, key...)
	w.b = append(w.b, '=')
	w.b = append(w.b, value...)
	w.b = append(w.b, '\n')
}

func peerValueOK(key, value string) bool {
	switch key {
	case "remove", "update_only", "replace_allowed_ips":
		return value == "true"
	case "preshared_key":
		return value == zeroKeyHex // only ever cleared
	case "persistent_keepalive_interval":
		return value == "0" // only ever switched off
	case "allowed_ip":
		v := strings.TrimPrefix(value, "-")
		pf, err := netip.ParsePrefix(v)
		return err == nil && pf.String() == v && pf.IsSingleIP()
	}
	return false
}

func isHex32(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// privateKey writes private_key straight from the key into the buffer, so
// that no string copy of it exists.
func (w *encoder) privateKey(k *secretKey) {
	if w.err != nil {
		return
	}
	if w.peers > 0 || len(w.b) != 0 {
		w.fail("private_key must be the first line")
		return
	}
	w.secrets = true
	w.b = append(w.b, "private_key="...)
	w.b = hex.AppendEncode(w.b, k[:])
	w.b = append(w.b, '\n')
}

func (w *encoder) hexKey(key string, k [32]byte) { w.line(key, hex.EncodeToString(k[:])) }

func (w *encoder) uint(key string, v uint64) { w.line(key, strconv.FormatUint(v, 10)) }

func (w *encoder) flag(key string) { w.line(key, "true") }

func (w *encoder) allowedIP(p netip.Prefix, remove bool) {
	s := p.String()
	if remove {
		s = "-" + s
	}
	w.line("allowed_ip", s)
}

// bytes returns the payload, or the guard's error.
func (w *encoder) bytes() ([]byte, error) {
	if w.err != nil {
		clear(w.b)
		return nil, w.err
	}
	return w.b, nil
}

// encodeOp writes one peer operation (removes first, then creates and
// updates, in the order the plan gives them).
func encodeOp(w *encoder, o *op) {
	w.hexKey("public_key", o.key)
	switch o.kind {
	case opRemove:
		w.flag("remove")
	case opCreate:
		// replace_allowed_ips makes a create exact even if the key appeared
		// in the meantime; on a new peer it changes nothing.
		w.flag("replace_allowed_ips")
		for _, ip := range o.ips {
			w.allowedIP(ip, false)
		}
	case opUpdate:
		// update_only: a peer that vanished meanwhile is not created again
		// half-configured (device/uapi.go:612-625). New addresses are added
		// before old ones are removed, never replace_allowed_ips, so a live
		// peer has no window without a route.
		w.flag("update_only")
		for _, ip := range o.add {
			w.allowedIP(ip, false)
		}
		for _, ip := range o.del {
			w.allowedIP(ip, true)
		}
		if o.fixPSK {
			w.line("preshared_key", zeroKeyHex)
		}
		if o.fixKA {
			w.line("persistent_keepalive_interval", "0")
		}
	default:
		w.fail("unknown operation")
	}
}
