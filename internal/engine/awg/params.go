package awg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/rtlbd/routevpn-agent/internal/engine"
)

// UAPI device keys and the client-configuration parameter names the Core
// uses (engine.CheckParams).
var (
	intParams   = [][2]string{{"jc", "Jc"}, {"jmin", "Jmin"}, {"jmax", "Jmax"}, {"s1", "S1"}, {"s2", "S2"}, {"s3", "S3"}, {"s4", "S4"}}
	headerKeys  = [][2]string{{"h1", "H1"}, {"h2", "H2"}, {"h3", "H3"}, {"h4", "H4"}}
	sigParams   = [][2]string{{"i1", "I1"}, {"i2", "I2"}, {"i3", "I3"}, {"i4", "I4"}, {"i5", "I5"}}
	rangeParams = [][2]string{
		{"content_padding_addition", "ContentPaddingAddition"}, {"rekey_after_time", "RekeyAfterTime"},
		{"rekey_timeout", "RekeyTimeout"}, {"reject_after_time", "RejectAfterTime"},
		{"keepalive_timeout", "KeepaliveTimeout"}, {"max_handshake_attempts", "MaxHandshakeAttempts"},
	}
	switchParams = [][2]string{{"random_trailers", "RandomTrailers"}, {"disable_cookies", "DisableCookies"}}
)

// paramsFromDevice maps an engine's device lines back to client parameters
// and checks them with engine.CheckParams. The engine prints a value only
// when it is not zero (device/uapi.go:115-189), so:
//   - Jc, Jmin, Jmax, S1, S2 absent are 0 (CheckParams requires them);
//   - S3, S4 at 0 are left out, as the 3x-ui adapter does;
//   - Hn equal to its default n is left out (the engine starts with 1..4,
//     device/device.go:344-351, and SetEngine writes n for an absent Hn);
//     an absent Hn is the engine's 0 and is reported as "0";
//   - header_protection_key is hex on the wire and base64 in parameters;
//   - random_trailers / disable_cookies at 1 are "on", at 0 left out.
func paramsFromDevice(raw map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for _, kv := range intParams {
		v, ok := raw[kv[0]]
		switch {
		case !ok && (kv[1] == "S3" || kv[1] == "S4"):
		case !ok:
			out[kv[1]] = "0"
		case v == "0" && (kv[1] == "S3" || kv[1] == "S4"):
		default:
			out[kv[1]] = v
		}
	}
	for i, kv := range headerKeys {
		v, ok := raw[kv[0]]
		switch {
		case !ok:
			out[kv[1]] = "0"
		case v != strconv.Itoa(i+1):
			out[kv[1]] = v
		}
	}
	for _, kv := range sigParams {
		if v, ok := raw[kv[0]]; ok {
			out[kv[1]] = v
		}
	}
	if v, ok := raw["header_protection_key"]; ok {
		k, err := hex.DecodeString(v)
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("header_protection_key is not a 32-byte hex key")
		}
		out["HeaderProtectionKey"] = base64.StdEncoding.EncodeToString(k)
		clear(k)
	}
	for _, kv := range rangeParams {
		if v, ok := raw[kv[0]]; ok {
			out[kv[1]] = v
		}
	}
	for _, kv := range switchParams {
		switch raw[kv[0]] {
		case "1", "true":
			out[kv[1]] = "on"
		case "", "0", "false":
		default:
			return nil, fmt.Errorf("%s is not 0 or 1", kv[0])
		}
	}
	return engine.CheckParams(out)
}

// encodeParams writes the device lines of canonical parameters (from
// engine.CheckParams) for SetEngine, every parameter explicitly, so the
// engine holds exactly this set: an absent Jn/Sn is 0, Hn is n,
// header_protection_key all zeros (off), In empty (cleared,
// device/obf.go:99-101), a range parameter 0 (the engine's default), a
// switch false. header_protection_key is not written here: SetEngine
// writes it right after private_key (U9).
func encodeParams(w *encoder, params map[string]string) {
	for _, kv := range intParams {
		n := uint64(0)
		if v, ok := params[kv[1]]; ok {
			var err error
			if n, err = strconv.ParseUint(v, 10, 32); err != nil {
				w.fail("parameter %s is not an integer", kv[1])
				return
			}
		}
		w.uint(kv[0], n)
	}
	for i, kv := range headerKeys {
		lo, hi := uint64(i+1), uint64(i+1)
		if v, ok := params[kv[1]]; ok {
			var good bool
			if lo, hi, good = parseRange(v); !good {
				w.fail("parameter %s is not a range", kv[1])
				return
			}
		}
		w.line(kv[0], formatRange(lo, hi))
	}
	for _, kv := range sigParams {
		w.line(kv[0], params[kv[1]])
	}
	for _, kv := range rangeParams {
		lo, hi := uint64(0), uint64(0)
		if v, ok := params[kv[1]]; ok {
			var good bool
			if lo, hi, good = parseRange(v); !good {
				w.fail("parameter %s is not a range", kv[1])
				return
			}
		}
		w.line(kv[0], formatRange(lo, hi))
	}
	for _, kv := range switchParams {
		w.line(kv[0], strconv.FormatBool(params[kv[1]] == "on"))
	}
}

// headerProtectionKey decodes the HeaderProtectionKey parameter; absent is
// all zeros, which switches header protection off.
func headerProtectionKey(params map[string]string) ([32]byte, bool) {
	var k [32]byte
	v, ok := params["HeaderProtectionKey"]
	if !ok {
		return k, true
	}
	b, err := base64.StdEncoding.Strict().DecodeString(v)
	if err != nil || len(b) != 32 {
		clear(b)
		return k, false
	}
	copy(k[:], b)
	clear(b)
	return k, true
}

// parseRange parses "n" or "lo-hi" within 0..2^32-1.
func parseRange(v string) (lo, hi uint64, ok bool) {
	a, b, isRange := strings.Cut(v, "-")
	lo, err := strconv.ParseUint(a, 10, 32)
	if err != nil {
		return 0, 0, false
	}
	hi = lo
	if isRange {
		if hi, err = strconv.ParseUint(b, 10, 32); err != nil || hi < lo {
			return 0, 0, false
		}
	}
	return lo, hi, true
}

func formatRange(lo, hi uint64) string {
	if lo == hi {
		return strconv.FormatUint(lo, 10)
	}
	return strconv.FormatUint(lo, 10) + "-" + strconv.FormatUint(hi, 10)
}
