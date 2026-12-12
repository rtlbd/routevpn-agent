package engine

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The AmneziaWG client parameter rules, identical to the Core's
// (routevpn-core internal/nodes/amneziawg.go, ADR-0006). The Agent checks
// them before reporting an engine: the Core rejects the whole heartbeat
// when one engine's parameters are invalid, which would make the node
// unhealthy. Keep the two in step.

// paramOrder is the canonical order of the client parameters: the
// obfuscation set, then the AmneziaWG 3.1 fields in the order 3x-ui
// v3.12.0 writes them into a client configuration.
var paramOrder = []string{
	"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
	"HeaderProtectionKey", "ContentPaddingAddition",
	"RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts",
	"RandomTrailers", "DisableCookies",
}

var sMax = map[string]uint64{"S1": 1552, "S2": 1608, "S3": 1636, "S4": 32}

// 3x-ui v3.12.0 refuses more junk packets than AmneziaWG documents and
// junk packets larger than one datagram.
const (
	jcMax = 128
	jMax  = 65535
)

const maxSignatureLength = 1024

var signatureTags = []string{"b", "t", "r", "rc", "rd", "d", "ds", "dz"}

// AmneziaWG 3.1 range parameters (a value or a low-high range within
// 0..4294967295). A timer or retry count of zero would switch the timer
// off, so those start at 1.
var rangeParams = []struct {
	key string
	min uint64
}{
	{"ContentPaddingAddition", 0},
	{"RekeyAfterTime", 1},
	{"RekeyTimeout", 1},
	{"RejectAfterTime", 1},
	{"KeepaliveTimeout", 1},
	{"MaxHandshakeAttempts", 1},
}

// switchParams are the AmneziaWG 3.1 switches: "on" is the only value a
// parameter set carries; "off" is accepted and dropped.
var switchParams = []string{"RandomTrailers", "DisableCookies"}

// WireGuard's own rekey and reject times in seconds.
const (
	defaultRekeyAfter  = 120
	defaultRejectAfter = 180
)

// headerProtectionMinPadding is the smallest S1..S4 header protection
// works with (amneziawg-go refuses the key otherwise).
const headerProtectionMinPadding = 12

type hRange struct{ lo, hi uint64 }

func parseUint32(v string) (uint64, bool) {
	if v == "" || strings.TrimLeft(v, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 32)
	return n, err == nil
}

func parseHeader(v string) (hRange, bool) {
	lo, hi, isRange := strings.Cut(v, "-")
	a, ok := parseUint32(lo)
	if !ok {
		return hRange{}, false
	}
	if !isRange {
		return hRange{a, a}, true
	}
	b, ok := parseUint32(hi)
	if !ok || a > b {
		return hRange{}, false
	}
	return hRange{a, b}, true
}

func (r hRange) String() string {
	if r.lo == r.hi {
		return strconv.FormatUint(r.lo, 10)
	}
	return strconv.FormatUint(r.lo, 10) + "-" + strconv.FormatUint(r.hi, 10)
}

func validSignature(v string) error {
	if len(v) > maxSignatureLength {
		return fmt.Errorf("is longer than %d characters", maxSignatureLength)
	}
	for rest := v; rest != ""; {
		if rest[0] != '<' {
			return errors.New("must be a sequence of <tag ...> elements")
		}
		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return errors.New("is missing an enclosing '>'")
		}
		body := rest[1:end]
		rest = rest[end+1:]
		tag, args, _ := strings.Cut(body, " ")
		if !slices.Contains(signatureTags, tag) {
			return fmt.Errorf("uses unknown tag <%s>", tag)
		}
		for _, c := range args {
			if c < 0x20 || c > 0x7e || c == '<' || c == '#' {
				return fmt.Errorf("has an invalid character in <%s>", tag)
			}
		}
	}
	return nil
}

// CheckParams validates and canonicalises client parameters (keys as in a
// client configuration file). Absent optional parameters stay absent.
func CheckParams(in map[string]string) (map[string]string, error) {
	for k := range in {
		if !slices.Contains(paramOrder, k) {
			return nil, fmt.Errorf("unsupported parameter %s", k)
		}
	}
	for _, k := range []string{"Jc", "Jmin", "Jmax", "S1", "S2"} {
		if _, ok := in[k]; !ok {
			return nil, fmt.Errorf("parameter %s is required", k)
		}
	}
	out := map[string]string{}
	ints := map[string]uint64{}
	for _, k := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"} {
		v, ok := in[k]
		if !ok {
			continue
		}
		n, ok := parseUint32(v)
		if !ok {
			return nil, fmt.Errorf("%s must be an integer between 0 and 4294967295", k)
		}
		if limit, isS := sMax[k]; isS && n > limit {
			return nil, fmt.Errorf("%s must be between 0 and %d", k, limit)
		}
		if k == "Jc" && n > jcMax {
			return nil, fmt.Errorf("%s must be between 0 and %d", k, jcMax)
		}
		if (k == "Jmin" || k == "Jmax") && n > jMax {
			return nil, fmt.Errorf("%s must be between 0 and %d", k, jMax)
		}
		ints[k] = n
		out[k] = strconv.FormatUint(n, 10)
	}
	if ints["Jmin"] > ints["Jmax"] {
		return nil, errors.New("parameter Jmin must not exceed Jmax")
	}
	if ints["S1"]+56 == ints["S2"] {
		return nil, errors.New("S1+56 must not equal S2")
	}
	var hs [4]hRange
	for i := range hs {
		k := "H" + strconv.Itoa(i+1)
		v, ok := in[k]
		if !ok {
			hs[i] = hRange{uint64(i + 1), uint64(i + 1)}
			continue
		}
		r, ok := parseHeader(v)
		if !ok {
			return nil, fmt.Errorf("%s must be an integer or a low-high range within 0..4294967295", k)
		}
		hs[i] = r
		out[k] = r.String()
	}
	for i := range hs {
		for j := i + 1; j < len(hs); j++ {
			if hs[i].lo <= hs[j].hi && hs[j].lo <= hs[i].hi {
				return nil, fmt.Errorf("parameters H%d and H%d overlap", i+1, j+1)
			}
		}
	}
	for i := 1; i <= 5; i++ {
		k := "I" + strconv.Itoa(i)
		v, ok := in[k]
		if !ok {
			continue
		}
		if v == "" {
			return nil, fmt.Errorf("%s must not be empty (omit it instead)", k)
		}
		if err := validSignature(v); err != nil {
			return nil, fmt.Errorf("%s %w", k, err)
		}
		out[k] = v
	}
	if err := check31(in, ints, out); err != nil {
		return nil, err
	}
	return out, nil
}

// check31 checks the AmneziaWG 3.1 fields and adds their canonical values
// to out. ints holds the checked S1..S4 (an absent one is 0).
func check31(in map[string]string, ints map[string]uint64, out map[string]string) error {
	if v, ok := in["HeaderProtectionKey"]; ok {
		key, err := base64.StdEncoding.Strict().DecodeString(v)
		if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != v {
			return errors.New("HeaderProtectionKey must be a base64 32-byte key")
		}
		if allZero(key) {
			return errors.New("HeaderProtectionKey must not be all zeros (omit it instead)")
		}
		for _, s := range []string{"S1", "S2", "S3", "S4"} {
			if ints[s] < headerProtectionMinPadding {
				return fmt.Errorf("HeaderProtectionKey needs S1, S2, S3 and S4 of at least %d (%s is %d)",
					headerProtectionMinPadding, s, ints[s])
			}
		}
		out["HeaderProtectionKey"] = v
	}
	ranges := map[string]hRange{}
	for _, p := range rangeParams {
		v, ok := in[p.key]
		if !ok {
			continue
		}
		r, ok := parseHeader(v)
		if !ok || r.lo < p.min {
			return fmt.Errorf("%s must be an integer or a low-high range within %d..4294967295", p.key, p.min)
		}
		ranges[p.key] = r
		out[p.key] = r.String()
	}
	// Every possible rekey must come before the earliest reject.
	rekey, hasRekey := ranges["RekeyAfterTime"]
	reject, hasReject := ranges["RejectAfterTime"]
	if hasRekey || hasReject {
		rekeyHi, rejectLo := uint64(defaultRekeyAfter), uint64(defaultRejectAfter)
		if hasRekey {
			rekeyHi = rekey.hi
		}
		if hasReject {
			rejectLo = reject.lo
		}
		if rekeyHi >= rejectLo {
			return fmt.Errorf("the largest RekeyAfterTime (%d) must be below the smallest RejectAfterTime (%d)", rekeyHi, rejectLo)
		}
	}
	for _, k := range switchParams {
		switch v, ok := in[k]; {
		case !ok, v == "off":
		case v == "on":
			out[k] = "on"
		default:
			return fmt.Errorf("%s must be on or off", k)
		}
	}
	return nil
}
