package engine

import (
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

var paramOrder = []string{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5"}

var sMax = map[string]uint64{"S1": 1552, "S2": 1608, "S3": 1636, "S4": 32}

const maxSignatureLength = 1024

var signatureTags = []string{"b", "t", "r", "rc", "rd", "d", "ds", "dz"}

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
	return out, nil
}
