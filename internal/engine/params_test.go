package engine

import (
	"encoding/base64"
	"maps"
	"strings"
	"testing"
)

// The vectors below are ported from the Core's
// internal/nodes/amneziawg_test.go so that both sides are shown to accept
// and reject the same parameter sets. Where the Core's expected message
// differs only in wording, the common substring is used and noted.

// awgBase is a valid AmneziaWG 1.x-style set (the Core's base()).
func awgBase() map[string]string {
	return map[string]string{"Jc": "4", "Jmin": "40", "Jmax": "70", "S1": "15", "S2": "35",
		"H1": "1000", "H2": "2000", "H3": "3000", "H4": "4000"}
}

// awgWith is the Core's with(): kv pairs override awgBase, "<delete>"
// removes a key.
func awgWith(kv ...string) map[string]string {
	m := awgBase()
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "<delete>" {
			delete(m, kv[i])
		} else {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

func TestCheckParamsAccepts(t *testing.T) {
	cases := map[string]map[string]string{
		// From the Core.
		"1.x set":            awgBase(),
		"generated 2.x set":  awgWith("Jmin", "84", "Jmax", "247", "S1", "19", "S2", "38", "S3", "49", "S4", "15", "I1", "<r 233>"),
		"H ranges":           awgWith("H1", "100-200", "H2", "300-400", "H3", "500-600", "H4", "700-800"),
		"all H blank":        awgWith("H1", "<delete>", "H2", "<delete>", "H3", "<delete>", "H4", "<delete>"),
		"H4 max":             awgWith("H4", "4294967295"),
		"Jc 0":               awgWith("Jc", "0"),
		"Jc 128":             awgWith("Jc", "128"),
		"Jmin equals Jmax":   awgWith("Jmin", "50", "Jmax", "50"),
		"S maxima":           awgWith("S1", "1552", "S2", "1607", "S3", "1636", "S4", "32"),
		"S2 maximum":         awgWith("S2", "1608"),
		"signatures":         awgWith("I1", "<r 64>", "I2", "<b 0xdeadbeef><r 16><t>", "I5", "<rc 8>"),
		"all signature tags": awgWith("I1", "<b 0x01><t><r 8><rc 4><rd 4><d><ds><dz 2>"),
		// Agent additions.
		"required only":            {"Jc": "0", "Jmin": "0", "Jmax": "0", "S1": "0", "S2": "0"},
		"S3 and S4 zero":           awgWith("S3", "0", "S4", "0"),
		"H blank but H1 = 2 gone":  awgWith("H1", "5", "H2", "<delete>", "H3", "<delete>", "H4", "<delete>"),
		"Jmax 65535":               awgWith("Jmax", "65535"),
		"signature of 1024":        awgWith("I1", "<b 0x"+strings.Repeat("ab", 509)+">"),
		"signature args printable": awgWith("I1", "<b ~!@$%^&*()_+=-`{}[]|\\:;\"',.?/>"),
		"adjacent H ranges":        awgWith("H1", "100-199", "H2", "200-299"),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			orig := maps.Clone(in)
			out, err := CheckParams(in)
			if err != nil {
				t.Fatal(err)
			}
			if len(out) != len(in) {
				t.Fatalf("%d of %d params returned: %v", len(out), len(in), out)
			}
			for k := range in {
				if _, ok := out[k]; !ok {
					t.Fatalf("%s missing from %v", k, out)
				}
			}
			if !maps.Equal(in, orig) {
				t.Fatal("the input was modified")
			}
			// Canonical values are accepted again unchanged.
			again, err := CheckParams(out)
			if err != nil || !maps.Equal(again, out) {
				t.Fatalf("not idempotent: %v %v", again, err)
			}
		})
	}
}

func TestCheckParamsCanonicalises(t *testing.T) {
	out, err := CheckParams(awgWith("Jc", "04", "H1", "0100-0200"))
	if err != nil {
		t.Fatal(err)
	}
	if out["Jc"] != "4" || out["H1"] != "100-200" {
		t.Fatalf("%v", out)
	}
	// A single-value range is written as the value.
	out, err = CheckParams(awgWith("H1", "7-7"))
	if err != nil || out["H1"] != "7" {
		t.Fatalf("%v %v", out, err)
	}
	out, err = CheckParams(awgWith("S3", "000", "S4", "0007", "H2", "0002000"))
	if err != nil || out["S3"] != "0" || out["S4"] != "7" || out["H2"] != "2000" {
		t.Fatalf("%v %v", out, err)
	}
	// Signatures are kept verbatim.
	out, err = CheckParams(awgWith("I3", "<b 0xAB><r 16>"))
	if err != nil || out["I3"] != "<b 0xAB><r 16>" {
		t.Fatalf("%v %v", out, err)
	}
	// Absent optional parameters stay absent.
	out, err = CheckParams(awgWith("H1", "<delete>", "H2", "<delete>", "H3", "<delete>", "H4", "<delete>"))
	if err != nil || len(out) != 5 {
		t.Fatalf("%v %v", out, err)
	}
	for _, k := range []string{"S3", "S4", "H1", "I1"} {
		if _, ok := out[k]; ok {
			t.Fatalf("%s added: %v", k, out)
		}
	}
}

func TestCheckParamsRejects(t *testing.T) {
	cases := map[string]struct {
		in   map[string]string
		want string
	}{
		// From the Core.
		"missing Jc": {awgWith("Jc", "<delete>"), "Jc is required"},
		"missing S2": {awgWith("S2", "<delete>"), "S2 is required"},
		// The Core says "unsupported parameters [headerProtectionKey]", the
		// Agent "unsupported parameter headerProtectionKey".
		"3.1 field lower case": {awgWith("headerProtectionKey", "x"), "unsupported parameter"},
		"Jc over 128":          {awgWith("Jc", "129"), "Jc must be between 0 and 128"},
		"Jmin over 65535":      {awgWith("Jmin", "65536", "Jmax", "70000"), "Jmin must be between 0 and 65535"},
		"Jmax over 65535":      {awgWith("Jmax", "65536"), "Jmax must be between 0 and 65535"},
		"lower-case key":       {awgWith("jc", "4"), "unsupported"},
		"negative":             {awgWith("S1", "-1"), "S1 must be an integer"},
		"sign":                 {awgWith("Jc", "+4"), "Jc must be an integer"},
		"not a number":         {awgWith("Jmin", "abc"), "Jmin must be an integer"},
		"empty":                {awgWith("Jc", ""), "Jc must be an integer"},
		"over uint32":          {awgWith("Jc", "4294967296"), "Jc must be an integer"},
		"Jmin above Jmax":      {awgWith("Jmin", "100", "Jmax", "50"), "Jmin must not exceed Jmax"},
		"S1+56 = S2":           {awgWith("S1", "20", "S2", "76"), "S1+56 must not equal S2"},
		"S1 too large":         {awgWith("S1", "1553"), "S1 must be between 0 and 1552"},
		"S2 too large":         {awgWith("S2", "1609"), "S2 must be between 0 and 1608"},
		"S3 too large":         {awgWith("S3", "1637"), "S3 must be between 0 and 1636"},
		"S4 too large":         {awgWith("S4", "33"), "S4 must be between 0 and 32"},
		"H overlap":            {awgWith("H1", "100-300", "H2", "250-400"), "H1 and H2 overlap"},
		"H equal":              {awgWith("H1", "2-2", "H2", "2-2"), "H1 and H2 overlap"},
		"H vs default":         {awgWith("H1", "2", "H2", "<delete>"), "H1 and H2 overlap"},
		"H reversed":           {awgWith("H1", "200-100"), "H1 must be an integer or a low-high range"},
		"H over uint32":        {awgWith("H1", "4294967296"), "H1 must be an integer or a low-high range"},
		"H empty":              {awgWith("H3", ""), "H3 must be"},
		"H spaces":             {awgWith("H1", "1 - 2"), "H1 must be"},
		"unknown tag":          {awgWith("I1", "<x 1>"), "I1 uses unknown tag <x>"},
		"empty tag":            {awgWith("I1", "<>"), "I1 uses unknown tag <>"},
		"unclosed":             {awgWith("I1", "<r 16"), "I1 is missing an enclosing '>'"},
		"text outside tags":    {awgWith("I1", "r 16"), "I1 must be a sequence"},
		"empty signature":      {awgWith("I2", ""), "I2 must not be empty"},
		"newline":              {awgWith("I1", "<b 0x01\n>"), "I1 has an invalid character"},
		"comment character":    {awgWith("I1", "<b #1>"), "I1 has an invalid character"},
		"nested":               {awgWith("I1", "<b <r 1>>"), "I1 has an invalid character"},
		"too long":             {awgWith("I1", "<b 0x"+strings.Repeat("ab", 512)+">"), "I1 is longer than 1024"},
		"unicode in signature": {awgWith("I1", "<b é>"), "I1 has an invalid character"},
		// Agent additions.
		"missing Jmin":      {awgWith("Jmin", "<delete>"), "Jmin is required"},
		"missing Jmax":      {awgWith("Jmax", "<delete>"), "Jmax is required"},
		"missing S1":        {awgWith("S1", "<delete>"), "S1 is required"},
		"nil map":           {nil, "Jc is required"},
		"S3 negative":       {awgWith("S3", "-0"), "S3 must be an integer"},
		"S4 not a number":   {awgWith("S4", "1e3"), "S4 must be an integer"},
		"Jc with spaces":    {awgWith("Jc", " 4"), "Jc must be an integer"},
		"H4 overlaps H1":    {awgWith("H1", "10-20", "H4", "20-30"), "H1 and H4 overlap"},
		"H3 inside H2":      {awgWith("H2", "100-900", "H3", "500"), "H2 and H3 overlap"},
		"H open range":      {awgWith("H1", "100-"), "H1 must be"},
		"H leading dash":    {awgWith("H1", "-100"), "H1 must be"},
		"H double range":    {awgWith("H1", "1-2-3"), "H1 must be"},
		"tag without space": {awgWith("I1", "<r16>"), "I1 uses unknown tag <r16>"},
		"tag case":          {awgWith("I1", "<R 16>"), "I1 uses unknown tag <R>"},
		"tab in args":       {awgWith("I1", "<b \t>"), "I1 has an invalid character"},
		"DEL in args":       {awgWith("I1", "<b \x7f>"), "I1 has an invalid character"},
		"I5 bad, I1 fine":   {awgWith("I1", "<r 1>", "I5", "x"), "I5 must be a sequence"},
		"I4 empty":          {awgWith("I4", ""), "I4 must not be empty"},
		"unknown key I6":    {awgWith("I6", "<r 1>"), "unsupported parameter I6"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := CheckParams(c.in)
			if err == nil {
				t.Fatalf("accepted %v", out)
			}
			if out != nil {
				t.Fatalf("returned %v with an error", out)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q, want %q", err, c.want)
			}
		})
	}
}

func TestValidSignatureEmptyIsFine(t *testing.T) {
	// CheckParams rejects an empty I value itself; the helper accepts it.
	if err := validSignature(""); err != nil {
		t.Fatal(err)
	}
}

func TestParseHeaderAndString(t *testing.T) {
	for in, want := range map[string]string{"0": "0", "5": "5", "5-5": "5", "1-4294967295": "1-4294967295", "007-08": "7-8"} {
		r, ok := parseHeader(in)
		if !ok || r.String() != want {
			t.Errorf("%q: %v %v", in, r, ok)
		}
	}
	for _, in := range []string{"", "-", "a", "1-", "-1", "2-1", "1-2-3", "4294967296", "0-4294967296", "+1"} {
		if r, ok := parseHeader(in); ok {
			t.Errorf("%q accepted as %v", in, r)
		}
	}
}

// set31 is a valid set with every AmneziaWG 3.1 field (the Core's set31).
func set31(kv ...string) map[string]string {
	m := awgWith("S1", "20", "S2", "30", "S3", "40", "S4", "16",
		"HeaderProtectionKey", testHPK(), "ContentPaddingAddition", "12-40",
		"RekeyAfterTime", "110-130", "RekeyTimeout", "4-6", "RejectAfterTime", "170-220",
		"KeepaliveTimeout", "9-14", "MaxHandshakeAttempts", "18-30",
		"RandomTrailers", "on", "DisableCookies", "on")
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "<delete>" {
			delete(m, kv[i])
		} else {
			m[kv[i]] = kv[i+1]
		}
	}
	return m
}

func TestCheckParams31Accepts(t *testing.T) {
	cases := map[string]map[string]string{
		"full set":                set31(),
		"single values":           set31("RekeyAfterTime", "120", "RejectAfterTime", "180", "ContentPaddingAddition", "0"),
		"no header protection":    set31("HeaderProtectionKey", "<delete>", "S3", "<delete>", "S4", "<delete>"),
		"timings only":            awgWith("RekeyTimeout", "5", "KeepaliveTimeout", "10-20"),
		"rekey below default 180": awgWith("RekeyAfterTime", "100-179"),
		"reject above default":    awgWith("RejectAfterTime", "121-300"),
		"one switch":              awgWith("DisableCookies", "on"),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := CheckParams(in)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(out, in) {
				t.Fatalf("got %v, want %v", out, in)
			}
		})
	}
	// "off" is accepted and dropped; values are canonical.
	out, err := CheckParams(set31("RandomTrailers", "off", "RekeyTimeout", "05-5"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out["RandomTrailers"]; ok || out["RekeyTimeout"] != "5" {
		t.Fatalf("%v", out)
	}
}

func TestCheckParams31Rejects(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	hpk := testHPK()
	cases := map[string]struct {
		in   map[string]string
		want string
	}{
		"key not base64":         {set31("HeaderProtectionKey", "not a key!"), "HeaderProtectionKey must be a base64 32-byte key"},
		"key 16 bytes":           {set31("HeaderProtectionKey", short), "HeaderProtectionKey must be a base64 32-byte key"},
		"key with newline":       {set31("HeaderProtectionKey", hpk[:20]+"\n"+hpk[20:]), "HeaderProtectionKey must be"},
		"key empty":              {set31("HeaderProtectionKey", ""), "HeaderProtectionKey must be"},
		"key all zeros":          {set31("HeaderProtectionKey", zero), "must not be all zeros"},
		"key with base paddings": {awgWith("HeaderProtectionKey", hpk), "S1, S2, S3 and S4 of at least 12"},
		"padding reversed":       {set31("ContentPaddingAddition", "40-12"), "ContentPaddingAddition must be"},
		"padding negative":       {set31("ContentPaddingAddition", "-1"), "ContentPaddingAddition must be"},
		"padding over uint32":    {set31("ContentPaddingAddition", "1-4294967296"), "ContentPaddingAddition must be"},
		"rekey timeout 0":        {set31("RekeyTimeout", "0-5"), "RekeyTimeout must be an integer or a low-high range within 1.."},
		"keepalive 0":            {set31("KeepaliveTimeout", "0"), "KeepaliveTimeout must be"},
		"attempts empty":         {set31("MaxHandshakeAttempts", ""), "MaxHandshakeAttempts must be"},
		"rekey overlaps reject":  {set31("RekeyAfterTime", "110-170"), "largest RekeyAfterTime (170) must be below the smallest RejectAfterTime (170)"},
		"rekey vs default":       {awgWith("RekeyAfterTime", "180"), "below the smallest RejectAfterTime (180)"},
		"reject vs default":      {awgWith("RejectAfterTime", "100-200"), "largest RekeyAfterTime (120)"},
		"switch true":            {set31("RandomTrailers", "true"), "RandomTrailers must be on or off"},
		"switch empty":           {set31("DisableCookies", ""), "DisableCookies must be on or off"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := CheckParams(c.in)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v %v, want %q", out, err, c.want)
			}
		})
	}
}
