package engine

import (
	"context"
	"strings"
	"testing"
)

const (
	directBlocking = `{"protocol":"freedom","settings":{"finalRules":[{"action":"block","ip":["geoip:private"]},{"action":"allow"}]},"tag":"direct"}`
	directOpen     = `{"protocol":"freedom","settings":{},"tag":"direct"}`
	blackhole      = `{"protocol":"blackhole","settings":{},"tag":"blocked"}`
	apiRule        = `{"inboundTag":["api"],"outboundTag":"api","type":"field"}`
	privateBlocked = `{"ip":["geoip:private"],"outboundTag":"blocked","type":"field"}`
)

func tpl(rules []string, outbounds ...string) string {
	return `{"routing":{"rules":[` + strings.Join(rules, ",") + `]},"outbounds":[` + strings.Join(outbounds, ",") + `]}`
}

func TestCheckLoopback(t *testing.T) {
	tags := []string{"in-51820-udp"}
	safe := map[string]string{
		"3x-ui default":                    defaultXrayTemplate,
		"an allowed sink before the block": tpl([]string{apiRule, `{"ip":["10.250.0.30/32"],"outboundTag":"direct"}`, privateBlocked}, directBlocking, blackhole),
		"finalRules alone":                 tpl([]string{apiRule}, directBlocking, blackhole),
		"routing rule alone":               tpl([]string{apiRule, privateBlocked}, directOpen, blackhole),
		"a domain rule, direct still blocks": tpl([]string{apiRule, `{"domain":["geosite:google"],"outboundTag":"direct"}`, privateBlocked},
			directBlocking, blackhole),
		"another inbound's rule": tpl([]string{`{"inboundTag":["other"],"outboundTag":"direct"}`, privateBlocked}, directOpen, blackhole),
		"everything to a remote proxy": tpl([]string{`{"outboundTag":"warp"}`},
			directOpen, `{"protocol":"wireguard","settings":{},"tag":"warp"}`),
		"blackhole by default":  tpl(nil, blackhole, directOpen),
		"explicit loopback IPs": tpl([]string{`{"ip":["127.0.0.0/8","::1"],"outboundTag":"blocked"}`}, directOpen, blackhole),
	}
	for name, s := range safe {
		if why := checkLoopback([]byte(s), tags); why != "" {
			t.Errorf("%s: refused: %s", name, why)
		}
	}
	unsafe := map[string]string{
		"both protections removed": tpl([]string{apiRule}, directOpen, blackhole),
		"a domain rule before the block, direct open": tpl([]string{apiRule, `{"domain":["geosite:google"],"outboundTag":"direct"}`, privateBlocked},
			directOpen, blackhole),
		"a port rule to direct before the block": tpl([]string{`{"port":"1-65535","outboundTag":"direct"}`, privateBlocked}, directOpen, blackhole),
		"a catch-all to direct":                  tpl([]string{`{"outboundTag":"direct"}`, privateBlocked}, directOpen, blackhole),
		"this inbound's catch-all":               tpl([]string{`{"inboundTag":["in-51820-udp"],"outboundTag":"direct"}`, privateBlocked}, directOpen, blackhole),
		"a negated country list":                 tpl([]string{`{"ip":["geoip:!cn"],"outboundTag":"direct"}`, privateBlocked}, directOpen, blackhole),
		"loopback allowed first in finalRules": tpl([]string{apiRule},
			`{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"]},{"action":"block","ip":["geoip:private"]}]},"tag":"direct"}`, blackhole),
		"a local socks proxy": tpl([]string{`{"outboundTag":"local"}`}, directOpen, `{"protocol":"socks","settings":{},"tag":"local"}`),
		"a balancer":          tpl([]string{`{"balancerTag":"b"}`, privateBlocked}, directOpen, blackhole),
		"IPv4 loopback only":  tpl([]string{`{"ip":["127.0.0.0/8"],"outboundTag":"blocked"}`}, directOpen, blackhole),
		"an unknown list":     tpl([]string{`{"ip":["ext:custom.dat:x"],"outboundTag":"direct"}`, privateBlocked}, directOpen, blackhole),
		"no outbounds":        `{"routing":{"rules":[]},"outbounds":[]}`,
		"not JSON":            `nope`,
		"an unknown outbound": tpl([]string{`{"outboundTag":"missing"}`}, directOpen),
		"conditional finalRule": tpl([]string{apiRule},
			`{"protocol":"freedom","settings":{"finalRules":[{"action":"block","ip":["geoip:private"],"port":"80"},{"action":"allow"}]},"tag":"direct"}`),
	}
	for name, s := range unsafe {
		if why := checkLoopback([]byte(s), tags); why == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInspectRefusesAnOpenXrayTemplate(t *testing.T) {
	f, c := newFakePanel(t)
	f.inbounds = append(f.inbounds, awgInbound(1, 51820, "10.8.1.0/24", ""))
	f.xrayTemplate = tpl([]string{apiRule}, directOpen, blackhole)
	v, err := NewXUI(c, nil).Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.Fatal, "reach this server's loopback") || len(v.Engines) != 0 {
		t.Fatalf("fatal %q, engines %d", v.Fatal, len(v.Engines))
	}
}
