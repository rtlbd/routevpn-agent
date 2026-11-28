package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

// 3x-ui hands AmneziaWG traffic to Xray through a SOCKS inbound tagged
// like the AmneziaWG inbound, so the Xray template's routing decides where
// a VPN client's packets may go. The panel and Xray's API listen on this
// server's loopback: a client that can reach it controls the node. The
// default template blocks private destinations twice (a routing rule to
// the blackhole outbound, and the direct outbound's finalRules); the
// checks below refuse a template in which either could be bypassed.

type xrayTemplate struct {
	Routing struct {
		Rules []map[string]json.RawMessage `json:"rules"`
	} `json:"routing"`
	Outbounds []struct {
		Tag      string          `json:"tag"`
		Protocol string          `json:"protocol"`
		Settings json.RawMessage `json:"settings"`
	} `json:"outbounds"`
}

type match int

const (
	noMatch match = iota
	maybeMatch
	fullMatch
)

// ruleKeys are a routing rule's fields that are not conditions.
var ruleKeys = map[string]bool{"type": true, "outboundTag": true, "balancerTag": true, "ruleTag": true, "inboundTag": true, "ip": true}

var loopbacks = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}

// checkLoopback returns "" when traffic from every one of tags to this
// server's loopback is blocked, or the reason it may not be.
func checkLoopback(raw json.RawMessage, tags []string) string {
	var t xrayTemplate
	if err := json.Unmarshal(raw, &t); err != nil || len(t.Outbounds) == 0 {
		return "its Xray template cannot be read"
	}
	for _, tag := range tags {
		for _, dst := range loopbacks {
			if why := t.reach(tag, dst); why != "" {
				return fmt.Sprintf("its Xray routing may let VPN clients reach this server's loopback (%s), where the panel and Xray's API listen; "+
					"keep the default rule that sends geoip:private to the blackhole outbound before any rule that could match such traffic", why)
			}
		}
	}
	return ""
}

func (t *xrayTemplate) reach(tag string, dst netip.Addr) string {
	for i, r := range t.Rules() {
		m := ruleMatch(r, tag, dst)
		if m == noMatch {
			continue
		}
		var out string
		_ = json.Unmarshal(r["outboundTag"], &out)
		if out == "" {
			return fmt.Sprintf("routing rule %d uses a balancer", i+1)
		}
		switch t.blocks(out, dst) {
		case true:
			if m == fullMatch {
				return ""
			}
		default:
			return fmt.Sprintf("routing rule %d sends it to outbound %q", i+1, out)
		}
	}
	// No rule decided: Xray uses the first outbound.
	if t.blocks(t.Outbounds[0].Tag, dst) {
		return ""
	}
	return fmt.Sprintf("no routing rule blocks it and the default outbound %q passes it", t.Outbounds[0].Tag)
}

// Rules returns the routing rules.
func (t *xrayTemplate) Rules() []map[string]json.RawMessage { return t.Routing.Rules }

// ruleMatch tells whether a routing rule matches a connection from the
// inbound tag to dst. Conditions it does not evaluate (domain, port,
// user, ...) make a match uncertain, never impossible.
func ruleMatch(r map[string]json.RawMessage, tag string, dst netip.Addr) match {
	if raw, ok := r["inboundTag"]; ok {
		var tags []string
		if json.Unmarshal(raw, &tags) != nil {
			return maybeMatch
		}
		found := false
		for _, t := range tags {
			found = found || t == tag
		}
		if !found {
			return noMatch
		}
	}
	m := fullMatch
	if raw, ok := r["ip"]; ok {
		var ips []string
		if json.Unmarshal(raw, &ips) != nil {
			return maybeMatch
		}
		switch ipsMatch(ips, dst) {
		case noMatch:
			return noMatch
		case maybeMatch:
			m = maybeMatch
		case fullMatch:
		}
	}
	for k := range r {
		if !ruleKeys[k] {
			m = maybeMatch // another condition: it may or may not hold
		}
	}
	return m
}

// ipsMatch evaluates an Xray IP list against a loopback address.
func ipsMatch(ips []string, dst netip.Addr) match {
	m := noMatch
	for _, s := range ips {
		s = strings.TrimSpace(s)
		switch {
		case s == "geoip:private":
			return fullMatch
		case strings.HasPrefix(s, "geoip:!"):
			return fullMatch // every address but a country's: loopback included
		case strings.HasPrefix(s, "geoip:"):
			// A country's addresses never include loopback.
		default:
			if p, err := netip.ParsePrefix(s); err == nil {
				if p.Contains(dst) {
					return fullMatch
				}
			} else if a, err := netip.ParseAddr(s); err == nil {
				if a.Unmap() == dst {
					return fullMatch
				}
			} else {
				m = maybeMatch // ext: lists and other forms: unknown
			}
		}
	}
	return m
}

// blocks tells whether the outbound with the tag never delivers traffic to
// dst on this server: a blackhole, a direct (freedom) outbound whose
// finalRules block it, or a proxy that sends it to another server.
func (t *xrayTemplate) blocks(tag string, dst netip.Addr) bool {
	for _, o := range t.Outbounds {
		if o.Tag != tag {
			continue
		}
		switch o.Protocol {
		case "blackhole":
			return true
		case "freedom":
			return finalRulesBlock(o.Settings, dst)
		case "vless", "vmess", "trojan", "shadowsocks", "wireguard", "amneziawg", "hysteria", "hysteria2":
			return true // tunnelled to a remote server
		}
		return false // socks, http, dns, loopback, unknown: may end up local
	}
	return false // an unknown tag: Xray would not start; be safe
}

// finalRulesBlock evaluates a freedom outbound's finalRules for dst.
func finalRulesBlock(settings json.RawMessage, dst netip.Addr) bool {
	var s struct {
		FinalRules []map[string]json.RawMessage `json:"finalRules"`
	}
	if json.Unmarshal(settings, &s) != nil {
		return false
	}
	for _, r := range s.FinalRules {
		var action string
		_ = json.Unmarshal(r["action"], &action)
		m := fullMatch
		if raw, ok := r["ip"]; ok {
			var ips []string
			if json.Unmarshal(raw, &ips) != nil {
				return false
			}
			m = ipsMatch(ips, dst)
		}
		for k := range r {
			if k != "action" && k != "ip" {
				m = min(m, maybeMatch)
			}
		}
		switch {
		case m == noMatch:
			continue
		case action == "block" && m == fullMatch:
			return true
		case action == "block":
			continue // may not apply
		default:
			return false // an allow that may apply
		}
	}
	return false // freedom allows by default
}
