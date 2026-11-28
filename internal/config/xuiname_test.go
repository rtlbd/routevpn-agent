package config

import (
	"strings"
	"testing"
)

func TestXUIServerNameAndCA(t *testing.T) {
	base := map[string]string{"CORE_ADDR": "core.example:9443", "XUI_URL": "https://127.0.0.1:2053/x"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	c, err := FromValues(with("XUI_SERVER_NAME", "panel.example.com", "XUI_CA_FILE", "/etc/routevpn-agent/panel-ca.pem"))
	if err != nil || c.XUIServerName != "panel.example.com" || c.XUICAFile != "/etc/routevpn-agent/panel-ca.pem" {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := FromValues(with("XUI_SERVER_NAME", "203.0.113.5")); err != nil || c.XUIServerName != "203.0.113.5" {
		t.Fatalf("an IP name: %+v %v", c, err)
	}
	for _, bad := range []map[string]string{
		with("XUI_SERVER_NAME", "panel example"),
		with("XUI_SERVER_NAME", "panel.example/x"),
		with("XUI_SERVER_NAME", "-panel"),
		with("XUI_URL", "http://127.0.0.1:2053/x", "XUI_CA_FILE", "/ca.pem"),
	} {
		if _, err := FromValues(bad); err == nil || !strings.Contains(err.Error(), "XUI_") {
			t.Errorf("%v: accepted (%v)", bad, err)
		}
	}
}
