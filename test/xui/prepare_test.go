//go:build xui

// Package xuitest prepares a fresh 3x-ui panel for the integration tests
// (test/xui/run.sh): it turns the subscription server off with the Agent's
// own secure-panel code, as an operator must before the Agent manages a
// panel, and checks that this keeps the panel's secrets.
package xuitest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rtlbd/routevpn-agent/internal/xui"
)

func call(t *testing.T, url, token, path string, body []byte) json.RawMessage {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var env struct {
		Success bool            `json:"success"`
		Msg     string          `json:"msg"`
		Obj     json.RawMessage `json:"obj"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil || !env.Success {
		t.Fatalf("%s: %v %s", path, err, env.Msg)
	}
	return env.Obj
}

func TestPrepare(t *testing.T) {
	url := strings.TrimRight(os.Getenv("XUI_TEST_URL"), "/")
	raw, err := os.ReadFile(os.Getenv("XUI_TEST_TOKEN_FILE"))
	if url == "" || err != nil {
		t.Skip("run test/xui/run.sh")
	}
	token := strings.TrimSpace(string(raw))
	read := func() map[string]any {
		var s map[string]any
		if err := json.Unmarshal(call(t, url, token, "/panel/api/setting/all", nil), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	// Secrets an operator may have set. The panel returns them redacted
	// (empty, with a has* flag); secure-panel sends the settings back and
	// must not wipe them.
	settings := read()
	if settings["subEnable"] != true {
		t.Fatalf("a fresh panel's subscription server is expected on: %v", settings["subEnable"])
	}
	settings["tgBotToken"], settings["ldapPassword"], settings["smtpPassword"] = "123456:test", "ldap-test", "smtp-test"
	body, _ := json.Marshal(settings)
	call(t, url, token, "/panel/api/setting/update", body)

	c, err := xui.New(url, token, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := c.Secure(context.Background())
	if err != nil || !slices.Contains(changed, "the subscription server is off") {
		t.Fatalf("secure: %v %v", changed, err)
	}
	after := read()
	if after["subEnable"] != false {
		t.Fatal("the subscription server is still on")
	}
	for _, k := range []string{"hasTgBotToken", "hasLdapPassword", "hasSmtpPassword"} {
		if after[k] != true {
			t.Errorf("secure-panel lost a secret: %s = %v", k, after[k])
		}
	}
}
