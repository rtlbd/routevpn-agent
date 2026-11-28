//go:build xui

// Package xuitest prepares a fresh 3x-ui panel for the integration tests
// (test/xui/run.sh): it turns the subscription server off, as an operator
// must before the Agent manages a panel.
package xuitest

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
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
	var settings map[string]any
	if err := json.Unmarshal(call(t, url, token, "/panel/api/setting/all", nil), &settings); err != nil {
		t.Fatal(err)
	}
	settings["subEnable"] = false
	body, _ := json.Marshal(settings)
	call(t, url, token, "/panel/api/setting/update", body)
}
