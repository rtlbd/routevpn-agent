package xui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// settingsPanel serves /setting/all from raw JSON and records /setting/update.
func settingsPanel(t *testing.T, all string) (*fake, *Client) {
	t.Helper()
	return newFake(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/panel/api/setting/all"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"msg":"","obj":` + all + `}`))
		case strings.HasSuffix(r.URL.Path, "/panel/api/setting/update"):
			reply(w, true, "", nil)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestSecureChangesOnlyTheUnsafeSettings(t *testing.T) {
	// Values whose exact form matters: a large integer (lost if decoded as
	// float64), a nested object and a secret string.
	all := `{"webListen":"","webPort":2053,"subEnable":true,"subListen":"","subPort":2096,` +
		`"tgBotToken":"secret-not-to-change","bigNumber":9007199254740993,"nested":{"a":[1,2]},"ldapEnable":false}`
	f, c := settingsPanel(t, all)
	changed, err := c.Secure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 2 {
		t.Fatalf("changed = %v", changed)
	}
	r := f.last(t)
	if !strings.HasSuffix(r.Path, "/panel/api/setting/update") || r.CType != "application/json" {
		t.Fatalf("last request %s %s", r.Path, r.CType)
	}
	var got, want map[string]json.RawMessage
	if err := json.Unmarshal(r.Body, &got); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(all), &want)
	want["webListen"] = json.RawMessage(`"127.0.0.1"`)
	want["subEnable"] = json.RawMessage(`false`)
	if len(got) != len(want) {
		t.Fatalf("keys: got %d, want %d", len(got), len(want))
	}
	for k, v := range want {
		if string(compact(t, got[k])) != string(compact(t, v)) {
			t.Errorf("%s = %s, want %s", k, got[k], v)
		}
	}
}

func TestSecureLeavesASafePanelAlone(t *testing.T) {
	for name, all := range map[string]string{
		"loopback":           `{"webListen":"127.0.0.1","subEnable":true,"subListen":"127.0.0.1"}`,
		"ipv6 loopback":      `{"webListen":"::1","subEnable":false,"subListen":""}`,
		"subscription off":   `{"webListen":"localhost","subEnable":false,"subListen":"0.0.0.0"}`,
		"subscription local": `{"webListen":"127.0.0.1","subEnable":true,"subListen":"::1"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f, c := settingsPanel(t, all)
			changed, err := c.Secure(context.Background())
			if err != nil || changed != nil {
				t.Fatalf("changed %v, err %v", changed, err)
			}
			if f.count() != 1 {
				t.Fatalf("%d requests: a safe panel must not be updated", f.count())
			}
		})
	}
}

func TestSecureOnlyWhatIsUnsafe(t *testing.T) {
	f, c := settingsPanel(t, `{"webListen":"127.0.0.1","subEnable":true,"subListen":"0.0.0.0"}`)
	changed, err := c.Secure(context.Background())
	if err != nil || !reflect.DeepEqual(changed, []string{"the subscription server is off"}) {
		t.Fatalf("changed %v, err %v", changed, err)
	}
	var body map[string]any
	_ = json.Unmarshal(f.last(t).Body, &body)
	if body["webListen"] != "127.0.0.1" || body["subEnable"] != false || body["subListen"] != "0.0.0.0" {
		t.Fatalf("update body %v", body)
	}
}

func TestSecureRefusesUnexpectedSettings(t *testing.T) {
	f, c := settingsPanel(t, `{"somethingElse":1}`)
	if _, err := c.Secure(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if f.count() != 1 {
		t.Fatal("updated settings it could not understand")
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{"127.0.0.1": true, "127.1.2.3": true, "::1": true, "localhost": true,
		"": false, "0.0.0.0": false, "::": false, "10.0.0.1": false, "example.com": false, "::ffff:127.0.0.1": true} {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func compact(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	var b strings.Builder
	var v any
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(v)
	b.Write(out)
	return []byte(b.String())
}
