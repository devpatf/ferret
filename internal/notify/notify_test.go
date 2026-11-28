package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

type mapSettings map[string]any

func (m mapSettings) GetSetting(_ context.Context, key string, v any) error {
	x, ok := m[key]
	if !ok {
		return store.ErrNotFound
	}
	b, _ := json.Marshal(x)
	return json.Unmarshal(b, v)
}

func TestWebhookSignedAndNtfy(t *testing.T) {
	box, _ := secrets.New(make([]byte, 32))
	secret := []byte("hook-secret")
	enc, _ := box.Seal(WebhookPurpose("wh1"), secret)
	tokEnc, _ := box.Seal(NtfyPurpose, []byte("tk_example"))

	var mu sync.Mutex
	var gotHook, gotNtfy *http.Request
	var hookBody []byte
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotHook = r
		hookBody, _ = io.ReadAll(r.Body)
	}))
	defer hook.Close()
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotNtfy = r
	}))
	defer ntfy.Close()

	st := mapSettings{
		KeyWebhooks: []Webhook{
			{ID: "wh1", URL: hook.URL, SecretEnc: enc, Events: []string{"request.*"}},
			{ID: "wh2", URL: hook.URL + "/never", Events: []string{"dualcontrol"}},
		},
		KeyNtfy: Ntfy{URL: ntfy.URL, Topic: "ferret", TokenEnc: tokEnc},
	}
	n := New(st, box, nil, nil)
	n.Notify(context.Background(), Message{Event: "request.created", Title: "Access request", Body: "alice wants root@db01", Severity: "notice"})
	n.Wait()

	mu.Lock()
	defer mu.Unlock()
	if gotHook == nil || gotHook.URL.Path == "/never" {
		t.Fatalf("webhook not delivered correctly: %+v", gotHook)
	}
	ts := gotHook.Header.Get("X-Ferret-Timestamp")
	if !Verify(secret, ts, hookBody, gotHook.Header.Get("X-Ferret-Signature")) {
		t.Fatal("bad signature")
	}
	var m Message
	if err := json.Unmarshal(hookBody, &m); err != nil || m.Event != "request.created" {
		t.Fatalf("body %s", hookBody)
	}
	if gotNtfy == nil || gotNtfy.URL.Path != "/ferret" || gotNtfy.Header.Get("Authorization") != "Bearer tk_example" || gotNtfy.Header.Get("Priority") != "3" {
		t.Fatalf("ntfy: %+v", gotNtfy)
	}
}

func TestMatchEvent(t *testing.T) {
	cases := []struct {
		f  []string
		ev string
		ok bool
	}{
		{nil, "x", true},
		{[]string{"request.*"}, "request.created", true},
		{[]string{"request.*"}, "requests", false},
		{[]string{"alert"}, "alert", true},
		{[]string{"alert"}, "dualcontrol", false},
	}
	for _, c := range cases {
		if matchEvent(c.f, c.ev) != c.ok {
			t.Errorf("%v %s", c.f, c.ev)
		}
	}
}

func TestHeaderSafe(t *testing.T) {
	if headerSafe("a\r\nX-Evil: 1") != "a  X-Evil: 1" {
		t.Fatal(headerSafe("a\r\nX-Evil: 1"))
	}
}
