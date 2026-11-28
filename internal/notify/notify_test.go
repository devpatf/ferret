package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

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

// Notifications never reach link-local or metadata addresses (SSRF), but private and loopback
// receivers work.
func TestSSRFDeniedAddresses(t *testing.T) {
	for _, u := range []string{"http://169.254.169.254/latest/meta-data/", "http://[fd00:ec2::254]/", "http://[fe80::1]/x", "http://0.0.0.0:80/", "http://[::ffff:169.254.169.254]/", "https://user:pw@hooks.example.com/"} {
		if ValidateURL(u) == nil {
			t.Fatalf("%s accepted", u)
		}
	}
	for _, u := range []string{"https://hooks.example.com/x", "http://192.168.1.20:8080/", "http://10.0.0.5/", "http://127.0.0.1:2586/"} {
		if err := ValidateURL(u); err != nil {
			t.Fatalf("%s rejected: %v", u, err)
		}
	}
	// the dialer check also catches host names resolving to denied addresses (and redirects)
	c := SafeClient(2 * time.Second)
	req, _ := http.NewRequest("POST", "http://169.254.169.254.nip.invalid/", nil)
	req.URL.Host = "169.254.169.254:80"
	if _, err := c.Do(req); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("dial to metadata address: %v", err)
	}
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ok.Close()
	if resp, err := c.Post(ok.URL, "text/plain", nil); err != nil {
		t.Fatalf("loopback receiver: %v", err)
	} else {
		resp.Body.Close()
	}
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redir.Close()
	if _, err := c.Get(redir.URL); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("redirect to metadata address: %v", err)
	}
}
