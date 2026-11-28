//go:build e2e

package labtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"
)

// apiClient talks to the Ferret API either with a bearer token or with a cookie session (+CSRF).
type apiClient struct {
	t      *testing.T
	base   string
	hc     *http.Client
	token  string
	csrf   string
	noFail bool
}

func newCookieClient(t *testing.T, base string) *apiClient {
	jar, _ := cookiejar.New(nil)
	return &apiClient{t: t, base: base, hc: &http.Client{Jar: jar, Timeout: 60 * time.Second}}
}

func newTokenClient(t *testing.T, base, token string) *apiClient {
	return &apiClient{t: t, base: base, token: token, hc: &http.Client{Timeout: 60 * time.Second}}
}

type apiResp struct {
	Code int
	Body []byte
	Hdr  http.Header
}

func (r apiResp) json(v any) error { return json.Unmarshal(r.Body, v) }

func (r apiResp) errCode() string {
	var e struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	_ = json.Unmarshal(r.Body, &e)
	return e.Error.Code
}

func (c *apiClient) raw(method, path string, body any) apiResp {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.csrf != "" && method != http.MethodGet {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	req.Header.Set("Origin", c.base)
	res, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	return apiResp{res.StatusCode, b, res.Header}
}

// do performs a request and fails the test unless the status is 2xx; out may be nil.
func (c *apiClient) do(method, path string, body, out any) apiResp {
	c.t.Helper()
	r := c.raw(method, path, body)
	if r.Code/100 != 2 {
		c.t.Fatalf("%s %s: %d %s", method, path, r.Code, truncate(string(r.Body), 400))
	}
	if out != nil {
		if err := r.json(out); err != nil {
			c.t.Fatalf("%s %s: decode: %v (%s)", method, path, err, truncate(string(r.Body), 200))
		}
	}
	return r
}

type list[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor"`
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func q(kv ...string) string {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return "?" + v.Encode()
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", d, what)
}

// oidcLogin performs a Dex login for the cookie client: local password connector or the mock
// connector (connector = "local" | "mock").
func (c *apiClient) oidcLogin(provider, connector, user, password string) {
	c.t.Helper()
	c.oidcFlow("?return_to=/targets", provider, connector, user, password)
}

// oidcReauth runs the explicit re-authentication round trip (prompt=login).
func (c *apiClient) oidcReauth(provider, connector, user, password string) {
	c.t.Helper()
	c.oidcFlow("?reauth=1&return_to=/targets", provider, connector, user, password)
}

func (c *apiClient) oidcFlow(query, provider, connector, user, password string) {
	c.t.Helper()
	noRedirect := *c.hc
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	get := func(u string) *http.Response {
		res, err := noRedirect.Get(u)
		if err != nil {
			c.t.Fatalf("GET %s: %v", u, err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res
	}
	res := get(c.base + "/auth/oidc/" + provider + "/start" + query)
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusFound || loc == "" {
		c.t.Fatalf("oidc start: %d", res.StatusCode)
	}
	au, _ := url.Parse(loc)
	au.Path = strings.TrimSuffix(au.Path, "/") + "/" + connector // Dex: /dex/auth/<connector>
	next := au.String()
	for i := 0; i < 12; i++ {
		res = get(next)
		loc = res.Header.Get("Location")
		switch {
		case res.StatusCode == http.StatusOK && connector == "local":
			// login form: POST login/password to the same URL
			form := url.Values{"login": {user}, "password": {password}}
			pres, err := noRedirect.PostForm(next, form)
			if err != nil {
				c.t.Fatal(err)
			}
			io.Copy(io.Discard, pres.Body)
			pres.Body.Close()
			if pres.StatusCode/100 != 3 {
				c.t.Fatalf("dex login form: %d", pres.StatusCode)
			}
			loc = pres.Header.Get("Location")
		case res.StatusCode/100 == 3:
		default:
			c.t.Fatalf("oidc flow at %s: status %d", next, res.StatusCode)
		}
		lu, err := url.Parse(loc)
		if err != nil {
			c.t.Fatal(err)
		}
		if !lu.IsAbs() {
			base, _ := url.Parse(next)
			lu = base.ResolveReference(lu)
		}
		next = lu.String()
		if strings.HasPrefix(next, c.base) && !strings.Contains(next, "/auth/oidc/") {
			break // back at Ferret's return_to
		}
	}
	c.refreshCSRF()
}

type me struct {
	User struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"user"`
	Groups                []string `json:"groups"`
	Roles                 []string `json:"roles"`
	CSRF                  string   `json:"csrf_token"`
	Method                string   `json:"method"`
	MFAEnrollmentRequired bool     `json:"mfa_enrollment_required"`
}

func (c *apiClient) refreshCSRF() me {
	c.t.Helper()
	var m me
	c.do("GET", "/api/v1/me", nil, &m)
	c.csrf = m.CSRF
	return m
}

func must(t *testing.T, err error, what ...any) {
	t.Helper()
	if err != nil {
		t.Fatal(fmt.Sprint(what...), err)
	}
}
