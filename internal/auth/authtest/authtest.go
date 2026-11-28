// Package authtest provides test doubles for authentication flows: an in-process OpenID Connect
// provider (discovery, JWKS, authorization code + PKCE, refresh, back-channel logout tokens) and a
// virtual WebAuthn authenticator (none attestation, ES256).
package authtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

var b64 = base64.RawURLEncoding

// ---------- fake OpenID Connect provider ----------

// IdP is an in-process OpenID Connect provider for tests.
type IdP struct {
	Server       *httptest.Server
	ClientID     string
	ClientSecret string

	key *rsa.PrivateKey

	mu sync.Mutex
	// Claims are added to the next ID tokens (sub, preferred_username, groups, …).
	Claims map[string]any
	// RejectRefresh makes the token endpoint answer refresh grants with invalid_grant.
	RejectRefresh bool
	// AuthTime overrides the auth_time claim (zero = now).
	AuthTime time.Time
	// OmitAuthTime leaves the auth_time claim out of issued ID tokens.
	OmitAuthTime bool
	// RefreshWithoutIDToken answers refresh grants without an id_token.
	RefreshWithoutIDToken bool
	// UserInfo is returned by the userinfo endpoint (nil = 401).
	UserInfo map[string]any
	// NonceOverride replaces the nonce in issued ID tokens (to test nonce validation).
	NonceOverride string
	LastAuthorize url.Values
	codes         map[string]*authReq
	refresh       map[string]map[string]any
	Refreshes     int
}

type authReq struct {
	clientID, redirectURI, challenge, nonce string
	claims                                  map[string]any
}

// NewIdP starts a fake provider. Close it with Server.Close.
func NewIdP() *IdP {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	f := &IdP{ClientID: "ferret", ClientSecret: "example-client-secret", key: k, codes: map[string]*authReq{}, refresh: map[string]map[string]any{},
		Claims: map[string]any{"sub": "sub-alice", "preferred_username": "alice", "email": "alice@example.com", "groups": []any{"db-team"}}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("/jwks", f.jwks)
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "use IdP.Authorize in tests", 400) })
	mux.HandleFunc("/token", f.token)
	mux.HandleFunc("/userinfo", f.userinfo)
	f.Server = httptest.NewServer(mux)
	return f
}

// Issuer returns the issuer URL.
func (f *IdP) Issuer() string { return f.Server.URL }

// SetClaims replaces the claims of subsequent logins.
func (f *IdP) SetClaims(c map[string]any) {
	f.mu.Lock()
	f.Claims = c
	f.mu.Unlock()
}

func (f *IdP) discovery(w http.ResponseWriter, r *http.Request) {
	iss := f.Issuer()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks",
		"userinfo_endpoint":        iss + "/userinfo",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"}, "code_challenge_methods_supported": []string{"S256"},
		"backchannel_logout_supported": true, "backchannel_logout_session_supported": true,
	})
}

func (f *IdP) jwks(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
}

// Authorize plays the browser + user at the authorization endpoint: it validates the request and
// returns the redirect (redirect_uri?code=…&state=…).
func (f *IdP) Authorize(authURL string) (*url.URL, error) {
	u, err := url.Parse(authURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.LastAuthorize = q
	if q.Get("client_id") != f.ClientID || q.Get("response_type") != "code" {
		return nil, errors.New("bad client_id/response_type")
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		return nil, errors.New("PKCE S256 required")
	}
	if q.Get("nonce") == "" || q.Get("state") == "" {
		return nil, errors.New("nonce and state required")
	}
	code := randString()
	claims := map[string]any{}
	for k, v := range f.Claims {
		claims[k] = v
	}
	f.codes[code] = &authReq{clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri"), challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), claims: claims}
	ru, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		return nil, err
	}
	rq := ru.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	ru.RawQuery = rq.Encode()
	return ru, nil
}

func randString() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return b64.EncodeToString(b)
}

func (f *IdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != f.ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(f.ClientSecret)) != 1 {
		oauthErr(w, "invalid_client")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		ar, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		if !ok || ar.redirectURI != r.PostForm.Get("redirect_uri") {
			oauthErr(w, "invalid_grant")
			return
		}
		h := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if b64.EncodeToString(h[:]) != ar.challenge {
			oauthErr(w, "invalid_grant")
			return
		}
		f.issue(w, ar.claims, ar.nonce)
	case "refresh_token":
		f.Refreshes++
		claims, ok := f.refresh[r.PostForm.Get("refresh_token")]
		if !ok || f.RejectRefresh {
			oauthErr(w, "invalid_grant")
			return
		}
		delete(f.refresh, r.PostForm.Get("refresh_token"))
		if f.RefreshWithoutIDToken {
			rt := randString()
			f.refresh[rt] = claims
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": randString(), "token_type": "Bearer", "expires_in": 3600, "refresh_token": rt})
			return
		}
		f.issue(w, claims, "")
	default:
		oauthErr(w, "unsupported_grant_type")
	}
}

func (f *IdP) userinfo(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	ui := f.UserInfo
	f.mu.Unlock()
	if ui == nil || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(ui)
}

func oauthErr(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(400)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func (f *IdP) issue(w http.ResponseWriter, claims map[string]any, nonce string) {
	now := time.Now()
	at := f.AuthTime
	if at.IsZero() {
		at = now
	}
	c := map[string]any{"iss": f.Issuer(), "aud": f.ClientID, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "auth_time": at.Unix()}
	if f.OmitAuthTime {
		delete(c, "auth_time")
	}
	for k, v := range claims {
		c[k] = v
	}
	if nonce != "" {
		c["nonce"] = nonce
		if f.NonceOverride != "" {
			c["nonce"] = f.NonceOverride
		}
	}
	rt := randString()
	f.refresh[rt] = claims
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": randString(), "token_type": "Bearer", "expires_in": 3600, "id_token": f.Sign(c), "refresh_token": rt})
}

// Sign signs arbitrary claims as a JWT with the provider key.
func (f *IdP) Sign(claims map[string]any) string {
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(claims)
	obj, err := sig.Sign(b)
	if err != nil {
		panic(err)
	}
	s, _ := obj.CompactSerialize()
	return s
}

// LogoutToken returns a back-channel logout token for sub and/or sid.
func (f *IdP) LogoutToken(sub, sid string) string {
	c := map[string]any{"iss": f.Issuer(), "aud": f.ClientID, "iat": time.Now().Unix(), "jti": randString(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
	if sub != "" {
		c["sub"] = sub
	}
	if sid != "" {
		c["sid"] = sid
	}
	return f.Sign(c)
}

// ---------- virtual WebAuthn authenticator ----------

// Authenticator is a software passkey (ES256, none attestation, user verification).
type Authenticator struct {
	Origin     string
	key        *ecdsa.PrivateKey
	CredID     []byte
	UserHandle []byte
	RPID       string
	count      uint32
}

// NewAuthenticator creates an authenticator for origin (e.g. https://ferret.example.com).
func NewAuthenticator(origin string) *Authenticator {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &Authenticator{Origin: origin, key: k, CredID: id}
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// Register answers PublicKeyCredentialCreationOptions (JSON of FlowOptions.PublicKey).
func (a *Authenticator) Register(options []byte) (json.RawMessage, error) {
	var o struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, err
	}
	uh, err := b64.DecodeString(o.User.ID)
	if err != nil {
		return nil, fmt.Errorf("user id: %w", err)
	}
	a.UserHandle, a.RPID = uh, o.RP.ID
	cose := webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         1, XCoord: pad32(a.key.X.Bytes()), YCoord: pad32(a.key.Y.Bytes()),
	}
	coseBytes, err := webauthncbor.Marshal(cose)
	if err != nil {
		return nil, err
	}
	rpHash := sha256.Sum256([]byte(o.RP.ID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, 0x45) // UP | UV | AT
	auth = binary.BigEndian.AppendUint32(auth, a.count)
	auth = append(auth, make([]byte, 16)...) // AAGUID
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(a.CredID)))
	auth = append(auth, a.CredID...)
	auth = append(auth, coseBytes...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	if err != nil {
		return nil, err
	}
	cd := clientData("webauthn.create", o.Challenge, a.Origin)
	return json.Marshal(map[string]any{"id": b64.EncodeToString(a.CredID), "rawId": b64.EncodeToString(a.CredID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "attestationObject": b64.EncodeToString(att)}})
}

// Assert answers PublicKeyCredentialRequestOptions (JSON of FlowOptions.PublicKey).
func (a *Authenticator) Assert(options []byte) (json.RawMessage, error) {
	var o struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
	}
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, err
	}
	rp := o.RPID
	if rp == "" {
		rp = a.RPID
	}
	a.count++
	rpHash := sha256.Sum256([]byte(rp))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, 0x05) // UP | UV
	auth = binary.BigEndian.AppendUint32(auth, a.count)
	cd := clientData("webauthn.get", o.Challenge, a.Origin)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"id": b64.EncodeToString(a.CredID), "rawId": b64.EncodeToString(a.CredID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(auth),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(a.UserHandle)}})
}

func pad32(b []byte) []byte {
	if len(b) >= 32 {
		return b
	}
	return append(make([]byte, 32-len(b)), b...)
}

// MustJSON marshals v (test helper).
func MustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

var _ = strings.TrimSpace
