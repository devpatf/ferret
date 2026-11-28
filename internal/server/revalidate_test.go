package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/proxy"
	"github.com/devpatf/ferret/internal/store"
)

// A session that authenticated with a registered SSH key ends when the key is deleted, expires or
// its SSO freshness lapses (review L5).
func TestRevalidateSSHKey(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenState(ctx, filepath.Join(t.TempDir(), "ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := &revalidator{store: st}
	now := time.Now()
	recent := now.Add(-time.Hour)
	alice := &core.User{Name: "alice", Email: "alice@example.com", LastSSOAt: &recent}
	bob := &core.User{Name: "bob", Email: "bob@example.com"}
	for _, u := range []*core.User{alice, bob} {
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	addKey := func(u *core.User, fp string, mod func(*core.SSHKey)) *core.SSHKey {
		k := &core.SSHKey{UserID: u.ID, Fingerprint: fp, PublicKey: "ssh-ed25519 AAAA " + fp}
		if mod != nil {
			mod(k)
		}
		if err := st.AddSSHKey(ctx, k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	soon := now.Add(time.Hour)
	plain := addKey(alice, "SHA256:plain", nil)
	addKey(alice, "SHA256:expiring", func(k *core.SSHKey) { k.ExpiresAt = &soon })
	addKey(alice, "SHA256:fresh", func(k *core.SSHKey) { k.SSOFreshnessDays = 1 })
	addKey(bob, "SHA256:bob", nil)

	check := func(method, fp string, at time.Time) string {
		t.Helper()
		id, gone, ok := r.currentIdentity(ctx, proxy.Params{Identity: &core.Identity{UserID: alice.ID, Method: method, KeyFP: fp}}, at)
		if !ok {
			t.Fatal("transient error")
		}
		if (id == nil) != (gone != "") {
			t.Fatalf("id=%v gone=%q", id, gone)
		}
		return gone
	}
	for _, fp := range []string{"SHA256:plain", "SHA256:expiring", "SHA256:fresh"} {
		if g := check(core.AuthPublicKey, fp, now); g != "" {
			t.Fatalf("%s: %s", fp, g)
		}
	}
	if g := check(core.AuthPublicKey, "SHA256:expiring", soon); g != "SSH key expired" {
		t.Fatalf("expired: %q", g)
	}
	if g := check(core.AuthPublicKey, "SHA256:fresh", now.Add(2*24*time.Hour)); g == "" {
		t.Fatal("stale SSO freshness kept the session")
	}
	if g := check(core.AuthPublicKey, "SHA256:bob", now); g != "SSH key removed" {
		t.Fatalf("key of another user: %q", g)
	}
	if err := st.DeleteSSHKey(ctx, alice.ID, plain.ID); err != nil {
		t.Fatal(err)
	}
	if g := check(core.AuthPublicKey, "SHA256:plain", now); g != "SSH key removed" {
		t.Fatalf("deleted: %q", g)
	}
	// certificate sessions carry the certified key's fingerprint, which is not a registered key
	if g := check(core.AuthCert, "SHA256:unregistered", now); g != "" {
		t.Fatalf("cert session: %q", g)
	}
	// browser logins have no key
	if g := check(core.AuthBrowser, "", now); g != "" {
		t.Fatalf("browser session: %q", g)
	}
}
