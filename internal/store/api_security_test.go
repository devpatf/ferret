package store

import (
	"context"
	"errors"
	"io/fs"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/core"
)

// L4: migration 0102 revokes long-lived cli tokens and keeps `ferret login` ones.
func TestMigrationRevokesLongCLITokens(t *testing.T) {
	ctx := context.Background()
	s := newTest(t)
	u := &core.User{Name: "alice"}
	_ = s.CreateUser(ctx, u)
	now := time.Now().UTC()
	exp8h, exp1y := now.Add(8*time.Hour), now.Add(365*24*time.Hour)
	for _, tk := range []*APIToken{
		{ID: "tok_login", UserID: u.ID, Name: "ferret login", Hash: "h1", Scopes: []string{"cli"}, CreatedAt: now, ExpiresAt: &exp8h},
		{ID: "tok_long", UserID: u.ID, Name: "laptop", Hash: "h2", Scopes: []string{"read", "cli"}, CreatedAt: now, ExpiresAt: &exp1y},
		{ID: "tok_read", UserID: u.ID, Name: "ci", Hash: "h3", Scopes: []string{"read"}, CreatedAt: now, ExpiresAt: &exp1y},
	} {
		if err := s.CreateAPIToken(ctx, tk); err != nil {
			t.Fatal(err)
		}
	}
	sql, err := fs.ReadFile(StateMigrations(), "0102_cli_tokens.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, string(sql)); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"tok_login": true, "tok_long": false, "tok_read": true} {
		_, err := s.GetAPIToken(ctx, id)
		if got := err == nil; got != want {
			t.Fatalf("%s present=%v want %v (%v)", id, got, want, err)
		}
	}
	if n, _ := s.DeleteUserCLITokens(ctx, u.ID); n != 1 {
		t.Fatalf("DeleteUserCLITokens: %d", n)
	}
}

// L1: the MFA factor update is a compare-and-swap.
func TestSwapMFAFactorData(t *testing.T) {
	ctx := context.Background()
	s := newTest(t)
	u := &core.User{Name: "alice"}
	_ = s.CreateUser(ctx, u)
	f := &MFAFactor{UserID: u.ID, Kind: MFATOTP, Name: "app", DataEnc: []byte("v1")}
	_ = s.CreateMFAFactor(ctx, f)
	if err := s.SwapMFAFactorData(ctx, f.ID, []byte("v1"), []byte("v2"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.SwapMFAFactorData(ctx, f.ID, []byte("v1"), []byte("v3"), time.Now()); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale swap: %v", err)
	}
	if err := s.SwapMFAFactorData(ctx, "mfa_nope", []byte("v1"), []byte("v3"), time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing factor: %v", err)
	}
}
