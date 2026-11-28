package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/store"
)

// L1: two parallel requests with the same TOTP code must not both pass (compare-and-swap).
func TestTOTPReplayRaceCAS(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := &core.User{Name: "alice"}
	if err := e.st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	secret, _, _ := NewTOTPKey("Ferret", "alice")
	if _, err := e.s.addFactor(ctx, nil, u, store.MFATOTP, "app", encodeTOTP(totpData{Secret: secret})); err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	// deterministic interleaving: a second request with the same code completes between the
	// first request's check and its store; the first one must then fail.
	inner := false
	testHookTOTPBeforeStore = func() {
		testHookTOTPBeforeStore = nil
		inner = e.s.verifyTOTP(ctx, u.ID, code)
	}
	outer := e.s.verifyTOTP(ctx, u.ID, code)
	testHookTOTPBeforeStore = nil
	if !inner || outer {
		t.Fatalf("interleaved use of one code: inner=%v outer=%v (exactly the first store may win)", inner, outer)
	}
	code2, _ := totp.GenerateCodeCustom(secret, time.Now().Add(30*time.Second), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	code = code2
	for round := 0; round < 3; round++ {
		var ok atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if e.s.verifyTOTP(ctx, u.ID, code) {
					ok.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		want := int32(0)
		if round == 0 {
			want = 1
		}
		if ok.Load() != want {
			t.Fatalf("round %d: %d parallel verifications of the same code succeeded, want %d", round, ok.Load(), want)
		}
	}
}

// L2: failed web logins from one address must not lock the account for others; the global
// per-account ceiling only delays; break-glass accounts are only rate-limited.
func TestWebLockoutPerAddress(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	now := time.Now()
	var mu sync.Mutex
	e.s.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	for _, l := range []*Lockout{e.s.userIPLockout, e.s.ipLockout} {
		l.now = e.s.now
	}
	e.s.userThrottle.now, e.s.bgLimiter.now, e.s.ipLimiter.now = e.s.now, e.s.now, e.s.now
	var delays []time.Duration
	e.s.sleep = func(_ context.Context, d time.Duration) error { delays = append(delays, d); return nil }
	pw := "correct horse battery"
	h, _ := HashPassword(pw)
	_ = e.st.CreateUser(ctx, &core.User{Name: "alice", PasswordHash: h})
	_ = e.st.CreateUser(ctx, &core.User{Name: "root", PasswordHash: h, BreakGlass: true})
	attacker, victim := mustAddr("198.51.100.68"), mustAddr("203.0.113.9")

	// a distributed attacker: several addresses, each until it is locked
	for _, a := range []string{"198.51.100.66", "198.51.100.67", "198.51.100.68"} {
		for i := 0; i < 8; i++ {
			_, _ = e.s.Login(ctx, "alice", "wrong-password-123", mustAddr(a), "x")
			advance(3 * time.Second) // stay below the per-IP request rate limit
		}
	}
	if _, err := e.s.Login(ctx, "alice", pw, attacker, "x"); !errors.Is(err, ErrLocked) {
		t.Fatalf("attacker address must be locked: %v", err)
	}
	delays = nil
	if _, err := e.s.Login(ctx, "alice", pw, victim, "x"); err != nil {
		t.Fatalf("victim locked out by somebody else's failures: %v", err)
	}
	if len(delays) != 1 || delays[0] <= 0 || delays[0] > 3*time.Second {
		t.Fatalf("global ceiling must only delay (bounded): %v", delays)
	}

	// break-glass: never locked, only rate-limited per address
	for i := 0; i < 40; i++ {
		_, _ = e.s.Login(ctx, "root", "wrong-password-123", attacker, "x")
		advance(3 * time.Second)
	}
	if _, err := e.s.Login(ctx, "root", pw, victim, "x"); err != nil {
		t.Fatalf("break-glass account locked from another address: %v", err)
	}
	advance(2 * time.Minute)
	e.s.ipLockout.Reset("ip:" + attacker.String()) // the attacker's address as a whole is locked; check the account alone
	if _, err := e.s.Login(ctx, "root", pw, attacker, "x"); err != nil {
		t.Fatalf("break-glass account must not be locked for long even from the failing address: %v", err)
	}
}
