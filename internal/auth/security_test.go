package auth

import (
	"context"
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
