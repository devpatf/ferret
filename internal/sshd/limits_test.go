package sshd

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":                    "192.0.2.7",
		"::ffff:192.0.2.7":             "192.0.2.7",
		"2001:db8:1:2:aaaa:bbbb:cc:dd": "2001:db8:1:2::",
		"2001:db8:1:2::1%eth0":         "2001:db8:1:2::",
		"::1":                          "::",
	} {
		if got := sourceKey(netip.MustParseAddr(in)); got.String() != want {
			t.Errorf("sourceKey(%s) = %s, want %s", in, got, want)
		}
	}
	// addresses of one /64 share every per-source limit
	sl := newSlots(2, 100)
	a, b, c := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::ffff:2"), netip.MustParseAddr("2001:db8::3:3")
	if !sl.acquire(sourceKey(a)) || !sl.acquire(sourceKey(b)) || sl.acquire(sourceKey(c)) {
		t.Fatal("a /64 got more unauthenticated slots than allowed")
	}
	if !sl.acquire(sourceKey(netip.MustParseAddr("2001:db8:0:1::1"))) {
		t.Fatal("another /64 was blocked")
	}
}

func TestBucket(t *testing.T) {
	now := time.Unix(1000, 0)
	b := newBucket(3, time.Minute, func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if !b.take() {
			t.Fatal("burst refused")
		}
	}
	if b.take() {
		t.Fatal("bucket not empty")
	}
	now = now.Add(20 * time.Second) // one token per 20 s
	if !b.take() || b.take() {
		t.Fatal("refill wrong")
	}
}

// Refusals by a limit are audited for the first time of a burst, then summarised.
func TestLimitNoticeAggregates(t *testing.T) {
	now := time.Unix(1000, 0)
	aud := &lockedAudit{}
	s := &Server{o: Options{Audit: aud}, now: func() time.Time { return now }, limitLog: map[string]*limitNote{}}
	ip := netip.MustParseAddr("2001:db8::1")
	for i := 0; i < 5; i++ {
		s.rateLimited(t.Context(), ip, "rate limited")
	}
	// another address of the same /64 is part of the same burst
	s.rateLimited(t.Context(), netip.MustParseAddr("2001:db8::2"), "rate limited")
	if evs := aud.snapshot(); len(evs) != 1 {
		t.Fatalf("%d events", len(evs))
	}
	now = now.Add(time.Minute)
	s.rateLimited(t.Context(), ip, "rate limited")
	evs := aud.snapshot()
	if len(evs) != 2 || evs[1].Data["suppressed"] != 5 {
		t.Fatalf("%+v", evs)
	}
	// a different source is not swallowed by the first one's burst
	s.rateLimited(t.Context(), netip.MustParseAddr("192.0.2.1"), "rate limited")
	if len(aud.snapshot()) != 3 {
		t.Fatal("first event of a new source dropped")
	}
}

// A connection only waits for a browser login while it holds a pending-approval slot; without one
// it gets the ticket prompt and the normal handshake deadline (review M7).
func TestPendingApprovalBudget(t *testing.T) {
	e := newEnv(t, withLimits(Limits{MaxPendingApprovalsPerIP: 1, HandshakeTimeout: 2 * time.Second}))
	release := make(chan struct{})
	e.appr.decide = func(core.LoginApprovalRequest) (*core.Identity, error) {
		select {
		case <-release:
			return &core.Identity{UserID: e.alice.ID, UserName: "alice", Method: core.AuthOIDC}, nil
		case <-time.After(20 * time.Second):
			return nil, errDenied
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	var firstErr error
	go func() {
		defer wg.Done()
		auth, _ := ki("")
		c, err := e.dial("root@db01", auth)
		if err == nil {
			c.Close()
		}
		firstErr = err
	}()
	waitFor(t, "first approval", func() bool { return len(e.appr.requests()) == 1 })
	auth2, prompts := ki("")
	if _, err := e.dial("root@db01", auth2); err == nil {
		t.Fatal("second login without approval")
	}
	if len(e.appr.requests()) != 1 || len(*prompts) == 0 || !strings.HasPrefix(strings.SplitN((*prompts)[0], "|", 2)[1], "Ticket code") {
		t.Fatalf("second pending approval started: %v", *prompts)
	}
	var refused bool
	for _, ev := range e.events(audit.TAuthFailure) {
		refused = refused || ev.Data["reason"] == "too many pending browser logins"
	}
	if !refused {
		t.Fatalf("refusal not audited:\n%s", e.dumpEvents())
	}
	// the first connection waits beyond the 2 s handshake deadline and still gets in
	time.Sleep(2500 * time.Millisecond)
	close(release)
	wg.Wait()
	if firstErr != nil {
		t.Fatalf("pending browser login: %v", firstErr)
	}
	// the slot is free again
	auth3, _ := ki("")
	if _, err := e.dial("root@db01", auth3); err != nil {
		t.Fatalf("slot not released: %v", err)
	}
}

func TestApprovalRateLimits(t *testing.T) {
	e := newEnv(t, withLimits(Limits{ApprovalsPerIP: 2}))
	e.appr.decide = func(core.LoginApprovalRequest) (*core.Identity, error) { return nil, errDenied }
	for i := 0; i < 4; i++ {
		auth, _ := ki("")
		e.dial("root@db01", auth)
	}
	if n := len(e.appr.requests()); n != 2 {
		t.Fatalf("%d approvals started", n)
	}
	var notes int
	for _, ev := range e.events(audit.TAuthFailure) {
		if ev.Data["reason"] == "too many browser logins from this source" {
			notes++
		}
	}
	if notes != 1 {
		t.Fatalf("%d rate limit events (want one, aggregated):\n%s", notes, e.dumpEvents())
	}
}

func TestApprovalGlobalRate(t *testing.T) {
	e := newEnv(t, withLimits(Limits{ApprovalsTotal: 1}))
	e.appr.decide = func(core.LoginApprovalRequest) (*core.Identity, error) { return nil, errDenied }
	for i := 0; i < 3; i++ {
		auth, _ := ki("")
		e.dial("root@db01", auth)
	}
	if n := len(e.appr.requests()); n != 1 {
		t.Fatalf("%d approvals started", n)
	}
	waitFor(t, "pending slot released", func() bool {
		e.srv.pendingAppr.mu.Lock()
		defer e.srv.pendingAppr.mu.Unlock()
		return e.srv.pendingAppr.total == 0
	})
}

// Failures before proof of possession (key queries, expired or SSO-stale keys) must not lock the
// user out (review L3); failures after a valid signature still count.
func TestUserLockoutNeedsProof(t *testing.T) {
	e := newEnv(t, withLimits(Limits{UserFailures: 2, IPFailures: 1000}))
	past := time.Now().Add(-time.Hour)
	old := time.Now().Add(-40 * 24 * time.Hour)
	expired, stale := newSigner(t), newSigner(t)
	e.addKey(e.alice, expired, func(k *core.SSHKey) { k.ExpiresAt = &past })
	e.addKey(e.alice, stale, func(k *core.SSHKey) { k.SSOFreshnessDays = 30 })
	e.alice.LastSSOAt = &old
	if err := e.st.UpdateUser(e.ctx, e.alice); err != nil {
		t.Fatal(err)
	}
	// Without the private key the client never gets past the query: the x/crypto client only
	// signs after the server accepted the key, exactly like an attacker holding the public key.
	for i := 0; i < 5; i++ {
		e.dial("root@db01", ssh.PublicKeys(expired))
		e.dial("root@db01", ssh.PublicKeys(stale))
	}
	if e.srv.userLim.blocked(e.alice.ID) {
		t.Fatal("unproven failures locked the user out")
	}
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	c.Close()
	// browser login and certificates keep working as well
	e.appr.decide = func(core.LoginApprovalRequest) (*core.Identity, error) {
		return &core.Identity{UserID: e.alice.ID, UserName: "alice", Method: core.AuthOIDC}, nil
	}
	auth, _ := ki("")
	c = e.mustDial("root@db01", auth)
	c.Close()
	certKey := newSigner(t)
	cert, err := e.ca.IssueUserCert(e.ctx, &core.Identity{UserID: e.alice.ID, UserName: "alice"}, certKey.PublicKey(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ssh.NewCertSigner(cert, certKey)
	if err != nil {
		t.Fatal(err)
	}
	c = e.mustDial("root@db01", ssh.PublicKeys(cs))
	c.Close()

	// a denied step-up comes after a valid signature: it counts
	e.updatePolicy(func(p *core.Policy) { p.Conditions.RequireConfirm = true })
	e.appr.decide = func(core.LoginApprovalRequest) (*core.Identity, error) { return nil, errDenied }
	for i := 0; i < 2; i++ {
		auth, _ := ki("")
		e.dial("root@db01", ssh.PublicKeys(e.aliceKey), auth)
	}
	if !e.srv.userLim.blocked(e.alice.ID) {
		t.Fatal("proven failures did not count")
	}
}
