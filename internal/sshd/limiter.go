package sshd

import (
	"net/netip"
	"sync"
	"time"
)

// Limits tune the brute-force protection. Zero fields use the defaults. Every per-source limit
// counts an IPv6 source by its /64 (see sourceKey): a single host usually owns a whole /64.
type Limits struct {
	IPFailures     int           // failed attempts per source and window (default 30)
	UserFailures   int           // failed attempts per Ferret user and window, only after proof of possession (default 10)
	Window         time.Duration // counting window (default 10m)
	Lockout        time.Duration // first lockout; doubles per repeated lockout up to 1h (default 5m)
	ApprovalsPerIP int           // browser logins started per source and window (default 10)
	ApprovalsTotal int           // browser logins started in total per window, as a token bucket (default 300)
	// Concurrent pending browser logins (default 3 per source, 64 in total). Only a connection
	// holding such a slot gets its handshake deadline extended to the approval's lifetime.
	MaxPendingApprovalsPerIP int
	MaxPendingApprovals      int
	MaxUnauthPerIP           int           // concurrent unauthenticated connections per source (default 16)
	MaxUnauth                int           // concurrent unauthenticated connections in total (default 512)
	HandshakeTimeout         time.Duration // key exchange + authentication (default 30s, extended for browser approvals)
}

func (l Limits) withDefaults() Limits {
	if l.IPFailures <= 0 {
		l.IPFailures = 30
	}
	if l.UserFailures <= 0 {
		l.UserFailures = 10
	}
	if l.Window <= 0 {
		l.Window = 10 * time.Minute
	}
	if l.Lockout <= 0 {
		l.Lockout = 5 * time.Minute
	}
	if l.ApprovalsPerIP <= 0 {
		l.ApprovalsPerIP = 10
	}
	if l.ApprovalsTotal <= 0 {
		l.ApprovalsTotal = 300
	}
	if l.MaxPendingApprovalsPerIP <= 0 {
		l.MaxPendingApprovalsPerIP = 3
	}
	if l.MaxPendingApprovals <= 0 {
		l.MaxPendingApprovals = 64
	}
	if l.MaxUnauthPerIP <= 0 {
		l.MaxUnauthPerIP = 16
	}
	if l.MaxUnauth <= 0 {
		l.MaxUnauth = 512
	}
	if l.HandshakeTimeout <= 0 {
		l.HandshakeTimeout = 30 * time.Second
	}
	return l
}

const maxLockout = time.Hour

// limiter counts failures per key in a fixed window and locks the key out progressively.
type limiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	lockout time.Duration
	now     func() time.Time
	m       map[string]*lentry
}

type lentry struct {
	start   time.Time
	count   int
	until   time.Time // locked until
	strikes int
	last    time.Time
}

func newLimiter(max int, window, lockout time.Duration, now func() time.Time) *limiter {
	return &limiter{max: max, window: window, lockout: lockout, now: now, m: map[string]*lentry{}}
}

// blocked reports whether key is locked out.
func (l *limiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[key]
	return e != nil && l.now().Before(e.until)
}

// fail records a failure and reports whether key is now locked.
func (l *limiter) fail(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.prune(now)
	e := l.m[key]
	if e == nil {
		e = &lentry{start: now}
		l.m[key] = e
	}
	e.last = now
	if now.Sub(e.start) >= l.window {
		e.start, e.count = now, 0
	}
	e.count++
	if e.count >= l.max {
		d := l.lockout << min(e.strikes, 8)
		if d > maxLockout || d <= 0 {
			d = maxLockout
		}
		e.until = now.Add(d)
		e.strikes++
		e.start, e.count = now, 0
		return true
	}
	return now.Before(e.until)
}

func (l *limiter) prune(now time.Time) {
	if len(l.m) < 50000 {
		return
	}
	for k, e := range l.m {
		if now.After(e.until) && now.Sub(e.last) > l.window+maxLockout {
			delete(l.m, k)
		}
	}
	if len(l.m) >= 50000 {
		// still full: forget the entries that are not locked
		for k, e := range l.m {
			if now.After(e.until) {
				delete(l.m, k)
			}
		}
	}
}

// sourceKey is the unit all per-source limits count in: the address for IPv4 and the /64 for
// IPv6 (a client usually controls its whole /64 and could rotate addresses within it).
func sourceKey(ip netip.Addr) netip.Addr {
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return ip
}

// bucket is a token bucket refilled at max tokens per window.
type bucket struct {
	mu     sync.Mutex
	max    float64
	tokens float64
	rate   float64 // tokens per second
	last   time.Time
	now    func() time.Time
}

func newBucket(max int, window time.Duration, now func() time.Time) *bucket {
	return &bucket{max: float64(max), tokens: float64(max), rate: float64(max) / window.Seconds(), last: now(), now: now}
}

// take consumes one token if available.
func (b *bucket) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if d := now.Sub(b.last).Seconds(); d > 0 {
		b.tokens = min(b.max, b.tokens+d*b.rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// slots counts concurrent holders per key and in total.
type slots struct {
	mu          sync.Mutex
	perKey, all int
	m           map[netip.Addr]int
	total       int
}

func newSlots(perKey, all int) *slots {
	return &slots{perKey: perKey, all: all, m: map[netip.Addr]int{}}
}

func (s *slots) acquire(k netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[k] >= s.perKey || s.total >= s.all {
		return false
	}
	s.m[k]++
	s.total++
	return true
}

func (s *slots) release(k netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[k]--; s.m[k] <= 0 {
		delete(s.m, k)
	}
	s.total--
}
