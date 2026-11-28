package sshd

import (
	"sync"
	"time"
)

// Limits tune the brute-force protection. Zero fields use the defaults.
type Limits struct {
	IPFailures       int           // failed attempts per source IP and window (default 30)
	UserFailures     int           // failed attempts per Ferret user and window (default 10)
	Window           time.Duration // counting window (default 10m)
	Lockout          time.Duration // first lockout; doubles per repeated lockout up to 1h (default 5m)
	ApprovalsPerIP   int           // browser confirmations started per IP and window (default 10)
	MaxUnauthPerIP   int           // concurrent unauthenticated connections per IP (default 16)
	MaxUnauth        int           // concurrent unauthenticated connections in total (default 512)
	HandshakeTimeout time.Duration // key exchange + authentication (default 30s, extended for browser approvals)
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
