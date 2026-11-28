package auth

import (
	"context"
	"sync"
	"time"
)

// Limiter is a token bucket per key (e.g. "ip:203.0.113.9"). It is in-memory: limits reset on
// restart, which is acceptable for brute-force protection on a single node.
type Limiter struct {
	mu    sync.Mutex
	rate  float64 // tokens per second
	burst float64
	m     map[string]*bucket
	now   func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewLimiter allows burst requests and refills perMinute tokens per minute.
func NewLimiter(perMinute, burst int, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{rate: float64(perMinute) / 60, burst: float64(burst), m: map[string]*bucket{}, now: now}
}

// Allow consumes one token for key.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) > 100000 {
			l.gcLocked(now)
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *Limiter) gcLocked(now time.Time) {
	for k, b := range l.m {
		if now.Sub(b.last) > 10*time.Minute {
			delete(l.m, k)
		}
	}
}

// Lockout implements progressive lockout: after Threshold consecutive failures for a key the key is
// locked for Base, doubling with every further failure up to Max. A success resets the key.
type Lockout struct {
	mu        sync.Mutex
	Threshold int
	Base, Max time.Duration
	m         map[string]*lockState
	now       func() time.Time
}

type lockState struct {
	failures int
	until    time.Time
	last     time.Time
}

func NewLockout(threshold int, base, max time.Duration, now func() time.Time) *Lockout {
	if now == nil {
		now = time.Now
	}
	return &Lockout{Threshold: threshold, Base: base, Max: max, m: map[string]*lockState{}, now: now}
}

// Locked reports whether key is currently locked and for how long.
func (l *Lockout) Locked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.m[key]
	if !ok {
		return false, 0
	}
	now := l.now()
	if now.Before(s.until) {
		return true, s.until.Sub(now)
	}
	return false, 0
}

// Fail records a failure and returns the new lock duration (0 if not locked).
func (l *Lockout) Fail(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	s, ok := l.m[key]
	if !ok {
		s = &lockState{}
		l.m[key] = s
	}
	// failures decay after a day without attempts
	if now.Sub(s.last) > 24*time.Hour {
		s.failures = 0
	}
	if !ok && len(l.m) > 100000 {
		for k, v := range l.m {
			if now.Sub(v.last) > 24*time.Hour && !now.Before(v.until) {
				delete(l.m, k)
			}
		}
	}
	s.failures++
	s.last = now
	if s.failures < l.Threshold {
		return 0
	}
	d := l.Base << uint(s.failures-l.Threshold)
	if d > l.Max || d <= 0 {
		d = l.Max
	}
	s.until = now.Add(d)
	return d
}

// Reset clears key after a successful authentication.
func (l *Lockout) Reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}

// Throttle slows a key down instead of locking it: after Threshold failures (decaying after Window
// without failures) every attempt is delayed by Base, doubling per further failure up to Max. It is
// the global per-account ceiling for web logins: nobody can lock somebody else's account with it.
type Throttle struct {
	mu        sync.Mutex
	Threshold int
	Base, Max time.Duration
	Window    time.Duration
	m         map[string]*lockState
	now       func() time.Time
}

// NewThrottle creates a Throttle.
func NewThrottle(threshold int, base, max, window time.Duration, now func() time.Time) *Throttle {
	if now == nil {
		now = time.Now
	}
	return &Throttle{Threshold: threshold, Base: base, Max: max, Window: window, m: map[string]*lockState{}, now: now}
}

// Fail records a failure for key.
func (t *Throttle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	s, ok := t.m[key]
	if !ok {
		if len(t.m) > 100000 {
			for k, v := range t.m {
				if now.Sub(v.last) > t.Window {
					delete(t.m, k)
				}
			}
		}
		s = &lockState{}
		t.m[key] = s
	}
	if now.Sub(s.last) > t.Window {
		s.failures = 0
	}
	s.failures++
	s.last = now
}

// Delay returns how long the next attempt for key has to wait (0 = no delay).
func (t *Throttle) Delay(key string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[key]
	if !ok || t.now().Sub(s.last) > t.Window || s.failures < t.Threshold {
		return 0
	}
	n := s.failures - t.Threshold
	if n > 30 {
		n = 30
	}
	d := t.Base << uint(n)
	if d > t.Max || d <= 0 {
		d = t.Max
	}
	return d
}

// sleepCtx waits for d or until ctx is done.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-tm.C:
		return nil
	}
}
