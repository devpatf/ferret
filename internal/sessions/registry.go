// Package sessions tracks live sessions and provides a fan-out for live viewing.
package sessions

import (
	"sort"
	"sync"

	"github.com/devpatf/ferret/internal/core"
)

// Registry implements core.SessionRegistry.
type Registry struct {
	mu sync.RWMutex
	m  map[string]core.LiveSession
}

func NewRegistry() *Registry { return &Registry{m: map[string]core.LiveSession{}} }

var _ core.SessionRegistry = (*Registry)(nil)

func (r *Registry) Register(s core.LiveSession) {
	r.mu.Lock()
	r.m[s.Info().ID] = s
	r.mu.Unlock()
}

func (r *Registry) Unregister(id string) {
	r.mu.Lock()
	delete(r.m, id)
	r.mu.Unlock()
}

func (r *Registry) Get(id string) (core.LiveSession, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.m[id]
	return s, ok
}

func (r *Registry) List() []core.LiveSession {
	r.mu.RLock()
	out := make([]core.LiveSession, 0, len(r.m))
	for _, s := range r.m {
		out = append(out, s)
	}
	r.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Info().StartedAt.After(out[j].Info().StartedAt) })
	return out
}

// TerminateUser terminates all live sessions of a user (e.g. after deprovisioning). Returns ids.
func (r *Registry) TerminateUser(userID, reason string) []string {
	var ids []string
	for _, s := range r.List() {
		if s.Info().UserID == userID {
			if s.Terminate(reason) == nil {
				ids = append(ids, s.Info().ID)
			}
		}
	}
	return ids
}

// Fanout broadcasts terminal output to live viewers. Slow viewers drop data rather than blocking
// the session (the recording, not the live view, is the source of truth).
type Fanout struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

func NewFanout() *Fanout { return &Fanout{subs: map[chan []byte]struct{}{}} }

func (f *Fanout) Publish(p []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.subs) == 0 {
		return
	}
	b := append([]byte(nil), p...)
	for ch := range f.subs {
		select {
		case ch <- b:
		default:
		}
	}
}

func (f *Fanout) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, 256)
	f.mu.Lock()
	f.subs[ch] = struct{}{}
	f.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			f.mu.Lock()
			_, open := f.subs[ch]
			delete(f.subs, ch)
			f.mu.Unlock()
			if open { // Close may already have closed it
				close(ch)
			}
		})
	}
}

// Close ends all subscriptions.
func (f *Fanout) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ch := range f.subs {
		delete(f.subs, ch)
		close(ch)
	}
}
