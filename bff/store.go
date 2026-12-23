package bff

import (
	"context"
	"crypto/subtle"
	"errors"
	"sync"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

var ErrStore = errors.New("bff: session store rejected operation")

// Transaction is trusted, short-lived server state. Do not log it.
type Transaction struct {
	Provider, ReturnTo            string
	Previous, BrowserProof, Nonce oauthclient.Secret
	Verifier                      oauthclient.Secret
	Binding                       oauthclient.AuthorizationContext
	Until                         time.Time
}

// Session never carries a plaintext OAuth credential. Store records are
// trusted internal data, not suitable for HTTP responses or logs.
type Session struct {
	Issuer, Subject, ID                         string
	Scope                                       tenant.Scope
	CSRF                                        oauthclient.Secret
	SealedAccess                                []byte
	Absolute, AccessExpiry, IdleExpiry, Rotated time.Time
}

// Store must consume transactions atomically only when the browser proof
// matches, replace sessions atomically, and never return an expired session.
// Use applies idle expiry and optional rotation atomically. Delete is
// idempotent. A dependency error must not be interpreted as authentication.
type Store interface {
	Begin(context.Context, string, Transaction, time.Time) error
	Take(context.Context, string, string, time.Time) (Transaction, error)
	Replace(context.Context, string, string, Session, time.Time) error
	Use(context.Context, string, string, time.Time, time.Duration, time.Duration) (Session, bool, error)
	End(context.Context, string, string, time.Time) (Session, error)
}

// Memory is bounded, process-local storage for one laboratory instance only.
// It is deliberately not an HA or durable implementation.
type Memory struct {
	mu  sync.Mutex
	max int
	t   map[string]Transaction
	s   map[string]Session
}

func NewLabMemory(max int) (*Memory, error) {
	if max < 1 || max > 10000 {
		return nil, ErrStore
	}
	return &Memory{max: max, t: make(map[string]Transaction), s: make(map[string]Session)}, nil
}

func (m *Memory) sweep(now time.Time) {
	for k, v := range m.t {
		if !now.Before(v.Until) {
			delete(m.t, k)
		}
	}
	for k, v := range m.s {
		if expired(v, now) {
			delete(m.s, k)
		}
	}
}

func expired(v Session, now time.Time) bool {
	return !now.Before(v.Absolute) || !now.Before(v.AccessExpiry) || !now.Before(v.IdleExpiry)
}
func equal(a, b string) bool          { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func usable(ctx context.Context) bool { return ctx != nil && ctx.Err() == nil }

func (m *Memory) Begin(ctx context.Context, state string, t Transaction, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !usable(ctx) {
		return ErrStore
	}
	m.sweep(now)
	if len(m.t) >= m.max || state == "" || t.BrowserProof.Empty() || !now.Before(t.Until) {
		return ErrStore
	}
	if _, ok := m.t[state]; ok {
		return ErrStore
	}
	m.t[state] = t
	return nil
}
func (m *Memory) Take(ctx context.Context, state, proof string, now time.Time) (Transaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.t[state]
	if !usable(ctx) || !ok || !now.Before(v.Until) || !equal(v.BrowserProof.Reveal(), proof) {
		return Transaction{}, ErrStore
	}
	delete(m.t, state)
	return v, nil
}
func (m *Memory) Replace(ctx context.Context, old, next string, s Session, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !usable(ctx) || next == "" || old == next || expired(s, now) {
		return ErrStore
	}
	m.sweep(now)
	if _, ok := m.s[next]; ok {
		return ErrStore
	}
	if _, replaces := m.s[old]; (old != "" && !replaces) || (!replaces && len(m.s) >= m.max) {
		return ErrStore
	}
	s.SealedAccess = append([]byte(nil), s.SealedAccess...)
	delete(m.s, old)
	m.s[next] = s
	return nil
}
func (m *Memory) Use(ctx context.Context, id, next string, now time.Time, idle, rotate time.Duration) (Session, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.s[id]
	if !usable(ctx) || !ok {
		return Session{}, false, ErrStore
	}
	if expired(s, now) {
		delete(m.s, id)
		return Session{}, false, ErrStore
	}
	rotated := rotate > 0 && !now.Before(s.Rotated.Add(rotate))
	if rotated {
		if _, exists := m.s[next]; exists || next == "" || next == id {
			return Session{}, false, ErrStore
		}
		delete(m.s, id)
		id = next
		s.Rotated = now
	}
	s.IdleExpiry = now.Add(idle)
	m.s[id] = s
	s.SealedAccess = append([]byte(nil), s.SealedAccess...)
	return s, rotated, nil
}
func (m *Memory) End(ctx context.Context, id, csrf string, now time.Time) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.s[id]
	if !usable(ctx) || !ok || expired(s, now) || !equal(s.CSRF.Reveal(), csrf) {
		return Session{}, ErrStore
	}
	delete(m.s, id)
	s.SealedAccess = nil
	return s, nil
}
