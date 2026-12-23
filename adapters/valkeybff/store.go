package valkeybff

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/bff"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

type row struct {
	SID, CSRF                       string
	Aliases                         []string
	Generation                      uint64
	Absolute, Idle, Access, Rotated time.Time
	Sealed                          []byte
	Link                            *federatedLink `json:",omitempty"`
}
type metadata struct {
	ID, Issuer, Subject, CSRF string
	Scope                     tenant.Scope
	Access                    []byte
}

func handle(s string) bool {
	if len(s) != 43 {
		return false
	}
	_, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return e == nil
}
func digest(s string) string    { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }
func (v row) expiry() time.Time { return min(v.Absolute, v.Idle, v.Access) }
func min(a time.Time, rest ...time.Time) time.Time {
	for _, b := range rest {
		if b.Before(a) {
			a = b
		}
	}
	return a
}
func (r *realm) clean(now time.Time) {
	for id, v := range r.Sessions {
		if !now.Before(v.expiry()) {
			delete(r.Sessions, id)
		}
	}
	for id, v := range r.Transactions {
		if !now.Before(v.Until) {
			delete(r.Transactions, id)
		}
	}
}
func (r *realm) byHandle(h string) (string, row, bool) {
	for id, v := range r.Sessions {
		if v.SID == h {
			return id, v, true
		}
		for _, alias := range v.Aliases {
			if alias == h {
				return id, v, true
			}
		}
	}
	return "", row{}, false
}
func (s *Store) aad(id string, g uint64) []byte {
	return []byte(s.key + ":metadata:" + id + ":" + strconv.FormatUint(g, 10))
}
func (s *Store) seal(ctx context.Context, v bff.Session, g uint64) ([]byte, error) {
	raw, e := json.Marshal(metadata{v.ID, v.Issuer, v.Subject, v.CSRF.Reveal(), v.Scope, v.SealedAccess})
	if e != nil || len(v.SealedAccess) == 0 || len(raw) > maxRecord {
		clear(raw)
		return nil, bff.ErrStore
	}
	defer clear(raw)
	out, e := s.cfg.MetadataProtector.Protect(ctx, s.aad(digest(v.ID), g), raw)
	if e != nil || len(out) == 0 || len(out) > maxRecord {
		return nil, bff.ErrStore
	}
	return out, nil
}
func (s *Store) open(ctx context.Context, id string, r row) (bff.Session, error) {
	if len(r.Sealed) == 0 || len(r.Sealed) > maxRecord || r.Generation == 0 {
		return bff.Session{}, bff.ErrStore
	}
	raw, e := s.cfg.MetadataProtector.Open(ctx, s.aad(id, r.Generation), r.Sealed)
	defer clear(raw)
	var m metadata
	if e != nil || len(raw) > maxRecord || json.Unmarshal(raw, &m) != nil || !handle(m.ID) || digest(m.ID) != id ||
		!handle(m.CSRF) || !hmac.Equal([]byte(digest(m.CSRF)), []byte(r.CSRF)) || len(m.Access) == 0 {
		return bff.Session{}, bff.ErrStore
	}
	return bff.Session{ID: m.ID, Issuer: m.Issuer, Subject: m.Subject, CSRF: oauthclient.NewSecret(m.CSRF), Scope: m.Scope, SealedAccess: m.Access, Absolute: r.Absolute, IdleExpiry: r.Idle, AccessExpiry: r.Access, Rotated: r.Rotated}, nil
}

func (*Store) Begin(context.Context, string, bff.Transaction, time.Time) error { return bff.ErrStore }
func (*Store) Take(context.Context, string, string, time.Time) (bff.Transaction, error) {
	return bff.Transaction{}, bff.ErrStore
}

func (s *Store) BeginSealed(ctx context.Context, state, proof string, value []byte, until time.Time) error {
	if !handle(state) || !handle(proof) || len(value) == 0 || len(value) > maxRecord {
		return bff.ErrStore
	}
	return s.transact(ctx, false, func(_ context.Context, r *realm, now time.Time) (time.Time, error) {
		r.clean(now)
		k := digest(state)
		if _, ok := r.Transactions[k]; ok || len(r.Transactions) >= s.cfg.Capacity || !now.Before(until) || until.After(now.Add(10*time.Minute)) {
			return time.Time{}, bff.ErrStore
		}
		r.Transactions[k] = transaction{digest(proof), value, until}
		return until, nil
	})
}
func (s *Store) TakeSealed(ctx context.Context, state, proof string) ([]byte, error) {
	if !handle(state) || !handle(proof) {
		return nil, bff.ErrStore
	}
	var out []byte
	err := s.transact(ctx, false, func(_ context.Context, r *realm, now time.Time) (time.Time, error) {
		k := digest(state)
		v, ok := r.Transactions[k]
		if !ok || !now.Before(v.Until) || !hmac.Equal([]byte(v.Proof), []byte(digest(proof))) {
			return time.Time{}, bff.ErrStore
		}
		out = v.Data
		delete(r.Transactions, k)
		return v.Until, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
func (s *Store) Replace(ctx context.Context, old, next string, v bff.Session, _ time.Time) error {
	return s.replace(ctx, old, next, v, nil)
}
func (s *Store) replace(ctx context.Context, old, next string, v bff.Session, link *federatedLink) error {
	if !handle(next) || !handle(v.ID) || !handle(v.CSRF.Reveal()) || (old != "" && !handle(old)) || old == next {
		return bff.ErrStore
	}
	return s.transact(ctx, false, func(ctx context.Context, r *realm, now time.Time) (time.Time, error) {
		r.clean(now)
		id, h := digest(v.ID), digest(next)
		candidate := row{SID: h, CSRF: digest(v.CSRF.Reveal()), Generation: 1, Absolute: v.Absolute, Idle: min(v.IdleExpiry, now.Add(s.cfg.IdleCeiling), v.Absolute, v.AccessExpiry), Access: v.AccessExpiry, Rotated: now, Link: link}
		if !now.Before(candidate.expiry()) || v.Absolute.After(now.Add(24*time.Hour)) {
			return time.Time{}, bff.ErrStore
		}
		if _, _, ok := r.byHandle(h); ok {
			return time.Time{}, bff.ErrStore
		}
		if _, ok := r.Sessions[id]; ok {
			return time.Time{}, bff.ErrStore
		}
		if !r.allow(link) {
			return time.Time{}, bff.ErrStore
		}
		expiry := candidate.expiry()
		if old != "" {
			k, prior, ok := r.byHandle(digest(old))
			if !ok || prior.SID != digest(old) {
				return time.Time{}, bff.ErrStore
			}
			expiry = min(expiry, prior.expiry())
			delete(r.Sessions, k)
		}
		if len(r.Sessions) >= s.cfg.Capacity {
			return time.Time{}, bff.ErrStore
		}
		var e error
		candidate.Sealed, e = s.seal(ctx, v, 1)
		if e != nil {
			return time.Time{}, e
		}
		r.Sessions[id] = candidate
		return expiry, nil
	})
}
func (s *Store) Admit(ctx context.Context, id, sid string) error {
	if !handle(id) || !handle(sid) {
		return bff.ErrStore
	}
	return s.transact(ctx, false, func(_ context.Context, r *realm, now time.Time) (time.Time, error) {
		v, ok := r.Sessions[digest(id)]
		if !ok || v.SID != digest(sid) || !now.Before(v.expiry()) {
			return time.Time{}, bff.ErrStore
		}
		return v.expiry(), nil
	})
}

func (s *Store) Use(ctx context.Context, id, next string, _ time.Time, idle, rotate time.Duration) (bff.Session, bool, error) {
	if !handle(id) || idle <= 0 || idle > s.cfg.IdleCeiling || rotate < 0 {
		return bff.Session{}, false, bff.ErrStore
	}
	var out bff.Session
	var rotated bool
	err := s.transact(ctx, false, func(ctx context.Context, r *realm, now time.Time) (time.Time, error) {
		h := digest(id)
		key, v, ok := r.byHandle(h)
		if !ok || v.SID != h || !now.Before(v.expiry()) {
			return time.Time{}, bff.ErrStore
		}
		deadline := v.expiry()
		var e error
		out, e = s.open(ctx, key, v)
		if e != nil {
			return time.Time{}, e
		}
		if rotate > 0 && !now.Before(v.Rotated.Add(rotate)) {
			if !handle(next) {
				return time.Time{}, bff.ErrStore
			}
			nh := digest(next)
			if _, _, exists := r.byHandle(nh); exists {
				return time.Time{}, bff.ErrStore
			}
			v.Aliases = append(v.Aliases, v.SID)
			if len(v.Aliases) > 7 {
				v.Aliases = v.Aliases[len(v.Aliases)-7:]
			}
			v.SID, v.Rotated, v.Generation = nh, now, v.Generation+1
			v.Sealed, e = s.seal(ctx, out, v.Generation)
			if e != nil {
				return time.Time{}, e
			}
			out.Rotated, rotated = now, true
		}
		v.Idle = min(now.Add(idle), v.Absolute, v.Access)
		out.IdleExpiry = v.Idle
		r.Sessions[key] = v
		return min(deadline, v.expiry()), nil
	})
	if err != nil {
		return bff.Session{}, false, err
	}
	return out, rotated, nil
}

func (s *Store) End(ctx context.Context, id, csrf string, _ time.Time) (bff.Session, error) {
	out, e := s.end(ctx, id, csrf, false)
	return out.Session, e
}
func (s *Store) end(ctx context.Context, id, csrf string, federated bool) (bff.FederatedClosure, error) {
	if !handle(id) || !handle(csrf) {
		return bff.FederatedClosure{}, bff.ErrStore
	}
	var key string
	var saved row
	err := s.transact(ctx, false, func(_ context.Context, r *realm, now time.Time) (time.Time, error) {
		var ok bool
		key, saved, ok = r.byHandle(digest(id))
		if !ok || !now.Before(saved.expiry()) || !hmac.Equal([]byte(saved.CSRF), []byte(digest(csrf))) {
			return time.Time{}, bff.ErrStore
		}
		delete(r.Sessions, key)
		return time.Time{}, nil
	})
	if err != nil {
		return bff.FederatedClosure{}, err
	}
	var out bff.FederatedClosure
	if federated && saved.Link != nil {
		out.Linked, out.Revocable, out.Client = true, saved.Link.Revocable, saved.Link.Client
	}
	// Invalidation is already committed: custody failure cannot undo local logout.
	c, stop := context.WithTimeout(ctx, s.cfg.Timeout)
	defer stop()
	out.Session, _ = s.open(c, key, saved)
	if !out.Linked || !out.Revocable {
		clear(out.Session.SealedAccess)
		out.Session.SealedAccess = nil
	}
	out.Session.CSRF = oauthclient.Secret{}
	return out, nil
}

func (s *Store) Change(ctx context.Context, old, next, csrf string, v bff.Session) error {
	if !handle(old) || !handle(next) || !handle(v.ID) || !handle(csrf) || !handle(v.CSRF.Reveal()) {
		return bff.ErrStore
	}
	return s.transact(ctx, false, func(ctx context.Context, r *realm, now time.Time) (time.Time, error) {
		id, h := digest(v.ID), digest(old)
		prior, ok := r.Sessions[id]
		if !ok || prior.SID != h || !now.Before(prior.expiry()) || !now.Before(v.AccessExpiry) {
			return time.Time{}, bff.ErrStore
		}
		nh := digest(next)
		if _, _, exists := r.byHandle(nh); exists {
			return time.Time{}, bff.ErrStore
		}
		previous, e := s.open(ctx, id, prior)
		if e != nil || !hmac.Equal([]byte(previous.CSRF.Reveal()), []byte(csrf)) || hmac.Equal([]byte(csrf), []byte(v.CSRF.Reveal())) ||
			previous.Issuer != v.Issuer || previous.Subject != v.Subject || previous.Scope.CallerID != v.Scope.CallerID {
			return time.Time{}, bff.ErrStore
		}
		deadline := prior.expiry()
		prior.Aliases = nil
		prior.SID, prior.CSRF, prior.Access, prior.Rotated, prior.Generation = nh, digest(v.CSRF.Reveal()), v.AccessExpiry, now, prior.Generation+1
		prior.Sealed, e = s.seal(ctx, v, prior.Generation)
		if e != nil {
			return time.Time{}, e
		}
		if prior.Link != nil {
			prior.Link.Revocable = false
		}
		r.Sessions[id] = prior
		return min(deadline, prior.expiry()), nil
	})
}
func (s *Store) Maintain(ctx context.Context, id string, f func(context.Context, bff.Session) (bff.Session, error)) error {
	if !handle(id) || f == nil {
		return bff.ErrStore
	}
	k := digest(id)
	if s.sessionCAS {
		return s.maintainHash(ctx, k, f)
	}
	return s.transact(ctx, false, func(ctx context.Context, r *realm, now time.Time) (time.Time, error) {
		prior, ok := r.Sessions[k]
		if !ok || !now.Before(prior.expiry()) {
			return time.Time{}, bff.ErrStore
		}
		next, err := s.maintainRow(ctx, k, prior, f)
		if err != nil {
			return time.Time{}, err
		}
		r.Sessions[k] = next
		return next.expiry(), nil
	})
}

func (s *Store) maintainRow(ctx context.Context, k string, prior row, f func(context.Context, bff.Session) (bff.Session, error)) (row, error) {
	v, e := s.open(ctx, k, prior)
	if e != nil {
		return row{}, e
	}
	next, e := f(ctx, v)
	if e != nil || len(next.SealedAccess) == 0 {
		return row{}, bff.ErrStore
	}
	v.SealedAccess = next.SealedAccess
	prior.Generation++
	prior.Sealed, e = s.seal(ctx, v, prior.Generation)
	if e != nil {
		return row{}, e
	}
	return prior, nil
}
