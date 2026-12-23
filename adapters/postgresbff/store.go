// Package postgresbff implements the optional, one-authoritative-writer BFF
// session profile. It does not authorize users or establish database HA.
package postgresbff

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/bff"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

// Initialize is an explicit migration step for a migration identity. The
// application role should have only schema USAGE and table DML privileges.
//
//go:embed schema.sql
var schema string

func Initialize(ctx context.Context, p *pgxpool.Pool) error {
	if ctx == nil || p == nil {
		return bff.ErrConfig
	}
	if _, err := p.Exec(ctx, schema); err != nil {
		return bff.ErrStore
	}
	return nil
}

type Config struct {
	Pool *pgxpool.Pool
	// Namespace and externally issued Epoch must match across the instances.
	// A recovery with unverified history must start with a never-reused Epoch.
	Namespace, Epoch string
	// Writer identifies the actual authoritative destination selected in Pool.
	// Continuity must accredit that binding independently of this database.
	Writer            string
	Continuity        bff.ContinuityAuthority
	MetadataProtector oauthclient.KeyProtector
	// FederationIndexKey is stable and identical across serving replicas in the
	// epoch. Never rotate it in place or reuse it for another purpose.
	FederationIndexKey oauthclient.Secret
	Capacity           int
	Timeout            time.Duration
	IdleCeiling        time.Duration
}

type Store struct {
	cfg   Config
	realm string
}

var _ bff.EnterpriseStore = (*Store)(nil)

func New(c Config) (*Store, error) {
	if c.Pool == nil || !label(c.Namespace) || !label(c.Epoch) || !label(c.Writer) || c.Continuity == nil || c.MetadataProtector == nil ||
		(!c.FederationIndexKey.Empty() && len(c.FederationIndexKey.Reveal()) < 32) || c.Capacity < 1 || c.Capacity > 10000 || c.Timeout <= 0 || c.Timeout > 30*time.Second ||
		c.IdleCeiling <= 0 || c.IdleCeiling > 24*time.Hour {
		return nil, bff.ErrConfig
	}
	return &Store{cfg: c, realm: c.Namespace + ":" + c.Epoch}, nil
}
func label(x string) bool {
	if len(x) < 1 || len(x) > 96 {
		return false
	}
	for _, c := range x {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", c) {
			return false
		}
	}
	return true
}
func handle(x string) bool {
	if len(x) != 43 {
		return false
	}
	_, e := base64.RawURLEncoding.Strict().DecodeString(x)
	return e == nil
}
func digest(x string) []byte { h := sha256.Sum256([]byte(x)); return h[:] }
func (s *Store) tx(ctx context.Context, f func(context.Context, pgx.Tx, time.Time) error) (err error) {
	if ctx == nil {
		return bff.ErrStore
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	guard, acquireErr := s.cfg.Continuity.Acquire(ctx, bff.ContinuityScope{
		Namespace: s.cfg.Namespace, Epoch: s.cfg.Epoch, Writer: s.cfg.Writer,
	})
	if acquireErr != nil || guard == nil {
		return bff.ErrContinuityUnaccredited
	}
	outcome := bff.ContinuityNotCommitted
	defer func() {
		if guard.Finish(outcome) != nil {
			if outcome == bff.ContinuityNotCommitted {
				err = bff.ErrContinuityUnaccredited
			} else {
				err = bff.ErrWriteUncertain
			}
		}
	}()
	if ctx.Err() != nil {
		return bff.ErrStore
	}
	t, e := s.cfg.Pool.BeginTx(ctx, pgx.TxOptions{})
	if e != nil {
		return bff.ErrStore
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.Timeout)
		defer stop()
		_ = t.Rollback(cleanup)
	}()
	if _, e = t.Exec(ctx, "SET LOCAL synchronous_commit = on"); e != nil {
		return bff.ErrStore
	}
	// Bound write/cleanup operations and ordering within one application epoch.
	// No remote protocol operation runs inside this transaction.
	if _, e = t.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 418551))", s.realm); e != nil {
		return bff.ErrStore
	}
	var now time.Time
	var recovery bool
	if e = t.QueryRow(ctx, "SELECT clock_timestamp(), pg_is_in_recovery()").Scan(&now, &recovery); e != nil || recovery {
		return bff.ErrStore
	}
	if s.FederationReady() && s.verifyFederationKey(ctx, t) != nil {
		return bff.ErrStore
	}
	if e = f(ctx, t, now); e != nil {
		return bff.ErrStore
	}
	// Any unknown commit result is passed to the authority; do not retry.
	outcome = bff.ContinuityResultUncertain
	if e = t.Commit(ctx); e != nil {
		if errors.Is(e, pgx.ErrTxCommitRollback) {
			outcome = bff.ContinuityNotCommitted
			return bff.ErrStore
		}
		return bff.ErrWriteUncertain
	}
	outcome = bff.ContinuityCommitted
	return nil
}
func (s *Store) cleanup(ctx context.Context, t pgx.Tx, now time.Time) error {
	if _, e := t.Exec(ctx, "DELETE FROM ybf_bff_v1.transactions WHERE realm=$1 AND until_at<=$2", s.realm, now); e != nil {
		return e
	}
	_, e := t.Exec(ctx, "DELETE FROM ybf_bff_v1.sessions WHERE realm=$1 AND least(absolute_at,idle_at,access_at)<=$2", s.realm, now)
	return e
}

// The enterprise Handler never sends plaintext Transactions to Store.
func (s *Store) Begin(context.Context, string, bff.Transaction, time.Time) error { return bff.ErrStore }
func (s *Store) Take(context.Context, string, string, time.Time) (bff.Transaction, error) {
	return bff.Transaction{}, bff.ErrStore
}

func (s *Store) BeginSealed(ctx context.Context, state, proof string, data []byte, until time.Time) error {
	if !handle(state) || !handle(proof) || len(data) == 0 || len(data) > 512<<10 {
		return bff.ErrStore
	}
	return s.tx(ctx, func(ctx context.Context, t pgx.Tx, now time.Time) error {
		if !now.Before(until) || until.After(now.Add(10*time.Minute)) || s.cleanup(ctx, t, now) != nil {
			return bff.ErrStore
		}
		var n int
		if e := t.QueryRow(ctx, "SELECT count(*) FROM ybf_bff_v1.transactions WHERE realm=$1", s.realm).Scan(&n); e != nil || n >= s.cfg.Capacity {
			return bff.ErrStore
		}
		_, e := t.Exec(ctx, "INSERT INTO ybf_bff_v1.transactions VALUES ($1,$2,$3,$4,$5)", s.realm, digest(state), digest(proof), until, data)
		return e
	})
}
func (s *Store) TakeSealed(ctx context.Context, state, proof string) (out []byte, err error) {
	if !handle(state) || !handle(proof) {
		return nil, bff.ErrStore
	}
	err = s.tx(ctx, func(ctx context.Context, t pgx.Tx, now time.Time) error {
		return t.QueryRow(ctx, "DELETE FROM ybf_bff_v1.transactions WHERE realm=$1 AND state=$2 AND proof=$3 AND until_at>$4 RETURNING sealed", s.realm, digest(state), digest(proof), now).Scan(&out)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

type metadata struct {
	ID, Issuer, Subject, CSRF string
	Scope                     tenant.Scope
	Access                    []byte
}
type row struct {
	logical, sid, sealed, csrf      []byte
	generation                      int64
	absolute, idle, access, rotated time.Time
}

func (s *Store) aad(logical []byte, generation int64) []byte {
	return []byte("yuyaiq.bff.metadata.v1:" + s.realm + ":" + base64.RawURLEncoding.EncodeToString(logical) + ":" + strconv.FormatInt(generation, 10))
}
func (s *Store) seal(ctx context.Context, v bff.Session, generation int64) ([]byte, error) {
	d, e := json.Marshal(metadata{v.ID, v.Issuer, v.Subject, v.CSRF.Reveal(), v.Scope, v.SealedAccess})
	if e != nil {
		return nil, bff.ErrStore
	}
	defer clear(d)
	return s.cfg.MetadataProtector.Protect(ctx, s.aad(digest(v.ID), generation), d)
}
func (s *Store) open(ctx context.Context, r row) (bff.Session, error) {
	d, e := s.cfg.MetadataProtector.Open(ctx, s.aad(r.logical, r.generation), r.sealed)
	defer clear(d)
	var m metadata
	if e != nil || len(d) > 512<<10 || json.Unmarshal(d, &m) != nil || !handle(m.ID) || !bytes.Equal(r.logical, digest(m.ID)) || !handle(m.CSRF) || !bytes.Equal(r.csrf, digest(m.CSRF)) || len(m.Access) == 0 {
		return bff.Session{}, bff.ErrStore
	}
	return bff.Session{ID: m.ID, Issuer: m.Issuer, Subject: m.Subject, CSRF: oauthclient.NewSecret(m.CSRF), Scope: m.Scope, SealedAccess: m.Access, Absolute: r.absolute, IdleExpiry: r.idle, AccessExpiry: r.access, Rotated: r.rotated}, nil
}

const selection = "SELECT s.logical,s.sid,s.generation,s.csrf,s.absolute_at,s.idle_at,s.access_at,s.rotated_at,s.sealed FROM ybf_bff_v1.sessions s "

func read(q pgx.Row) (r row, e error) {
	e = q.Scan(&r.logical, &r.sid, &r.generation, &r.csrf, &r.absolute, &r.idle, &r.access, &r.rotated, &r.sealed)
	return
}
func (r row) live(now time.Time) bool {
	return now.Before(r.absolute) && now.Before(r.idle) && now.Before(r.access)
}
func (s *Store) byHandle(ctx context.Context, t pgx.Tx, id string) (row, error) {
	return read(t.QueryRow(ctx, selection+"JOIN ybf_bff_v1.handles h ON s.realm=h.realm AND s.logical=h.logical WHERE h.realm=$1 AND h.sid=$2", s.realm, digest(id)))
}

func (s *Store) Replace(ctx context.Context, old, next string, v bff.Session, _ time.Time) error {
	return s.replace(ctx, old, next, v, nil)
}

func (s *Store) replace(ctx context.Context, old, next string, v bff.Session, ref *bff.FederatedIdentity) error {
	if !handle(next) || !handle(v.ID) || !handle(v.CSRF.Reveal()) || old == next {
		return bff.ErrStore
	}
	return s.tx(ctx, func(ctx context.Context, t pgx.Tx, now time.Time) error {
		if !now.Before(v.Absolute) || v.Absolute.After(now.Add(24*time.Hour)) || !now.Before(v.AccessExpiry) || !now.Before(v.IdleExpiry) || s.cleanup(ctx, t, now) != nil {
			return bff.ErrStore
		}
		if ref != nil && s.allowFederated(ctx, t, *ref) != nil {
			return bff.ErrStore
		}
		if old != "" {
			r, e := s.byHandle(ctx, t, old)
			if e != nil || !r.live(now) || !bytes.Equal(r.sid, digest(old)) {
				return bff.ErrStore
			}
			if _, e = t.Exec(ctx, "DELETE FROM ybf_bff_v1.sessions WHERE realm=$1 AND logical=$2", s.realm, r.logical); e != nil {
				return e
			}
		}
		var n int
		if e := t.QueryRow(ctx, "SELECT count(*) FROM ybf_bff_v1.sessions WHERE realm=$1", s.realm).Scan(&n); e != nil || n >= s.cfg.Capacity {
			return bff.ErrStore
		}
		data, e := s.seal(ctx, v, 1)
		if e != nil {
			return e
		}
		if _, e = t.Exec(ctx, "INSERT INTO ybf_bff_v1.sessions VALUES ($1,$2,$3,1,$4,$5,$6,$7,$8,$9)", s.realm, digest(v.ID), digest(next), digest(v.CSRF.Reveal()), v.Absolute, minTime(v.IdleExpiry, now.Add(s.cfg.IdleCeiling)), v.AccessExpiry, now, data); e != nil {
			return e
		}
		if _, e = t.Exec(ctx, "INSERT INTO ybf_bff_v1.handles VALUES ($1,$2,$3)", s.realm, digest(next), digest(v.ID)); e != nil {
			return e
		}
		if ref != nil {
			return s.insertFederated(ctx, t, v.ID, *ref)
		}
		return nil
	})
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (s *Store) rotate(ctx context.Context, t pgx.Tx, r row, next string, now time.Time) error {
	if !handle(next) || bytes.Equal(r.sid, digest(next)) {
		return bff.ErrStore
	}
	// At most current plus seven logout-only aliases; authentication only
	// accepts the current handle. Logout scoped by current CSRF and logical ID.
	if _, e := t.Exec(ctx, "DELETE FROM ybf_bff_v1.handles WHERE realm=$1 AND logical=$2 AND sid<>$3 AND sid IN (SELECT sid FROM ybf_bff_v1.handles WHERE realm=$1 AND logical=$2 AND sid<>$3 ORDER BY sid OFFSET 6)", s.realm, r.logical, r.sid); e != nil {
		return e
	}
	if _, e := t.Exec(ctx, "INSERT INTO ybf_bff_v1.handles VALUES ($1,$2,$3)", s.realm, digest(next), r.logical); e != nil {
		return e
	}
	_, e := t.Exec(ctx, "UPDATE ybf_bff_v1.sessions SET sid=$3, rotated_at=$4 WHERE realm=$1 AND logical=$2", s.realm, r.logical, digest(next), now)
	return e
}

func (s *Store) Use(ctx context.Context, id, next string, _ time.Time, idle, rotate time.Duration) (out bff.Session, rotated bool, err error) {
	if !handle(id) || idle <= 0 || idle > s.cfg.IdleCeiling || rotate < 0 {
		return bff.Session{}, false, bff.ErrStore
	}
	err = s.tx(ctx, func(ctx context.Context, t pgx.Tx, now time.Time) error {
		r, e := s.byHandle(ctx, t, id)
		if e != nil || !r.live(now) || !bytes.Equal(r.sid, digest(id)) {
			return bff.ErrStore
		}
		out, e = s.open(ctx, r)
		if e != nil {
			return e
		}
		if rotate > 0 && !now.Before(r.rotated.Add(rotate)) {
			if e = s.rotate(ctx, t, r, next, now); e != nil {
				return e
			}
			data, e := s.seal(ctx, out, r.generation+1)
			if e != nil {
				return e
			}
			if _, e = t.Exec(ctx, "UPDATE ybf_bff_v1.sessions SET generation=$3,sealed=$4 WHERE realm=$1 AND logical=$2", s.realm, r.logical, r.generation+1, data); e != nil {
				return e
			}
			out.Rotated, rotated = now, true
		}
		out.IdleExpiry = minTime(now.Add(idle), minTime(r.absolute, r.access))
		_, e = t.Exec(ctx, "UPDATE ybf_bff_v1.sessions SET idle_at=$3 WHERE realm=$1 AND logical=$2", s.realm, r.logical, out.IdleExpiry)
		return e
	})
	if err != nil {
		return bff.Session{}, false, err
	}
	return
}

func (s *Store) End(ctx context.Context, id, csrf string, _ time.Time) (out bff.Session, err error) {
	x, err := s.end(ctx, id, csrf, false)
	return x.Session, err
}

func (s *Store) end(ctx context.Context, id, csrf string, federated bool) (out bff.FederatedClosure, err error) {
	if !handle(id) || !handle(csrf) {
		return bff.FederatedClosure{}, bff.ErrStore
	}
	var saved row
	err = s.tx(ctx, func(ctx context.Context, t pgx.Tx, now time.Time) error {
		r, e := s.byHandle(ctx, t, id)
		if e != nil || !r.live(now) {
			return bff.ErrStore
		}
		if subtle.ConstantTimeCompare(r.csrf, digest(csrf)) != 1 {
			return bff.ErrStore
		}
		// Local invalidation must not depend on cryptography availability.
		if federated {
			e = t.QueryRow(ctx, "SELECT client_id,revocable FROM ybf_bff_v1.federated_links WHERE realm=$1 AND logical=$2", s.realm, r.logical).Scan(&out.Client, &out.Revocable)
			if e != nil && !errors.Is(e, pgx.ErrNoRows) {
				return e
			}
			out.Linked = e == nil
		}
		saved = r
		_, e = t.Exec(ctx, "DELETE FROM ybf_bff_v1.sessions WHERE realm=$1 AND logical=$2", s.realm, r.logical)
		return e
	})
	if err != nil {
		return bff.FederatedClosure{}, err
	}
	auditCtx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	out.Session, _ = s.open(auditCtx, saved)
	if !out.Linked || !out.Revocable {
		clear(out.Session.SealedAccess)
		out.Session.SealedAccess = nil
	}
	out.Session.CSRF = oauthclient.Secret{}
	return
}
func equalSecret(v oauthclient.Secret, x string) bool {
	return subtle.ConstantTimeCompare([]byte(v.Reveal()), []byte(x)) == 1
}

// Authoritative is retained for adapter clients; its ordering is local admission.
func (s *Store) Authoritative(ctx context.Context, id, sid string) error {
	return s.Admit(ctx, id, sid)
}

// Admit is ordered with invalidation by the same authoritative transaction.
func (s *Store) Admit(ctx context.Context, id, sid string) error {
	if !handle(id) || !handle(sid) {
		return bff.ErrStore
	}
	return s.tx(ctx, func(ctx context.Context, t pgx.Tx, now time.Time) error {
		r, e := s.byHandle(ctx, t, sid)
		if e != nil || !r.live(now) || !bytes.Equal(r.sid, digest(sid)) || !bytes.Equal(r.logical, digest(id)) {
			return bff.ErrStore
		}
		return nil
	})
}
func (s *Store) Change(ctx context.Context, old, next, csrf string, v bff.Session) error {
	if !handle(old) || !handle(next) || !handle(csrf) || !handle(v.ID) || !handle(v.CSRF.Reveal()) {
		return bff.ErrStore
	}
	return s.tx(ctx, func(ctx context.Context, t pgx.Tx, now time.Time) error {
		r, e := s.byHandle(ctx, t, old)
		if e != nil || !r.live(now) || !now.Before(v.AccessExpiry) || !bytes.Equal(r.sid, digest(old)) || !bytes.Equal(r.logical, digest(v.ID)) {
			return bff.ErrStore
		}
		prev, e := s.open(ctx, r)
		if e != nil || !equalSecret(prev.CSRF, csrf) || equalSecret(prev.CSRF, v.CSRF.Reveal()) || prev.Issuer != v.Issuer || prev.Subject != v.Subject || prev.Scope.CallerID != v.Scope.CallerID {
			return bff.ErrStore
		}
		data, e := s.seal(ctx, v, r.generation+1)
		if e != nil {
			return e
		}
		if e = s.rotate(ctx, t, r, next, now); e != nil {
			return e
		}
		if _, e = t.Exec(ctx, "DELETE FROM ybf_bff_v1.handles WHERE realm=$1 AND logical=$2 AND sid<>$3", s.realm, r.logical, digest(next)); e != nil {
			return e
		}
		if s.FederationReady() {
			if _, e = t.Exec(ctx, "UPDATE ybf_bff_v1.federated_links SET revocable=false WHERE realm=$1 AND logical=$2", s.realm, r.logical); e != nil {
				return e
			}
		}
		_, e = t.Exec(ctx, "UPDATE ybf_bff_v1.sessions SET generation=$3,sealed=$4,access_at=$5,csrf=$6 WHERE realm=$1 AND logical=$2", s.realm, r.logical, r.generation+1, data, v.AccessExpiry, digest(v.CSRF.Reveal()))
		return e
	})
}
func (s *Store) Maintain(ctx context.Context, id string, f func(context.Context, bff.Session) (bff.Session, error)) error {
	if !handle(id) || f == nil {
		return bff.ErrStore
	}
	return s.tx(ctx, func(ctx context.Context, t pgx.Tx, now time.Time) error {
		r, e := read(t.QueryRow(ctx, selection+"WHERE realm=$1 AND logical=$2", s.realm, digest(id)))
		if e != nil || !r.live(now) {
			return bff.ErrStore
		}
		v, e := s.open(ctx, r)
		if e != nil {
			return e
		}
		next, e := f(ctx, v)
		if e != nil || len(next.SealedAccess) == 0 {
			return bff.ErrStore
		}
		v.SealedAccess = next.SealedAccess
		data, e := s.seal(ctx, v, r.generation+1)
		if e != nil {
			return e
		}
		_, e = t.Exec(ctx, "UPDATE ybf_bff_v1.sessions SET generation=$3,sealed=$4 WHERE realm=$1 AND logical=$2", s.realm, r.logical, r.generation+1, data)
		return e
	})
}
