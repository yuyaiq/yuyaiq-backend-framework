package postgresjobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

type key struct {
	kind    string
	version int32
}

type Store struct {
	pool    *pgxpool.Pool
	defs    map[key]Definition
	timeout time.Duration
}

func New(pool *pgxpool.Pool, dbTimeout time.Duration, defs ...Definition) (*Store, error) {
	if pool == nil || dbTimeout < time.Millisecond || dbTimeout > time.Minute || len(defs) < 1 || len(defs) > 128 {
		return nil, ErrInvalid
	}
	s := &Store{pool: pool, defs: make(map[key]Definition, len(defs)), timeout: dbTimeout}
	for _, d := range defs {
		k := key{d.Kind, d.Version}
		if !validName(d.Kind, 64) || d.Version < 1 || d.Validate == nil {
			return nil, ErrInvalid
		}
		if d.Mode == Local {
			if d.Local == nil || d.Remote != nil {
				return nil, ErrInvalid
			}
		} else if (d.Mode != IdempotentRemote && d.Mode != UnsafeRemote) || d.Remote == nil || d.Local != nil {
			return nil, ErrInvalid
		}
		if _, exists := s.defs[k]; exists {
			return nil, ErrInvalid
		}
		s.defs[k] = d
	}
	return s, nil
}

func clean(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, postgres.ErrCommitUnknown) {
		return ErrCommitUnknown
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, e := range []error{ErrInvalid, ErrForbidden, ErrNotFound, ErrConflict, ErrCapacity, ErrStale, ErrPermanent, ErrAmbiguous, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, e) {
			return e
		}
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "YJ001":
			return ErrCapacity
		case "22023":
			return ErrInvalid
		case "42501":
			return ErrForbidden
		}
	}
	return ErrStorage
}

func scope(ctx context.Context, tx pgx.Tx, cap string) (int64, error) {
	t, ok := tenant.FromContext(ctx)
	if !ok {
		return 0, ErrForbidden
	}
	if err := postgres.SetLocalTenant(ctx, tx, "ybf.job_tenant", t.TenantID); err != nil {
		return 0, err
	}
	var allowed bool
	if err := tx.QueryRow(ctx, "SELECT ybf_jobs.allowed($1,ARRAY[$2]::text[])", t.TenantID, cap).Scan(&allowed); err != nil {
		return 0, err
	}
	if !allowed {
		return 0, ErrForbidden
	}
	return t.TenantID, nil
}

func (s *Store) tx(ctx context.Context, budget time.Duration, cap string, fn func(context.Context, pgx.Tx, int64) error) error {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	err := (postgres.Transaction{CleanupTimeout: s.timeout}).Run(ctx, s.pool, func(ctx context.Context, tx pgx.Tx) error {
		t, err := scope(ctx, tx, cap)
		if err != nil {
			return err
		}
		return fn(ctx, tx, t)
	})
	return clean(ctx, err)
}

func (s *Store) Enqueue(ctx context.Context, r Request) (duplicate bool, err error) {
	err = s.tx(ctx, s.timeout, "enqueue", func(ctx context.Context, tx pgx.Tx, t int64) error {
		duplicate, err = s.append(ctx, tx, t, r)
		return err
	})
	return duplicate && err == nil, err
}

// EnqueueTx does not commit or retry the caller's transaction. Roll back the
// entire business transaction on any error. Reuse ID and identical request to
// resolve an unknown commit; callers must also deduplicate their business entry.
func (s *Store) EnqueueTx(ctx context.Context, tx pgx.Tx, r Request) (bool, error) {
	if tx == nil {
		return false, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	t, err := scope(ctx, tx, "enqueue")
	if err != nil {
		return false, clean(ctx, err)
	}
	dupe, err := s.append(ctx, tx, t, r)
	return dupe, clean(ctx, err)
}

func (s *Store) append(ctx context.Context, tx pgx.Tx, t int64, r Request) (bool, error) {
	d, ok := s.defs[key{r.Kind, r.Version}]
	if !ok || !validName(r.ID, 128) || len(r.Payload) < 1 || len(r.Payload) > MaxPayload || !json.Valid(r.Payload) ||
		r.MaxAttempts < 1 || r.MaxAttempts > 20 || r.Deadline.IsZero() || (!r.RunAt.IsZero() && !r.RunAt.Before(r.Deadline)) {
		return false, ErrInvalid
	}
	r.Payload = bytes.Clone(r.Payload)
	if d.Validate(bytes.Clone(r.Payload)) != nil {
		return false, ErrInvalid
	}
	r.RunAt = r.RunAt.UTC().Truncate(time.Microsecond)
	r.Deadline = r.Deadline.UTC().Truncate(time.Microsecond)
	// Hash exact payload bytes, rather than the re-serialized JSON envelope.
	wire, err := json.Marshal(struct {
		Kind            string
		Version         int32
		RunAt, Deadline time.Time
		MaxAttempts     int32
		Mode            Mode
		Payload         []byte
	}{
		r.Kind, r.Version, r.RunAt, r.Deadline, r.MaxAttempts, d.Mode, r.Payload,
	})
	if err != nil {
		return false, ErrInvalid
	}
	h := sha256.Sum256(wire)
	var run *time.Time
	if !r.RunAt.IsZero() {
		run = &r.RunAt
	}
	tag, err := tx.Exec(ctx, `
 INSERT INTO ybf_jobs.job(tenant,id,kind,version,mode,payload,identity_hash,available_at,deadline,max_attempts)
 SELECT $1,$2,$3,$4,$5,$6,$7,COALESCE($8::timestamptz,statement_timestamp()),$9,$10
 WHERE $9>GREATEST(statement_timestamp(),COALESCE($8::timestamptz,statement_timestamp()))
 ON CONFLICT (tenant,id) DO NOTHING`, t, r.ID, r.Kind, r.Version, d.Mode, []byte(r.Payload), h[:], run, r.Deadline, r.MaxAttempts)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 1 {
		return false, nil
	}
	var other []byte
	err = tx.QueryRow(ctx, "SELECT identity_hash FROM ybf_jobs.job WHERE tenant=$1 AND id=$2", t, r.ID).Scan(&other)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrInvalid
	}
	if err != nil {
		return false, err
	}
	if !bytes.Equal(other, h[:]) {
		return false, ErrConflict
	}
	return true, nil
}

func (s *Store) Inspect(ctx context.Context, id string) (st Status, err error) {
	if !validName(id, 128) {
		return st, ErrInvalid
	}
	err = s.tx(ctx, s.timeout, "inspect", func(ctx context.Context, tx pgx.Tx, t int64) error {
		e := tx.QueryRow(ctx, `SELECT id,kind,version,state,reason,available_at,deadline,attempts,recoveries
   FROM ybf_jobs.job WHERE tenant=$1 AND id=$2`, t, id).Scan(&st.ID, &st.Kind, &st.Version, &st.State, &st.Reason, &st.AvailableAt, &st.Deadline, &st.Attempts, &st.Recoveries)
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return e
	})
	return
}

// RequeueDead is a compare-and-set on a terminal generation. The trusted
// operator must independently authorize the tenant. Uncertain/unsafe work is
// deliberately not replayable here; it needs domain-specific reconciliation.
func (s *Store) RequeueDead(ctx context.Context, id string, generation int32, deadline time.Time) (bool, error) {
	if !validName(id, 128) || generation < 0 || generation >= 10 || deadline.IsZero() {
		return false, ErrInvalid
	}
	changed := false
	err := s.tx(ctx, s.timeout, "recover", func(ctx context.Context, tx pgx.Tx, t int64) error {
		var result string
		if e := tx.QueryRow(ctx, `SELECT ybf_jobs.requeue_dead($1,$2,$3,$4)`, t, id, generation, deadline).Scan(&result); e != nil {
			return e
		}
		switch result {
		case "changed":
			changed = true
			return nil
		case "already":
			return nil
		default:
			return ErrConflict
		}
	})
	return changed && err == nil, err
}

// CancelQueued is an operator action. An in-flight remote call cannot be
// safely cancelled as a business operation; its context may still time out.
func (s *Store) CancelQueued(ctx context.Context, id string) error {
	if !validName(id, 128) {
		return ErrInvalid
	}
	return s.tx(ctx, s.timeout, "recover", func(ctx context.Context, tx pgx.Tx, t int64) error {
		var changed bool
		if e := tx.QueryRow(ctx, `SELECT ybf_jobs.cancel_queued($1,$2)`, t, id).Scan(&changed); e != nil {
			return e
		}
		if !changed {
			return ErrConflict
		}
		return nil
	})
}

// PruneSuccess frees durable quota for completed/cancelled jobs older than the
// requested cutoff, but never sooner than the minimum replay horizon. After
// pruning, callers must not replay the removed identities.
func (s *Store) PruneSuccess(ctx context.Context, before time.Time, limit int) (int64, error) {
	if limit < 1 || limit > 1000 {
		return 0, ErrInvalid
	}
	var n int64
	err := s.tx(ctx, s.timeout, "recover", func(ctx context.Context, tx pgx.Tx, t int64) error {
		return tx.QueryRow(ctx, `SELECT ybf_jobs.prune_jobs($1,$2,$3)`, t, before, limit).Scan(&n)
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ResolveUncertain records the operator's verified domain result, not another
// execution. The caller obtains external evidence before invoking it.
func (s *Store) ResolveUncertain(ctx context.Context, id string, effectConfirmed bool) error {
	if !validName(id, 128) {
		return ErrInvalid
	}
	return s.tx(ctx, s.timeout, "recover", func(ctx context.Context, tx pgx.Tx, t int64) error {
		var changed bool
		if e := tx.QueryRow(ctx, `SELECT ybf_jobs.resolve_uncertain($1,$2,$3)`, t, id, effectConfirmed).Scan(&changed); e != nil {
			return e
		}
		if !changed {
			return ErrConflict
		}
		return nil
	})
}
