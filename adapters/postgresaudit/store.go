// Package postgresaudit is the explicitly selected PostgreSQL audit adapter.
package postgresaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/audit"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
)

const maxTimeout = 30 * time.Second

type Store struct {
	pool     *pgxpool.Pool
	timeout  time.Duration
	writable bool
}

var _ audit.Store = (*Store)(nil)
var _ audit.Reader = (*Store)(nil)

// New validates schema version, ordinary privileges and local durability
// prerequisites. The caller owns the pool. Use a trusted, TLS-governed DSN
// in postgres.Open (a private Unix socket suffices for the local laboratory).
func New(ctx context.Context, pool *pgxpool.Pool, timeout time.Duration, writable bool) (*Store, error) {
	if ctx == nil || pool == nil || timeout <= 0 || timeout > maxTimeout {
		return nil, audit.ErrValidation
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var version int
	var safe, writer bool
	err := pool.QueryRow(ctx, `
 SELECT v.version,
   c.relkind='r' AND c.relpersistence='p' AND c.relrowsecurity AND c.relforcerowsecurity AND
   current_setting('fsync')='on' AND NOT r.rolsuper AND NOT r.rolbypassrls AND
   NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication AND
   (SELECT count(*) FROM pg_attribute a
     JOIN (VALUES ('tenant','bigint'), ('emitter','text'), ('event_id','text'),
           ('canonical','bytea'), ('digest','bytea'), ('atomic_mutation','boolean'),
           ('recorded_at','timestamp with time zone')) required(name,typ)
     ON a.attname=required.name AND format_type(a.atttypid,a.atttypmod)=required.typ
     WHERE a.attrelid=c.oid AND a.attnotnull AND NOT a.attisdropped)=7 AND
   NOT pg_has_role(c.relowner,'MEMBER') AND
   NOT has_table_privilege(c.oid,'DELETE,TRUNCATE,TRIGGER,UPDATE') AND
   NOT has_any_column_privilege(c.oid, 'UPDATE') AND
   NOT has_schema_privilege(n.oid,'CREATE') AND has_table_privilege(c.oid,'SELECT'),
   has_column_privilege(c.oid,'canonical','INSERT') AND
   NOT has_column_privilege(c.oid,'recorded_at','INSERT')
 FROM ybf_audit.version v
 JOIN pg_namespace n ON n.nspname='ybf_audit'
 JOIN pg_class c ON c.relnamespace=n.oid AND c.relname='evidence'
 JOIN pg_roles r ON r.rolname=current_user WHERE v.singleton`).Scan(&version, &safe, &writer)
	if err != nil {
		return nil, sanitize(ctx, err)
	}
	if version != audit.Version || !safe || (writable && !writer) {
		return nil, audit.ErrValidation
	}
	return &Store{pool, timeout, writable}, nil
}

type staged struct {
	disposition audit.Disposition
	time        time.Time
}

// Pending is deliberately not a durable receipt. Only the owner of the
// surrounding transaction can tell whether a successful stage became durable.
type Pending struct{ Equivalent bool }

// Stage appends an event in the caller's business transaction. That transaction
// must stay pinned to one trusted tenant, and any returned error must cause a
// rollback. To dedupe a business mutation as well, use Mandatory instead.
func (s *Store) Stage(ctx context.Context, tx pgx.Tx, e audit.Event) (Pending, error) {
	if s == nil || !s.writable || tx == nil || ctx == nil {
		return Pending{}, audit.ErrValidation
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	p, err := stage(ctx, tx, e, false)
	return Pending{err == nil && p.disposition == audit.Equivalent}, sanitize(ctx, err)
}

func bind(ctx context.Context, tx pgx.Tx, k audit.Key) error {
	if err := k.Validate(ctx); err != nil {
		return err
	}
	if k.Tenant > 0 {
		return postgres.SetLocalTenant(ctx, tx, "ybf.audit_tenant", k.Tenant)
	}
	_, err := tx.Exec(ctx, `SELECT set_config('ybf.audit_tenant', '0', true)`)
	return err
}

func stage(ctx context.Context, tx pgx.Tx, e audit.Event, atomic bool) (staged, error) {
	wire, err := e.Canonical()
	if err != nil {
		return staged{}, err
	}
	k := e.Key()
	if err = bind(ctx, tx, k); err != nil {
		return staged{}, err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL synchronous_commit = 'on'`); err != nil {
		return staged{}, err
	}
	digest := sha256.Sum256(wire)
	var stamp time.Time
	err = tx.QueryRow(ctx, `INSERT INTO ybf_audit.evidence
 (tenant,emitter,event_id,canonical,digest,atomic_mutation)
 VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (tenant,emitter,event_id) DO NOTHING
 RETURNING recorded_at`, k.Tenant, k.Emitter, k.ID, wire, digest[:], atomic).Scan(&stamp)
	if err == nil {
		return staged{audit.Confirmed, stamp.UTC()}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return staged{}, err
	}
	// Read Committed gives this next statement a fresh snapshot after a
	// conflicting inserter commits. Strict isolation may instead abort.
	found, registered, mode, err := read(ctx, tx, k)
	if err != nil {
		return staged{}, err
	}
	if mode != atomic || !bytes.Equal(wire, found) {
		return staged{}, audit.ErrConflict
	}
	return staged{audit.Equivalent, registered}, nil
}

// Append never acknowledges a possibly committed write as success.
func (s *Store) Append(ctx context.Context, e audit.Event) (audit.Receipt, error) {
	return s.write(ctx, e, false, nil)
}

// Mandatory stages completion before applying the mutation (only commit exposes
// both). Identical committed retries skip the mutation. Use a distinct
// completion ID, not an ID already used for an attempt or standalone append.
// The callback may perform only transactional business effects on the same tx.
func (s *Store) Mandatory(ctx context.Context, e audit.Event, mutate func(context.Context, pgx.Tx) error) (audit.Receipt, error) {
	if mutate == nil || e.Outcome() != audit.Completed {
		return audit.Receipt{}, audit.ErrValidation
	}
	return s.write(ctx, e, true, mutate)
}

func (s *Store) write(ctx context.Context, e audit.Event, atomic bool, mutate func(context.Context, pgx.Tx) error) (audit.Receipt, error) {
	if s == nil || !s.writable || ctx == nil {
		return audit.Receipt{}, audit.ErrValidation
	}
	if err := e.Key().Validate(ctx); err != nil {
		return audit.Receipt{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var pending staged
	t := postgres.Transaction{CleanupTimeout: s.timeout, Options: pgx.TxOptions{IsoLevel: pgx.ReadCommitted}}
	err := t.Run(ctx, s.pool, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		pending, err = stage(ctx, tx, e, atomic)
		if err != nil {
			return err
		}
		if pending.disposition == audit.Confirmed && mutate != nil {
			if err = mutate(ctx, tx); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return audit.ErrBusiness
			}
		}
		return nil
	})
	if err != nil {
		return audit.Receipt{}, sanitize(ctx, err)
	}
	return audit.Receipt{Disposition: pending.disposition, RecordedAt: pending.time}, nil
}

func read(ctx context.Context, tx pgx.Tx, k audit.Key) ([]byte, time.Time, bool, error) {
	var wire, digest []byte
	var stamp time.Time
	var atomic bool
	err := tx.QueryRow(ctx, `SELECT canonical,digest,recorded_at,atomic_mutation FROM ybf_audit.evidence
 WHERE tenant=$1 AND emitter=$2 AND event_id=$3`, k.Tenant, k.Emitter, k.ID).Scan(&wire, &digest, &stamp, &atomic)
	if err != nil {
		return nil, time.Time{}, false, err
	}
	sum := sha256.Sum256(wire)
	if stamp.IsZero() || !bytes.Equal(sum[:], digest) || audit.ValidateEvidence(k, wire) != nil {
		return nil, time.Time{}, false, audit.ErrIntegrity
	}
	return wire, stamp.UTC(), atomic, nil
}

func (s *Store) Read(ctx context.Context, k audit.Key) (audit.Evidence, error) {
	if s == nil || ctx == nil {
		return audit.Evidence{}, audit.ErrValidation
	}
	if err := k.Validate(ctx); err != nil {
		return audit.Evidence{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var found audit.Evidence
	t := postgres.Transaction{CleanupTimeout: s.timeout, Options: pgx.TxOptions{AccessMode: pgx.ReadOnly}}
	err := t.Run(ctx, s.pool, func(ctx context.Context, tx pgx.Tx) error {
		if err := bind(ctx, tx, k); err != nil {
			return err
		}
		wire, time, _, err := read(ctx, tx, k)
		if errors.Is(err, pgx.ErrNoRows) {
			return audit.ErrNotFound
		}
		if err != nil {
			return err
		}
		found = audit.Evidence{Receipt: audit.Receipt{Disposition: audit.Confirmed, RecordedAt: time}, Canonical: wire}
		return nil
	})
	if err != nil {
		if errors.Is(err, postgres.ErrCommitUnknown) {
			return audit.Evidence{}, audit.ErrUnavailable
		}
		return audit.Evidence{}, sanitize(ctx, err)
	}
	return found, nil
}

func sanitize(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, postgres.ErrCommitUnknown) {
		return audit.ErrUncertain
	}
	for _, e := range []error{audit.ErrValidation, audit.ErrScope, audit.ErrConflict, audit.ErrIntegrity, audit.ErrNotFound, audit.ErrBusiness} {
		if errors.Is(err, e) {
			return e
		}
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	return audit.ErrUnavailable
}
