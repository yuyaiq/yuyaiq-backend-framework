// Package postgresgrants is the opt-in single-writer PostgreSQL reference for
// durable OAuth grant custody. It performs no OAuth network operation.
package postgresgrants

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/custody"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

var ErrUnavailable = errors.New("grant store unavailable")
var mutation = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

// Authorize binds the exact key and resource to the authenticated consumer's
// grants. Its result must not be inferred from a database row or the request
// alone. This reference additionally requires the known tenant.Scope and
// matching principal: cross-principal administration is not exposed here.
type Authorize func(context.Context, oauth.GrantKey) (resource string, err error)

type Store struct {
	pool      *pgxpool.Pool
	timeout   time.Duration
	codec     *oauth.BoundGrantCodec
	authorize Authorize
	verify    custody.VerifyContinuity
}

var _ lifecycle.GrantStore = (*Store)(nil)

// New validates the runtime role and v1 schema. Use the existing secure config
// and postgres.Open in trusted wiring; pool ownership stays with the caller.
// A nil continuity source is supported and makes recovery fail closed.
func New(ctx context.Context, pool *pgxpool.Pool, codec *oauth.BoundGrantCodec, a Authorize, v custody.VerifyContinuity, timeout time.Duration) (*Store, error) {
	if ctx == nil || pool == nil || codec == nil || a == nil || timeout <= 0 || timeout > 30*time.Second {
		return nil, lifecycle.ErrInvalidState
	}
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var valid bool
	err := pool.QueryRow(c, `SELECT version=1 AND current_setting('fsync')='on'
 AND NOT pg_is_in_recovery() AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
 AND NOT has_schema_privilege('ybf_grants','CREATE')
 AND (SELECT count(*)=2 FROM pg_class x WHERE x.oid IN ('ybf_grants.grant_state'::regclass,'ybf_grants.receipt'::regclass)
   AND x.relpersistence='p' AND x.relrowsecurity AND x.relforcerowsecurity AND NOT pg_has_role(x.relowner,'MEMBER')
   AND NOT has_table_privilege(x.oid,'DELETE,TRUNCATE,TRIGGER'))
 AND NOT has_any_column_privilege('ybf_grants.receipt','UPDATE')
 AND NOT has_table_privilege('ybf_grants.version','INSERT,UPDATE,DELETE,TRUNCATE')
 FROM ybf_grants.version CROSS JOIN pg_roles WHERE rolname=current_user`).Scan(&valid)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !valid {
		return nil, lifecycle.ErrInvalidState
	}
	return &Store{pool, timeout, codec, a, v}, nil
}

type target struct {
	key      oauth.GrantKey
	tenant   int64
	resource string
}

func valid(s string) bool {
	return len(s) > 0 && len(s) <= 128 && utf8.ValidString(s) && !containsControl(s)
}
func containsControl(s string) bool {
	for _, c := range s {
		if unicode.IsControl(c) {
			return true
		}
	}
	return false
}
func (s *Store) scope(ctx context.Context, k oauth.GrantKey) (target, error) {
	if s == nil || ctx == nil {
		return target{}, lifecycle.ErrUnauthorized
	}
	if e := ctx.Err(); e != nil {
		return target{}, e
	}
	a, ok := tenant.FromContext(ctx)
	if !ok || k.Tenant != strconv.FormatInt(a.TenantID, 10) || k.Principal != a.CallerID || !valid(k.Namespace) || !valid(k.Principal) || !valid(k.GrantID) {
		return target{}, lifecycle.ErrUnauthorized
	}
	resource, e := s.authorize(ctx, k)
	if e != nil || ctx.Err() != nil {
		return target{}, lifecycle.ErrUnauthorized
	}
	return target{k, a.TenantID, resource}, nil
}
func (t target) args() []any { return []any{t.tenant, t.key.Namespace, t.key.Principal, t.key.GrantID} }
func (t target) bind(ctx context.Context, tx pgx.Tx) error {
	if err := postgres.SetLocalTenant(ctx, tx, "ybf.grant_tenant", t.tenant); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "SELECT set_config('ybf.grant_principal',$1,true),set_config('ybf.grant_namespace',$2,true)", t.key.Principal, t.key.Namespace)
	return err
}
func (s *Store) tx(ctx context.Context, t target, read bool, fn func(context.Context, pgx.Tx) error) error {
	opts := pgx.TxOptions{}
	if read {
		opts.AccessMode = pgx.ReadOnly
	}
	return (postgres.Transaction{CleanupTimeout: time.Second, Options: opts}).Run(ctx, s.pool, func(ctx context.Context, tx pgx.Tx) error {
		if err := t.bind(ctx, tx); err != nil {
			return err
		}
		if !read {
			if _, err := tx.Exec(ctx, "SET LOCAL synchronous_commit = 'on'"); err != nil {
				return err
			}
		}
		return fn(ctx, tx)
	})
}
func sanitized(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, postgres.ErrCommitUnknown) {
		return lifecycle.ErrUncertain
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return lifecycle.ErrNotFound
	}
	for _, e := range []error{lifecycle.ErrConflict, lifecycle.ErrInvalidState, lifecycle.ErrProvenance, lifecycle.ErrCustody, lifecycle.ErrReauthorize, lifecycle.ErrNotFound, lifecycle.ErrUnauthorized, ErrUnavailable} {
		if errors.Is(err, e) {
			return e
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return lifecycle.ErrConflict
	}
	return ErrUnavailable
}
func outcome(ctx context.Context, err error) (lifecycle.WriteOutcome, error) {
	err = sanitized(ctx, err)
	if err == nil {
		return lifecycle.WriteCommitted, nil
	}
	if errors.Is(err, lifecycle.ErrUncertain) {
		return lifecycle.WriteUncertain, err
	}
	return lifecycle.WriteRejected, err
}

const where = ` WHERE tenant=$1 AND namespace=$2 AND principal=$3 AND grant_id=$4`

type row struct {
	rawCP, rawEnvelope []byte
	cp                 lifecycle.Checkpoint
}

func (r *row) parse() error {
	if len(r.rawCP) == 0 || len(r.rawCP) > 1024 || json.Unmarshal(r.rawCP, &r.cp) != nil {
		return lifecycle.ErrInvalidState
	}
	b, e := encode(r.cp)
	if e != nil || !bytes.Equal(r.rawCP, b) {
		return lifecycle.ErrInvalidState
	}
	return nil
}
func encode(cp lifecycle.Checkpoint) ([]byte, error) {
	cp.RetainUntil = cp.RetainUntil.UTC()
	return json.Marshal(cp)
}
func (s *Store) read(ctx context.Context, t target) (row, error) {
	var r row
	err := s.tx(ctx, t, true, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT checkpoint,envelope FROM ybf_grants.grant_state"+where, t.args()...).Scan(&r.rawCP, &r.rawEnvelope)
	})
	if err != nil {
		return row{}, sanitized(ctx, err)
	}
	return r, r.parse()
}
func (s *Store) Load(ctx context.Context, k oauth.GrantKey) (lifecycle.Record, error) {
	t, err := s.scope(ctx, k)
	if err != nil {
		return lifecycle.Record{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	r, err := s.read(ctx, t)
	if err != nil {
		return lifecycle.Record{}, err
	}
	return custody.Recover(ctx, s.verify, s.codec, k, t.resource, r.cp, r.rawEnvelope)
}

func (s *Store) Insert(ctx context.Context, k oauth.GrantKey, id lifecycle.MutationID, next lifecycle.Record) (lifecycle.WriteOutcome, error) {
	t, err := s.scope(ctx, k)
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	cp := next.Grant.Checkpoint()
	if !mutation.MatchString(string(id)) || cp.State != lifecycle.Active || cp.Guard != (lifecycle.Guard{Version: 1, Generation: 1, Fence: 1}) || cp.RetainUntil.IsZero() || cp.Indeterminate || next.Grant.Metadata().Key != k {
		return lifecycle.WriteRejected, lifecycle.ErrInvalidState
	}
	proven, err := s.codec.Open(ctx, k, t.resource, 1, next.Envelope)
	if err != nil {
		return lifecycle.WriteRejected, sanitized(ctx, err)
	}
	if _, err = lifecycle.Restore(k, cp, proven); err != nil {
		return lifecycle.WriteRejected, lifecycle.ErrProvenance
	}
	raw := next.Envelope.Ciphertext()
	b, err := encode(cp)
	if err != nil {
		return lifecycle.WriteRejected, lifecycle.ErrInvalidState
	}
	return outcome(ctx, s.tx(ctx, t, false, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO ybf_grants.grant_state VALUES ($1,$2,$3,$4,$5,$6)", append(t.args(), b, raw)...)
		if err != nil {
			return err
		}
		return receipt(ctx, tx, t, id, custody.Describe(k, cp, raw).Digest())
	}))
}
func receipt(ctx context.Context, tx pgx.Tx, t target, id lifecycle.MutationID, d [32]byte) error {
	_, err := tx.Exec(ctx, "INSERT INTO ybf_grants.receipt VALUES ($1,$2,$3,$4,$5,$6)", append(t.args(), string(id), d[:])...)
	return err
}

// CompareAndSwap implements the local 03B transitions: invalidate or retire.
// Refresh performs the causal steps separately; arbitrary caller-supplied
// replacement records cannot use this generic entry point.
func (s *Store) CompareAndSwap(ctx context.Context, k oauth.GrantKey, id lifecycle.MutationID, expected lifecycle.Guard, next lifecycle.Record) (lifecycle.WriteOutcome, error) {
	t, err := s.scope(ctx, k)
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	cp := next.Grant.Checkpoint()
	if !mutation.MatchString(string(id)) || next.Grant.Metadata().Key != k || len(next.Envelope.Ciphertext()) != 0 {
		return lifecycle.WriteRejected, lifecycle.ErrInvalidState
	}
	var event lifecycle.Event
	switch cp.State {
	case lifecycle.Disabled:
		event = lifecycle.Invalidate
	case lifecycle.Tombstone:
		event = lifecycle.Retire
	default:
		return lifecycle.WriteRejected, lifecycle.ErrInvalidState
	}
	old, err := s.read(ctx, t)
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	if old.cp.Guard != expected {
		return lifecycle.WriteRejected, lifecycle.ErrConflict
	}
	// Provider calls run outside SQL transactions. SQL then compares the exact
	// admitted checkpoint and ciphertext to fence a stale local read.
	previous, err := custody.Recover(ctx, s.verify, s.codec, k, t.resource, old.cp, old.rawEnvelope)
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	wanted, err := previous.Grant.Advance(lifecycle.Change{Expected: expected, Event: event}, time.Now())
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	b, e := encode(cp)
	wb, we := encode(wanted.Checkpoint())
	if e != nil || we != nil || !bytes.Equal(b, wb) {
		return lifecycle.WriteRejected, lifecycle.ErrInvalidState
	}
	empty := []byte{}
	return outcome(ctx, s.tx(ctx, t, false, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE ybf_grants.grant_state SET checkpoint=$5,envelope=$6"+where+" AND checkpoint=$7 AND envelope=$8", append(t.args(), b, empty, old.rawCP, old.rawEnvelope)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return lifecycle.ErrConflict
		}
		return receipt(ctx, tx, t, id, custody.Describe(k, cp, empty).Digest())
	}))
}

// Reconcile proves only the matching mutation on the admitted current snapshot.
// Missing, stale or otherwise inconclusive receipts remain uncertain; nothing
// is retried, written, or decrypted by this method.
func (s *Store) Reconcile(ctx context.Context, k oauth.GrantKey, id lifecycle.MutationID) (lifecycle.WriteOutcome, error) {
	t, err := s.scope(ctx, k)
	if err != nil {
		return lifecycle.WriteUncertain, err
	}
	if !mutation.MatchString(string(id)) {
		return lifecycle.WriteUncertain, lifecycle.ErrInvalidState
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var r row
	var digest []byte
	err = s.tx(ctx, t, true, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT g.checkpoint,g.envelope,r.digest FROM ybf_grants.grant_state g JOIN ybf_grants.receipt r
   USING (tenant,namespace,principal,grant_id)`+where+" AND mutation=$5", append(t.args(), string(id))...).Scan(&r.rawCP, &r.rawEnvelope, &digest)
	})
	if err != nil || r.parse() != nil {
		return lifecycle.WriteUncertain, lifecycle.ErrUncertain
	}
	item := custody.Describe(k, r.cp, r.rawEnvelope)
	want := item.Digest()
	if !bytes.Equal(want[:], digest) {
		return lifecycle.WriteUncertain, lifecycle.ErrUncertain
	}
	if err = custody.Require(ctx, s.verify, item); err != nil {
		return lifecycle.WriteUncertain, err
	}
	return lifecycle.WriteCommitted, nil
}
