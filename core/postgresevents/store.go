// Package postgresevents adds opt-in PostgreSQL outbox/inbox operations using
// the same pgx transaction boundary as the application's business data.
package postgresevents

import (
	"context"
	"crypto/sha256"
	"embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/events"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

var (
	ErrConfiguration    = errors.New("invalid event processor configuration")
	ErrStorage          = errors.New("event storage operation failed")
	ErrStaleLease       = errors.New("event lease expired or was replaced")
	ErrIdentityConflict = errors.New("event identity reused for different content")
)

// Migrations is an opt-in Goose migration directory. The deployment owner
// installs schema, workload memberships, and per-tenant quotas separately.
//
//go:embed migrations/*.sql
var Migrations embed.FS

// Scope installs the transaction-local event tenant. Call after the trusted
// workload/application authorization boundary; the database independently
// checks the login's tenant allowlist.
func Scope(ctx context.Context, tx pgx.Tx) (int64, error) {
	s, ok := tenant.FromContext(ctx)
	if !ok {
		return 0, events.ErrForbidden
	}
	if err := postgres.SetLocalTenant(ctx, tx, "ybf.event_tenant", s.TenantID); err != nil {
		return 0, storage(ctx, err)
	}
	return s.TenantID, nil
}

func storage(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, events.ErrForbidden) {
		return events.ErrForbidden
	}
	if errors.Is(err, postgres.ErrCommitUnknown) {
		return errors.Join(ErrStorage, postgres.ErrCommitUnknown, ctx.Err())
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrStorage
}

// Append does not open, commit or retry a transaction. Abort the transaction
// on any error, including invalid events or a quota rejection.
func Append(ctx context.Context, tx pgx.Tx, e events.Event) error {
	s, ok := tenant.FromContext(ctx)
	id, valid := events.TenantID(e.Tenant)
	if !ok || !valid || id != s.TenantID {
		return events.ErrForbidden
	}
	wire, err := events.Encode(e)
	if err != nil {
		return err
	}
	if _, err := Scope(ctx, tx); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
 WITH charged AS (
  UPDATE ybf_events.quota SET used_events=used_events+1, used_bytes=used_bytes+$4
  WHERE tenant=$1 AND used_events<max_events AND used_bytes<=max_bytes-$4
  RETURNING tenant
 )
 INSERT INTO ybf_events.outbox(tenant,source,id,wire)
 SELECT tenant,$2,$3,$5 FROM charged`, id, e.Source, e.ID, int64(len(wire)), wire)
	if err != nil {
		return storage(ctx, err)
	}
	if tag.RowsAffected() != 1 {
		return events.ErrBusy
	}
	return nil
}

// Processor records an event identity and applies a local effect in a single
// transaction. Ack is deliberately not exposed here. A caller must acknowledge
// only after Apply or Park returns nil. The handler must use the supplied
// transaction for all effects and must not make remote side effects.
type Processor struct {
	Pool           *pgxpool.Pool
	Consumer       string
	CleanupTimeout time.Duration
}

func (p Processor) ready() bool {
	return p.Pool != nil && validName(p.Consumer) && p.CleanupTimeout > 0 && p.CleanupTimeout <= time.Minute
}

func validName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}

// Apply returns duplicate=true only for a committed record with exactly the
// same wire bytes. Same identity and different bytes is a permanent violation.
func (p Processor) Apply(ctx context.Context, wire []byte, authorize func(context.Context, events.Event) error, effect func(context.Context, pgx.Tx, events.Event) error) (duplicate bool, err error) {
	if !p.ready() || authorize == nil || effect == nil {
		return false, ErrConfiguration
	}
	e, err := events.Decode(wire)
	if err != nil {
		return false, err
	}
	id, _ := events.TenantID(e.Tenant)
	s, ok := tenant.FromContext(ctx)
	if !ok || id != s.TenantID {
		return false, events.ErrForbidden
	}
	if err := authorize(ctx, e); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if errors.Is(err, events.ErrForbidden) {
			return false, events.ErrForbidden
		}
		if errors.Is(err, events.ErrSchema) {
			return false, events.ErrSchema
		}
		return false, events.ErrUnavailable
	}
	digest := sha256.Sum256(wire)
	var appErr error
	err = (postgres.Transaction{CleanupTimeout: p.CleanupTimeout}).Run(ctx, p.Pool, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := Scope(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO ybf_events.inbox(tenant,consumer,source,id,digest)
  VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, id, p.Consumer, e.Source, e.ID, digest[:])
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var equal bool
			err = tx.QueryRow(ctx, `SELECT digest=$5 FROM ybf_events.inbox
    WHERE tenant=$1 AND consumer=$2 AND source=$3 AND id=$4`, id, p.Consumer, e.Source, e.ID, digest[:]).Scan(&equal)
			if err != nil {
				return err
			}
			if !equal {
				appErr = ErrIdentityConflict
				return appErr
			}
			duplicate = true
			return nil
		}
		if err = effect(ctx, tx, e); err != nil {
			if errors.Is(err, events.ErrPermanent) || errors.Is(err, events.ErrSchema) {
				appErr = events.ErrPermanent
			}
			return err
		}
		return nil
	})
	if err != nil {
		if appErr != nil && !errors.Is(err, postgres.ErrRollbackFailed) {
			return false, appErr
		}
		return false, storage(ctx, err)
	}
	return duplicate, nil
}

type ParkReason string

const (
	Invalid   ParkReason = "invalid"
	Forbidden ParkReason = "forbidden"
	Permanent ParkReason = "permanent"
	Exhausted ParkReason = "exhausted"
)

// Park is idempotent on a stable broker reference. It never ACKs on failure.
func (p Processor) Park(ctx context.Context, ref string, reason ParkReason) error {
	if !p.ready() || !validName(ref) || (reason != Invalid && reason != Forbidden && reason != Permanent && reason != Exhausted) {
		return ErrConfiguration
	}
	err := (postgres.Transaction{CleanupTimeout: p.CleanupTimeout}).Run(ctx, p.Pool, func(ctx context.Context, tx pgx.Tx) error {
		id, err := Scope(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO ybf_events.terminal(tenant,consumer,transport_ref,reason)
   VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, id, p.Consumer, ref, string(reason))
		return err
	})
	return storage(ctx, err)
}

// PrunePublished deletes only confirmed events, in bounded batches. Set the
// cutoff to deployment retention; terminal and unconfirmed rows are retained.
// Run as a separate maintenance workload under the tenant's role and budget.
func PrunePublished(ctx context.Context, tx pgx.Tx, before time.Time, batch int) (int64, error) {
	if before.IsZero() || batch < 1 || batch > 1000 {
		return 0, ErrConfiguration
	}
	id, err := Scope(ctx, tx)
	if err != nil {
		return 0, err
	}
	var locked int64
	err = tx.QueryRow(ctx, `SELECT tenant FROM ybf_events.quota WHERE tenant=$1 FOR UPDATE`, id).Scan(&locked)
	if err != nil {
		return 0, storage(ctx, err)
	}
	var count int64
	err = tx.QueryRow(ctx, `
 WITH old AS (
  SELECT tenant,source,id FROM ybf_events.outbox
  WHERE tenant=$1 AND published < $2 ORDER BY published LIMIT $3
  FOR UPDATE SKIP LOCKED
 ), removed AS (
  DELETE FROM ybf_events.outbox o USING old
  WHERE (o.tenant,o.source,o.id)=(old.tenant,old.source,old.id) RETURNING octet_length(o.wire) AS bytes
 ), tally AS (SELECT count(*) AS n, coalesce(sum(bytes),0) AS b FROM removed)
 UPDATE ybf_events.quota SET used_events=used_events-tally.n, used_bytes=used_bytes-tally.b
 FROM tally WHERE tenant=$1 RETURNING tally.n`, id, before, batch).Scan(&count)
	return count, storage(ctx, err)
}
