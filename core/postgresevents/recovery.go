package postgresevents

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/events"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
)

// CheckRecovery authorizes the database session principal for one tenant and
// consumer before the operator reads a payload. A context alone is not authority.
func (p Processor) CheckRecovery(ctx context.Context) error {
	if !p.ready() {
		return ErrConfiguration
	}
	var allowed bool
	err := (postgres.Transaction{CleanupTimeout: p.CleanupTimeout}).Run(ctx, p.Pool, func(ctx context.Context, tx pgx.Tx) error {
		id, err := Scope(ctx, tx)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT ybf_events.recovery_allowed($1,$2)`, id, p.Consumer).Scan(&allowed)
	})
	if err != nil {
		return storage(ctx, err)
	}
	if !allowed {
		return events.ErrForbidden
	}
	return nil
}

// RequeueTerminal grants exactly one new bounded relay attempt cycle,
// preserving bytes/identity and quota. Deploy the guarded SQL routine under
// the migration owner; the operator need not have UPDATE on the outbox.
func RequeueTerminal(ctx context.Context, tx pgx.Tx, source, id string) (bool, error) {
	if source == "" || len(source) > 256 || !validName(id) {
		return false, ErrConfiguration
	}
	tenant, err := Scope(ctx, tx)
	if err != nil {
		return false, err
	}
	var allowed, queued bool
	if err := tx.QueryRow(ctx, `SELECT ybf_events.recovery_allowed($1,'&outbox')`, tenant).Scan(&allowed); err != nil {
		return false, storage(ctx, err)
	}
	if !allowed {
		return false, events.ErrForbidden
	}
	err = tx.QueryRow(ctx, `SELECT ybf_events.requeue_terminal($1,$2,$3)`, tenant, source, id).Scan(&queued)
	return queued, storage(ctx, err)
}

// TerminalRecorded only answers for the transaction's authorized tenant and
// this logical consumer (the deployment can enforce the latter through RLS).
func (p Processor) TerminalRecorded(ctx context.Context, reference string) (bool, error) {
	if !p.ready() || !validName(reference) {
		return false, ErrConfiguration
	}
	var seen bool
	err := (postgres.Transaction{CleanupTimeout: p.CleanupTimeout}).Run(ctx, p.Pool, func(ctx context.Context, tx pgx.Tx) error {
		id, err := Scope(ctx, tx)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ybf_events.terminal WHERE tenant=$1 AND consumer=$2 AND transport_ref=$3)`, id, p.Consumer, reference).Scan(&seen)
	})
	return seen, storage(ctx, err)
}
