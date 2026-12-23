package postgres

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

var (
	ErrCommitUnknown  = errors.New("commit outcome unknown")
	ErrRollbackFailed = errors.New("rollback failed")
	ErrTenantScope    = errors.New("trusted tenant scope required")
)

type Transaction struct {
	Options        pgx.TxOptions
	CleanupTimeout time.Duration
	// Retry permits up to three attempts. Callbacks must be safe to rerun.
	Retry bool
}

// Run owns commit and rollback. The callback uses tx for database work only.
func (t Transaction) Run(ctx context.Context, pool *pgxpool.Pool, fn func(context.Context, pgx.Tx) error) error {
	return t.run(ctx, pool.BeginTx, fn)
}

type beginTx func(context.Context, pgx.TxOptions) (pgx.Tx, error)

func (t Transaction) run(ctx context.Context, begin beginTx, fn func(context.Context, pgx.Tx) error) error {
	if t.CleanupTimeout <= 0 {
		return errors.New("positive rollback timeout required")
	}
	for attempt := 0; ; attempt++ {
		err, retry := t.runOnce(ctx, begin, fn)
		if !t.Retry || !retry || attempt == 2 {
			return err
		}
		timer := time.NewTimer((5 * time.Millisecond) << attempt)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (t Transaction) runOnce(ctx context.Context, begin beginTx, fn func(context.Context, pgx.Tx) error) (result error, retry bool) {
	tx, err := begin(ctx, t.Options)
	if err != nil {
		return err, false
	}
	commitStarted := false
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), t.CleanupTimeout)
		defer cancel()
		err := tx.Rollback(cleanup)
		if errors.Is(err, pgx.ErrTxClosed) && commitStarted {
			return
		}
		if err != nil {
			result = errors.Join(result, ErrRollbackFailed, err)
			retry = false
		}
	}()
	if err := fn(ctx, tx); err != nil {
		return err, retryable(err)
	}
	if err := ctx.Err(); err != nil {
		return err, false
	}
	commitStarted = true
	err = tx.Commit(ctx)
	if err == nil || errors.Is(err, pgx.ErrTxCommitRollback) {
		return err, false
	}
	var rejection *pgconn.PgError
	if errors.As(err, &rejection) && rejection.SeverityUnlocalized == "ERROR" &&
		!strings.HasPrefix(rejection.Code, "08") && rejection.Code != "40003" {
		return err, retryable(err)
	}
	return errors.Join(ErrCommitUnknown, err), false
}

func retryable(err error) bool {
	var state *pgconn.PgError
	return errors.As(err, &state) && (state.Code == "40001" || state.Code == "40P01")
}

// SetLocalTenant checks the requested scope and installs the application's
// transaction-local PostgreSQL setting before any business statements run.
func SetLocalTenant(ctx context.Context, tx pgx.Tx, setting string, tenantID int64) error {
	scope, ok := tenant.FromContext(ctx)
	if !ok || scope.TenantID != tenantID {
		return ErrTenantScope
	}
	_, err := tx.Exec(ctx, "SELECT set_config($1, $2, true)", setting, strconv.FormatInt(tenantID, 10))
	return err
}
