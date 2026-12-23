package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type controlledTx struct {
	pgx.Tx
	rollbackErr        error
	commits, rollbacks int
}

func (t *controlledTx) Commit(context.Context) error {
	t.commits++
	return nil
}

func (t *controlledTx) Rollback(ctx context.Context) error {
	t.rollbacks++
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if t.commits != 0 {
		return pgx.ErrTxClosed
	}
	return t.rollbackErr
}

func TestDeadlockRetriesOnlyAfterSuccessfulRollback(t *testing.T) {
	deadlock := &pgconn.PgError{Code: "40P01"}
	cleanupFailure := errors.New("test rollback failure")
	for _, tt := range []struct {
		name       string
		cleanupErr error
		attempts   int
	}{
		{"successful rollback", nil, 2},
		{"failed rollback", cleanupFailure, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first, second := &controlledTx{rollbackErr: tt.cleanupErr}, &controlledTx{}
			var attempts, calls int
			tx := Transaction{CleanupTimeout: time.Second, Retry: true}
			err := tx.run(t.Context(), func(context.Context, pgx.TxOptions) (pgx.Tx, error) {
				attempts++
				switch attempts {
				case 1:
					return first, nil
				case 2:
					if first.rollbacks != 1 {
						t.Fatal("retried before rollback")
					}
					return second, nil
				default:
					t.Fatal("unexpected extra attempt")
					return nil, nil
				}
			}, func(_ context.Context, attempt pgx.Tx) error {
				calls++
				if attempt == first {
					return deadlock
				}
				return nil
			})
			if attempts != tt.attempts || calls != tt.attempts || first.rollbacks != 1 || first.commits != 0 {
				t.Fatalf("attempts=%d callbacks=%d first=%+v", attempts, calls, first)
			}
			if tt.cleanupErr != nil {
				if !errors.Is(err, ErrRollbackFailed) || !errors.Is(err, deadlock) || !errors.Is(err, cleanupFailure) || second.commits != 0 {
					t.Fatalf("failed rollback not preserved: %v, second=%+v", err, second)
				}
			} else if err != nil || second.commits != 1 {
				t.Fatalf("successful retry not committed: %v, second=%+v", err, second)
			}
		})
	}
}

// Exercise the exported runner with an actual PostgreSQL error and pool.
func TestPostgresDeadlockRetry(t *testing.T) {
	dsn := os.Getenv("YBF_CORE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("set DSN for disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	trx := Transaction{Options: pgx.TxOptions{AccessMode: pgx.ReadOnly}, CleanupTimeout: time.Second, Retry: true}
	var calls, value int
	err = trx.Run(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		calls++
		if calls == 1 {
			_, err := tx.Exec(ctx, "DO $$ BEGIN RAISE EXCEPTION 'test deadlock response' USING ERRCODE = '40P01'; END $$")
			return err
		}
		return tx.QueryRow(ctx, "SELECT 42").Scan(&value)
	})
	if err != nil || calls != 2 || value != 42 {
		t.Fatalf("retry result: calls=%d value=%d err=%v", calls, value, err)
	}
}
