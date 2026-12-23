// Package postgres provides bounded PostgreSQL access through pgx.
package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Open verifies connectivity within ctx. The caller owns the returned pool.
func Open(ctx context.Context, dsn string, maxConnections int32) (*pgxpool.Pool, error) {
	if dsn == "" || maxConnections <= 0 {
		return nil, errors.New("PostgreSQL DSN and positive connection limit required")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		// Parse errors can contain the connection string.
		return nil, errors.New("invalid PostgreSQL configuration")
	}
	config.MaxConns = maxConnections
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}
