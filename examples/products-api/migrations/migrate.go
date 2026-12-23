package migrations

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalogschema"
)

//go:embed *.sql
var migrationFiles embed.FS

const migrationLock int64 = 0x594246002a

// Migrate serializes history verification and migration under a PostgreSQL
// session lock. Use a dedicated DDL role and a bounded context.
func Migrate(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return errors.New("invalid migration connection configuration")
	}
	defer db.Close()
	db.SetMaxOpenConns(2)
	conn, err := db.Conn(ctx)
	if err != nil {
		return errors.New("could not connect for migration")
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", migrationLock); err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_, _ = conn.ExecContext(cleanup, "SELECT pg_advisory_unlock($1)", migrationLock)
	}()
	var schema string
	if err := conn.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil || schema != "public" {
		return errors.New("migration requires public as the current schema")
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrationFiles)
	if err != nil {
		return err
	}
	version, err := provider.GetDBVersion(ctx)
	if err != nil {
		return err
	}
	if err := verifySchema(ctx, conn, version); err != nil {
		return err
	}
	if _, err := provider.Up(ctx); err != nil {
		return err
	}
	return verifySchema(ctx, conn, catalogschema.CurrentVersion)
}

func verifySchema(ctx context.Context, conn *sql.Conn, version int64) error {
	var validHistory bool
	err := conn.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE is_applied) = $1::bigint + 1
AND count(DISTINCT version_id) FILTER (WHERE is_applied AND version_id BETWEEN 0 AND $1) = $1 + 1
FROM public.goose_db_version`, version).Scan(&validHistory)
	if err != nil || !validHistory {
		return errors.New("Products migration history drift")
	}
	var shape string
	if err := conn.QueryRowContext(ctx, catalogschema.Shape).Scan(&shape); err != nil {
		return err
	}
	return catalogschema.Verify(version, shape)
}
