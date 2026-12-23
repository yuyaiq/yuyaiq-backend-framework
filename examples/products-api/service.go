package products

import (
	"context"
	"errors"
	"net"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/foundation"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/observe"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalogschema"
)

// Run starts the reference service with Foundation's process lifecycle.
func Run(ctx context.Context, config foundation.HTTPConfig, dsn string, maxConnections int32, authorize Authorize) error {
	return RunObserved(ctx, config, dsn, maxConnections, authorize, observe.HTTPConfig{})
}

// RunObserved wires optional telemetry into the reference service without changing authorization.
func RunObserved(ctx context.Context, config foundation.HTTPConfig, dsn string, maxConnections int32, authorize Authorize, observation observe.HTTPConfig) error {
	return foundation.RunHTTP(ctx, config, initProducts(dsn, maxConnections, func(pool *pgxpool.Pool) (http.Handler, error) {
		return HandlerObserved(pool, authorize, observation)
	}))
}

// Serve takes ownership of listener and opens the restricted runtime pool.
func Serve(ctx context.Context, listener net.Listener, dsn string, maxConnections int32, authorize Authorize) error {
	return serveProducts(ctx, listener, dsn, maxConnections, func(pool *pgxpool.Pool) (http.Handler, error) {
		return Handler(pool, authorize)
	})
}

func serveProducts(ctx context.Context, listener net.Listener, dsn string, maxConnections int32, buildHandler func(*pgxpool.Pool) (http.Handler, error)) error {
	return foundation.ServeHTTP(ctx, foundation.DefaultHTTP(), listener, initProducts(dsn, maxConnections, buildHandler))
}

func initProducts(dsn string, maxConnections int32, buildHandler func(*pgxpool.Pool) (http.Handler, error)) foundation.InitHTTP {
	return func(startup context.Context) (http.Handler, func(), error) {
		pool, err := postgres.Open(startup, dsn, maxConnections)
		if err != nil {
			return nil, nil, errors.New("Products could not open its PostgreSQL pool")
		}
		if err := verifyRuntimeRole(startup, pool); err != nil {
			return nil, pool.Close, err
		}
		handler, err := buildHandler(pool)
		return handler, pool.Close, err
	}
}

func verifyRuntimeRole(ctx context.Context, pool *pgxpool.Pool) error {
	var safe bool
	err := pool.QueryRow(ctx, `SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole)
AND current_user = session_user
AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
AND (SELECT count(*) = 4 AND bool_and(
    c.relrowsecurity AND c.relforcerowsecurity AND NOT pg_has_role(c.relowner, 'MEMBER')
    AND c.oid = to_regclass(quote_ident(c.relname))
    AND has_table_privilege(c.oid, 'SELECT')
    AND NOT has_table_privilege(c.oid, 'TRUNCATE')
    AND NOT has_table_privilege(c.oid, 'TRIGGER')
    AND CASE c.relname
        WHEN 'products' THEN has_table_privilege(c.oid, 'INSERT')
            AND has_table_privilege(c.oid, 'UPDATE') AND has_table_privilege(c.oid, 'DELETE')
        WHEN 'inventory' THEN has_table_privilege(c.oid, 'UPDATE')
            AND NOT has_table_privilege(c.oid, 'INSERT') AND NOT has_table_privilege(c.oid, 'DELETE')
        ELSE has_table_privilege(c.oid, 'INSERT')
            AND NOT has_table_privilege(c.oid, 'UPDATE') AND NOT has_table_privilege(c.oid, 'DELETE')
        END)
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relname IN ('products','inventory','inventory_transfers','inventory_movements'))
FROM pg_roles WHERE rolname=current_user`).Scan(&safe)
	if err != nil || !safe {
		return errors.New("Products requires a restricted runtime role and migrated RLS schema")
	}
	var shape string
	if err := pool.QueryRow(ctx, catalogschema.Shape).Scan(&shape); err != nil {
		return errors.New("could not check Products schema")
	}
	return catalogschema.Verify(catalogschema.CurrentVersion, shape)
}
