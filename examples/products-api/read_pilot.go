package products

import (
	"context"
	"errors"
	"net"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

// ProductReadDecision asks IAM about the exact UUID resolved by the local
// store, not the public numeric ID. False without error is denial. The
// implementation must respect ctx and not turn provider errors into permission.
type ProductReadDecision func(ctx context.Context, ref string) (bool, error)

// AuthorizeProductRead authenticates the bearer and obtains operation-level
// permission for getProduct. The returned decision is for this request only.
// The integration may capture the credential in that decision; it must not
// log it or infer tenant membership from user-controlled request data.
type AuthorizeProductRead func(ctx context.Context, bearer string) (tenant.Scope, ProductReadDecision, error)

var errReadAuthorityUnavailable = errors.New("product read authority unavailable")

type productReadDecisionKey struct{}

// ProductReadPilotHandler enables only the protected getProduct operation.
// It requires external operation AND exact-resource decisions, without a
// permissive fallback. Health endpoints retain their existing behavior.
func ProductReadPilotHandler(pool *pgxpool.Pool, authorize AuthorizeProductRead) (http.Handler, error) {
	if pool == nil || authorize == nil {
		return nil, errors.New("Products read pilot requires PostgreSQL and an authority")
	}
	return productsHandler(pool, security{authorizeRead: authorize})
}

// ServeProductReadPilot starts the isolated Products read pilot. It does not
// configure any IAM credentials or provider. Use Serve for the base example.
func ServeProductReadPilot(ctx context.Context, listener net.Listener, dsn string, maxConnections int32, authorize AuthorizeProductRead) error {
	return serveProducts(ctx, listener, dsn, maxConnections, func(pool *pgxpool.Pool) (http.Handler, error) {
		return ProductReadPilotHandler(pool, authorize)
	})
}
