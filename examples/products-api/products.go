// Package products composes the reference Products API.
package products

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ogen-go/ogen/ogenerrors"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/observe"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/api"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalog"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalogpg"
)

var (
	ErrUnauthenticated = errors.New("unauthenticated caller")
	ErrForbidden       = catalog.ErrForbidden
)

// Authorize validates the bearer credential and authorizes the named operation
// for the returned tenant and caller scope.
type Authorize func(ctx context.Context, operation, bearer string) (tenant.Scope, error)

func Handler(pool *pgxpool.Pool, authorize Authorize) (http.Handler, error) {
	return HandlerObserved(pool, authorize, observe.HTTPConfig{})
}

// HandlerObserved enables optional observation using Products' fixed operation labels.
func HandlerObserved(pool *pgxpool.Pool, authorize Authorize, observation observe.HTTPConfig) (http.Handler, error) {
	if pool == nil || authorize == nil {
		return nil, errors.New("Products requires PostgreSQL and an authorizer")
	}
	return productsHandlerObserved(pool, security{authorize: authorize}, observation)
}

func productsHandler(pool *pgxpool.Pool, boundary security) (http.Handler, error) {
	return productsHandlerObserved(pool, boundary, observe.HTTPConfig{})
}

func productsHandlerObserved(pool *pgxpool.Pool, boundary security, observation observe.HTTPConfig) (http.Handler, error) {
	store := catalogpg.New(pool)
	transport := catalogHTTP{service: catalog.New(store), exact: store, requireReadDecision: boundary.authorizeRead != nil}
	server, err := api.NewServer(transport, boundary,
		api.WithErrorHandler(writeError),
		api.WithNotFound(func(w http.ResponseWriter, r *http.Request) {
			writeProblem(w, r, 404, "NOT_FOUND", "route not found")
		}),
		api.WithMethodNotAllowed(func(w http.ResponseWriter, r *http.Request, allow string) {
			w.Header().Set("Allow", allow)
			writeProblem(w, r, 405, "METHOD_NOT_ALLOWED", "method not allowed")
		}),
	)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/", http.StripPrefix("/v1", boundary.protectOperations(server)))
	if err := (httpx.Probes{
		Check: pool.Ping, Timeout: 500 * time.Millisecond,
		Unavailable: func(w http.ResponseWriter, r *http.Request) {
			writeProblem(w, r, 503, "UNAVAILABLE", "service not ready")
		},
	}).Register(mux); err != nil {
		return nil, err
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, 404, "NOT_FOUND", "route not found")
	})
	if observation.Logger != nil || observation.Start != nil {
		observation.Routes = []string{
			string(api.ListProductsOperation), string(api.GetProductOperation),
			string(api.CreateProductOperation), string(api.UpdateProductOperation),
			string(api.DeleteProductOperation), string(api.PutTransferOperation),
			string(api.GetTransferOperation), "/health/live", "/health/ready",
		}
		observation.Route = func(r *http.Request) string {
			switch r.URL.Path {
			case "/health/live", "/health/ready":
				return r.URL.Path
			}
			if !strings.HasPrefix(r.URL.Path, "/v1/") {
				return ""
			}
			u := *r.URL
			u.Path = strings.TrimPrefix(u.Path, "/v1")
			if u.RawPath != "" {
				u.RawPath = strings.TrimPrefix(u.RawPath, "/v1")
			}
			if route, ok := server.FindPath(r.Method, &u); ok {
				return route.Name()
			}
			return ""
		}
	}
	return httpx.RequestScope(2*time.Second, observe.HTTP(observation, mux)), nil
}

type security struct {
	authorize     Authorize
	authorizeRead AuthorizeProductRead
}

func (s security) decision(ctx context.Context, op api.OperationName, token string) (context.Context, error) {
	var scope tenant.Scope
	var err error
	if s.authorizeRead == nil {
		scope, err = s.authorize(ctx, string(op), token)
	} else {
		if op != api.GetProductOperation {
			return ctx, ErrForbidden
		}
		var check ProductReadDecision
		scope, check, err = s.authorizeRead(ctx, token)
		if err == nil {
			if check == nil {
				return ctx, errReadAuthorityUnavailable
			}
			ctx = context.WithValue(ctx, productReadDecisionKey{}, check)
		}
	}
	if err != nil {
		return ctx, err
	}
	ctx = tenant.WithTrustedScope(ctx, scope)
	if _, ok := tenant.FromContext(ctx); !ok {
		return ctx, ErrForbidden
	}
	return context.WithValue(ctx, authorizedOperation{}, op), nil
}

type authorizedOperation struct{}

// bearerValue accepts one RFC 6750 bearer credential, not a list of
// credentials. Use the same policy before binding on every protected route.
func bearerValue(h http.Header) (string, bool) {
	values := h.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, value, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token := strings.TrimRight(value, "=")
	if token == "" {
		return "", false
	}
	for _, b := range []byte(token) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
			b == '-' || b == '.' || b == '_' || b == '~' || b == '+' || b == '/') {
			return "", false
		}
	}
	return value, true
}

func (s security) protectOperations(server *api.Server) http.Handler {
	jsonBody := httpx.JSONBody(64<<10, server, "application/json")
	patchBody := httpx.JSONBody(64<<10, server, "application/merge-patch+json")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, found := server.FindPath(r.Method, r.URL)
		if !found || (s.authorizeRead == nil && api.GetRolesForBearer(route.Name()) == nil) {
			server.ServeHTTP(w, r)
			return
		}
		token, ok := bearerValue(r.Header)
		if !ok {
			writeError(r.Context(), w, r, ErrUnauthenticated)
			return
		}
		op := api.OperationName(route.Name())
		ctx, err := s.decision(r.Context(), op, token)
		if errors.Is(err, ogenerrors.ErrSkipServerSecurity) {
			err = ErrUnauthenticated
		}
		if err != nil {
			writeError(r.Context(), w, r, &ogenerrors.SecurityError{Err: err})
			return
		}
		r = r.WithContext(ctx)
		switch route.Name() {
		case "CreateProduct", "PutTransfer":
			jsonBody.ServeHTTP(w, r)
		case "UpdateProduct":
			patchBody.ServeHTTP(w, r)
		default:
			server.ServeHTTP(w, r)
		}
	})
}

// ogen performs its own security check. Only accept the operation already
// authorized by the outer boundary; do not authorize a second time.
func (s security) HandleBearer(ctx context.Context, operation api.OperationName, _ api.Bearer) (context.Context, error) {
	if ctx.Value(authorizedOperation{}) == operation {
		return ctx, nil
	}
	return ctx, ErrUnauthenticated
}

func writeProblem(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	problem.Write(w, status, code, detail, httpx.CorrelationID(r.Context()))
}

func writeError(_ context.Context, w http.ResponseWriter, r *http.Request, err error) {
	var securityError *ogenerrors.SecurityError
	var paramsError *ogenerrors.DecodeParamsError
	var bodyError *ogenerrors.DecodeRequestError
	switch {
	case errors.Is(r.Context().Err(), context.Canceled):
		return
	case errors.Is(err, postgres.ErrCommitUnknown):
		writeProblem(w, r, 503, "COMMIT_UNKNOWN", "commit outcome is unknown")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(r.Context().Err(), context.DeadlineExceeded):
		writeProblem(w, r, 503, "TIMEOUT", "request deadline exceeded")
	case errors.Is(err, ErrForbidden):
		writeProblem(w, r, 403, "FORBIDDEN", "operation is forbidden")
	case errors.Is(err, ErrUnauthenticated), errors.Is(err, ogenerrors.ErrSecurityRequirementIsNotSatisfied):
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeProblem(w, r, 401, "UNAUTHENTICATED", "valid bearer credential required")
	case errors.Is(err, errReadAuthorityUnavailable), errors.As(err, &securityError):
		writeProblem(w, r, 503, "UNAVAILABLE", "authorization unavailable")
	case errors.As(err, &paramsError), errors.As(err, &bodyError), errors.Is(err, catalog.ErrInvalid):
		writeProblem(w, r, 400, "VALIDATION", "request does not conform to the contract")
	case errors.Is(err, catalog.ErrStock):
		writeProblem(w, r, 409, "STOCK_CONFLICT", "stock cannot accommodate the transfer")
	case errors.Is(err, catalog.ErrKeyConflict):
		writeProblem(w, r, 409, "TRANSFER_KEY_CONFLICT", "key already used with different transfer parameters")
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, r, 404, "NOT_FOUND", "resource not found")
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, r, 409, "CONFLICT", "operation conflicts with stored data")
	default:
		writeProblem(w, r, 500, "INTERNAL", "internal error")
	}
}
