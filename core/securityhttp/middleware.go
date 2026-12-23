// Package securityhttp wraps explicitly declared HTTP routes using a security
// Boundary. It neither registers routes nor makes authorization policy.
package securityhttp

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

type Mode uint8

const (
	Public Mode = iota + 1
	Authenticated
	OperationProtected
	// ResourceProtected gates entry on the declared operation and makes a
	// request-scoped resource authorizer available to the handler.
	ResourceProtected
)

// Route is trusted registration-time data. Its zero value is not public.
type Route struct {
	Mode      Mode
	Operation security.Operation
}

// Evidence is a trusted composition-time provider integration. Prepare receives
// the current wire request with a fresh private context. It may add request
// values but must preserve that context's lifetime. It must not mutate the
// request. Challenge is a fixed WWW-Authenticate value, or empty if inapplicable.
type Evidence struct {
	Prepare   func(*http.Request) (context.Context, error)
	Challenge string
}

var operationDenied = errors.New("securityhttp: operation denied")

// Wrap validates the declaration before returning a handler for any net/http
// router. Traffic routed elsewhere is outside this middleware's protection.
func Wrap(boundary security.Boundary, evidence Evidence, route Route, next http.Handler) (http.Handler, error) {
	if nilHandler(next) {
		return nil, security.ErrInvalidConfiguration
	}
	var required security.Capabilities
	switch route.Mode {
	case Public, Authenticated:
		if route.Operation != "" {
			return nil, security.ErrInvalidConfiguration
		}
		if route.Mode == Authenticated {
			required = security.Authentication
		}
	case OperationProtected, ResourceProtected:
		if security.ValidateOperation(route.Operation) != nil {
			return nil, security.ErrInvalidConfiguration
		}
		required = security.Authentication | security.OperationAuthorization
		if route.Mode == ResourceProtected {
			required |= security.ResourceAuthorization
		}
	default:
		return nil, security.ErrInvalidConfiguration
	}
	if err := boundary.Require(required); err != nil {
		return nil, err
	}
	if required != 0 && (evidence.Prepare == nil || !validChallenge(evidence.Challenge)) {
		return nil, security.ErrInvalidConfiguration
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if stopped(w, ctx) {
			return
		}
		if route.Mode == ResourceProtected {
			err := boundary.AuthorizeResourceRequest(ctx, func(scope context.Context) (context.Context, error) {
				return evidence.Prepare(r.Clone(scope))
			}, route.Operation, func(business context.Context, scope security.ResourceScope) {
				serveBusiness(w, r, context.WithValue(business, resourceScopeKey{}, scope), next)
			})
			if err != nil && !stopped(w, ctx) {
				writeGateError(w, ctx, evidence.Challenge, err, security.ErrOperationDenied)
			}
			return
		}
		var business context.Context
		if route.Mode == Public {
			business = security.WithoutIdentity(ctx)
		} else {
			var check func(context.Context) error
			if route.Mode == OperationProtected {
				check = func(verified context.Context) error {
					d, err := boundary.AuthorizeOperation(verified, route.Operation)
					switch {
					case err != nil:
						// Authorization faults are technical, not a new
						// challenge to the already authenticated user.
						if errors.Is(err, context.DeadlineExceeded) {
							return context.DeadlineExceeded
						}
						return security.ErrUnavailable
					case d == security.Deny:
						return operationDenied
					case d != security.Allow:
						return security.ErrUnavailable
					default:
						return nil
					}
				}
			}
			var err error
			business, err = boundary.AuthenticateRequest(ctx, func(scope context.Context) (context.Context, error) {
				return evidence.Prepare(r.Clone(scope))
			}, check)
			if stopped(w, ctx) {
				return
			}
			if err != nil {
				writeGateError(w, ctx, evidence.Challenge, err, operationDenied)
				return
			}
		}
		serveBusiness(w, r, business, next)
	}), nil
}

func serveBusiness(w http.ResponseWriter, r *http.Request, business context.Context, next http.Handler) {
	if stopped(w, business) {
		return
	}
	clean := r.Clone(business)
	for k := range clean.Header {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Proxy-Authorization") {
			delete(clean.Header, k)
		}
	}
	next.ServeHTTP(w, clean)
}

func writeGateError(w http.ResponseWriter, ctx context.Context, challenge string, err, denied error) {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		write(w, ctx, 503, "TIMEOUT", "request deadline exceeded")
	case errors.Is(err, security.ErrUnauthenticated):
		w.Header().Del("WWW-Authenticate")
		if challenge != "" {
			w.Header().Set("WWW-Authenticate", challenge)
		}
		write(w, ctx, 401, "UNAUTHENTICATED", "authentication required")
	case errors.Is(err, denied):
		write(w, ctx, 403, "FORBIDDEN", "operation not allowed")
	default:
		write(w, ctx, 503, "SECURITY_UNAVAILABLE", "security decision unavailable")
	}
}

func stopped(w http.ResponseWriter, ctx context.Context) bool {
	switch ctx.Err() {
	case context.Canceled:
		return true // as in httpx.JSONBody, do not write after disconnection
	case context.DeadlineExceeded:
		write(w, ctx, 503, "TIMEOUT", "request deadline exceeded")
		return true
	}
	return false
}

func write(w http.ResponseWriter, ctx context.Context, status int, code, detail string) {
	if status != http.StatusUnauthorized {
		w.Header().Del("WWW-Authenticate")
	}
	w.Header().Set("Cache-Control", "no-store")
	problem.Write(w, status, code, detail, httpx.CorrelationID(ctx))
}

func nilHandler(h http.Handler) bool {
	if h == nil {
		return true
	}
	v := reflect.ValueOf(h)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func validChallenge(s string) bool {
	if len(s) > 256 || s != strings.TrimSpace(s) {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
