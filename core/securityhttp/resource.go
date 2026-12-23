package securityhttp

import (
	"context"
	"errors"
	"net/http"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

type resourceScopeKey struct{}

// ResourceScopeFromContext retrieves the handle installed by ResourceProtected.
// Retaining it does not extend its lifetime. AuthorizeResource checks validity
// when used, even if a business context or a copy of the handle was retained.
func ResourceScopeFromContext(ctx context.Context) (security.ResourceScope, bool) {
	if ctx == nil || ctx.Err() != nil {
		return security.ResourceScope{}, false
	}
	scope, ok := ctx.Value(resourceScopeKey{}).(security.ResourceScope)
	return scope, ok
}

// RequireResource returns true only on a valid Allow for the exact resource.
// Otherwise it writes a sanitized problem (if connected); the handler must return.
func RequireResource(w http.ResponseWriter, r *http.Request, resource security.Resource) bool {
	ctx := r.Context()
	if stopped(w, ctx) {
		return false
	}
	scope, ok := ResourceScopeFromContext(ctx)
	if !ok {
		write(w, ctx, http.StatusServiceUnavailable, "SECURITY_UNAVAILABLE", "security decision unavailable")
		return false
	}
	d, err := scope.AuthorizeResource(resource)
	if stopped(w, ctx) {
		return false
	}
	switch {
	case err == nil && d == security.Allow:
		return true
	case err == nil && d == security.Deny:
		write(w, ctx, http.StatusForbidden, "FORBIDDEN", "resource not allowed")
	case errors.Is(err, context.DeadlineExceeded):
		write(w, ctx, http.StatusServiceUnavailable, "TIMEOUT", "request deadline exceeded")
	default:
		write(w, ctx, http.StatusServiceUnavailable, "SECURITY_UNAVAILABLE", "security decision unavailable")
	}
	return false
}
