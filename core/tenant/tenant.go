// Package tenant carries scope established by a trusted authorization boundary.
package tenant

import "context"

type Scope struct {
	TenantID int64
	CallerID string
}

type scopeKey struct{}

// WithTrustedScope is for callers that have already verified the authority.
func WithTrustedScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, scopeKey{}, scope)
}

func FromContext(ctx context.Context) (Scope, bool) {
	scope, ok := ctx.Value(scopeKey{}).(Scope)
	return scope, ok && scope.TenantID > 0 && scope.CallerID != ""
}
