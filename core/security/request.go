package security

import "context"

// WithoutIdentity masks upstream identity without changing request values or lifetime.
func WithoutIdentity(ctx context.Context) context.Context {
	return context.WithValue(ctx, identityKey{}, Identity{})
}

// ValidateOperation checks a declared operation with the same rule as Boundary.
func ValidateOperation(op Operation) error {
	if !identifier(string(op)) {
		return ErrInvalidRequest
	}
	return nil
}

// AuthenticateRequest authenticates with request-scoped evidence and runs an
// optional check before exposing the authenticated identity to business code.
// prepare must attach evidence by adding values to its input context, not
// replace the request lifetime. Neither evidence nor check values are promoted.
func (b Boundary) AuthenticateRequest(ctx context.Context, prepare func(context.Context) (context.Context, error), check func(context.Context) error) (context.Context, error) {
	var business context.Context
	err := b.withAuthenticatedRequest(ctx, prepare, check, func(_, projected context.Context) {
		business = projected
	})
	return business, err
}

// Only Core owns the verified context and releases its evidence on return.
func (b Boundary) withAuthenticatedRequest(ctx context.Context, prepare func(context.Context) (context.Context, error), check func(context.Context) error, run func(verified, business context.Context)) error {
	if err := usableContext(ctx); err != nil {
		return err
	}
	if prepare == nil {
		return ErrInvalidConfiguration
	}
	business := WithoutIdentity(ctx)
	if b.composition != nil {
		business = context.WithValue(business, compositionProofKey{}, (*compositionProof)(nil))
		business = context.WithValue(business, compositionScopeKey{}, (*compositionScope)(nil))
		business = context.WithValue(business, delegationKey{}, (*delegationGrant)(nil))
	}
	scope, cancel := context.WithCancel(business)
	if b.composition != nil {
		scope = context.WithValue(valueFreeContext{scope}, compositionScopeKey{}, &compositionScope{owner: b.composition, done: scope.Done()})
	}
	defer cancel()
	evidence, err := prepare(scope)
	if live := usableContext(scope); live != nil {
		return live
	}
	if err != nil {
		return err
	}
	// The per-request Done channel is unique. Value-only derivatives must
	// preserve it and the deadline before they reach a provider.
	if evidence == nil || evidence.Done() != scope.Done() {
		return ErrInvalidConfiguration
	}
	exp, ok := scope.Deadline()
	got, has := evidence.Deadline()
	if ok != has || !got.Equal(exp) {
		return ErrInvalidConfiguration
	}
	verified, err := b.Authenticate(WithoutIdentity(evidence))
	if err != nil {
		return err
	}
	if check != nil {
		if err := check(verified); err != nil {
			return err
		}
	}
	if err := usableContext(scope); err != nil {
		return err
	}
	id, ok := IdentityFromContext(verified)
	if !ok {
		return ErrInvalidIdentity
	}
	if b.composition != nil {
		proof, _ := verified.Value(compositionProofKey{}).(*compositionProof)
		if proof == nil || !proof.valid(verified, id) {
			return ErrUnauthenticated
		}
	}
	run(verified, context.WithValue(business, identityKey{}, id))
	return nil
}
