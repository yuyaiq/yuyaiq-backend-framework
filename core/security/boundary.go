package security

import (
	"context"
	"errors"
	"reflect"
)

var (
	ErrUnauthenticated       = errors.New("security: credential absent or invalid")
	ErrUnavailable           = errors.New("security: authority unavailable")
	ErrUnsupportedCapability = errors.New("security: required capability not supported")
	ErrInvalidConfiguration  = errors.New("security: invalid configuration")
	ErrInvalidIdentity       = errors.New("security: invalid identity")
	ErrInvalidRequest        = errors.New("security: invalid request")
)

// Decision classifies a valid authorization response. Only Allow with a nil
// error permits access; the zero value is deliberately not Allow.
type Decision uint8

const (
	Unavailable Decision = iota
	Deny
	Allow
)

// Operation is a consumer-selected identifier for a governed operation.
type Operation string

// Resource identifies an exact object of the given type, never a class grant.
// For a tenant-scoped object the integration must keep its real scope bound.
type Resource struct {
	Type      string
	Reference string
}

// Authenticator resolves an identity from verified request evidence. The
// transport adapter, not this port, owns credential intake and verification.
// Missing or invalid credentials return ErrUnauthenticated; faults must not
// return successful identities.
type Authenticator interface {
	Authenticate(context.Context) (Identity, error)
}

// OperationAuthorizer decides only the named operation for the subject.
type OperationAuthorizer interface {
	AuthorizeOperation(context.Context, Identity, Operation) (Decision, error)
}

// ResourceAuthorizer independently decides access to an exact resource for
// the named operation. No operation-only decision can substitute for it.
type ResourceAuthorizer interface {
	AuthorizeResource(context.Context, Identity, Operation, Resource) (Decision, error)
}

// Capabilities is a bitset of independently wired ports.
type Capabilities uint8

const (
	Authentication Capabilities = 1 << iota
	OperationAuthorization
	ResourceAuthorization
	allCapabilities = Authentication | OperationAuthorization | ResourceAuthorization
)

// Bindings is explicit composition. Absent, unrequired ports are allowed;
// bindings may belong to different authorities and never back up one another.
type Bindings struct {
	Authenticator       Authenticator
	OperationAuthorizer OperationAuthorizer
	ResourceAuthorizer  ResourceAuthorizer
}

// Boundary verifies composition and provides checked results. It does not
// cache results and can be shared if the supplied ports are concurrency-safe.
type Boundary struct {
	bindings    Bindings
	caps        Capabilities
	composition *composition
}

func NewBoundary(b Bindings, required Capabilities) (Boundary, error) {
	var caps Capabilities
	for _, port := range []struct {
		value any
		cap   Capabilities
	}{
		{b.Authenticator, Authentication},
		{b.OperationAuthorizer, OperationAuthorization},
		{b.ResourceAuthorizer, ResourceAuthorization},
	} {
		if port.value == nil {
			continue
		}
		if nilBinding(port.value) {
			return Boundary{}, ErrInvalidConfiguration
		}
		caps |= port.cap
	}
	v := Boundary{bindings: b, caps: caps}
	if err := v.Require(required); err != nil {
		return Boundary{}, err
	}
	if caps == 0 {
		return Boundary{}, ErrInvalidConfiguration
	}
	return v, nil
}

// nilBinding rejects typed nil implementations once at the composition boundary.
func nilBinding(port any) bool {
	v := reflect.ValueOf(port)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func (b Boundary) Capabilities() Capabilities { return b.caps }

// Require checks the advertised capabilities before the consumer accepts
// traffic. It cannot prove that a remote authority is currently available.
func (b Boundary) Require(required Capabilities) error {
	if required & ^allCapabilities != 0 {
		return ErrInvalidConfiguration
	}
	if b.caps&required != required {
		return ErrUnsupportedCapability
	}
	return nil
}

// Authenticate establishes a new request context after successful verification.
// On failure returns a nil context; an earlier identity must never be reused.
func (b Boundary) Authenticate(ctx context.Context) (context.Context, error) {
	if err := usableContext(ctx); err != nil {
		return nil, err
	}
	if err := b.Require(Authentication); err != nil {
		return nil, err
	}
	var proof *compositionProof
	if b.composition != nil {
		scope, _ := ctx.Value(compositionScopeKey{}).(*compositionScope)
		if scope == nil || scope.owner != b.composition || scope.done != ctx.Done() {
			return nil, ErrUnauthenticated
		}
		proof = scope.begin()
	}
	providerCtx := ctx
	if proof != nil {
		providerCtx = WithoutIdentity(ctx)
	}
	id, err := b.bindings.Authenticator.Authenticate(providerCtx)
	if e := usableContext(ctx); e != nil {
		return nil, e
	}
	if err != nil {
		return nil, publicError(err)
	}
	if !id.valid() {
		return nil, ErrInvalidIdentity
	}
	if proof != nil {
		if id.Subject().Authority != b.composition.authority || !proof.finish(ctx, id) {
			return nil, ErrUnauthenticated
		}
		ctx = context.WithValue(ctx, compositionProofKey{}, proof)
	}
	return context.WithValue(ctx, identityKey{}, id), nil
}

func (b Boundary) AuthorizeOperation(ctx context.Context, op Operation) (Decision, error) {
	id, err := authorizationInput(ctx, op)
	if err != nil {
		return Unavailable, err
	}
	if err := b.Require(OperationAuthorization); err != nil {
		return Unavailable, err
	}
	if b.composition != nil {
		return b.authorizeComposed(ctx, id, op, nil)
	}
	result, err := b.bindings.OperationAuthorizer.AuthorizeOperation(ctx, id, op)
	return checkedDecision(ctx, result, err)
}

func (b Boundary) AuthorizeResource(ctx context.Context, op Operation, resource Resource) (Decision, error) {
	id, err := authorizationInput(ctx, op)
	if err != nil {
		return Unavailable, err
	}
	if !identifier(resource.Type) || !identifier(resource.Reference) {
		return Unavailable, ErrInvalidRequest
	}
	if err := b.Require(ResourceAuthorization); err != nil {
		return Unavailable, err
	}
	if b.composition != nil {
		return b.authorizeComposed(ctx, id, op, &resource)
	}
	result, err := b.bindings.ResourceAuthorizer.AuthorizeResource(ctx, id, op, resource)
	return checkedDecision(ctx, result, err)
}

func authorizationInput(ctx context.Context, op Operation) (Identity, error) {
	if err := usableContext(ctx); err != nil {
		return Identity{}, err
	}
	id, ok := IdentityFromContext(ctx)
	if !ok {
		// Preserve cancellation if it happened during context extraction.
		if err := usableContext(ctx); err != nil {
			return Identity{}, err
		}
		return Identity{}, ErrUnauthenticated
	}
	if !identifier(string(op)) {
		return Identity{}, ErrInvalidRequest
	}
	return id, nil
}

func usableContext(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	return nil
}

func checkedDecision(ctx context.Context, d Decision, err error) (Decision, error) {
	if e := usableContext(ctx); e != nil {
		return Unavailable, e
	}
	if err != nil {
		return Unavailable, publicError(err)
	}
	if d == Allow || d == Deny {
		return d, nil
	}
	return Unavailable, ErrUnavailable
}

// Keep typed outcomes without propagating provider-controlled text or causes.
func publicError(err error) error {
	for _, known := range []error{ErrUnavailable, context.Canceled, context.DeadlineExceeded, ErrInvalidConfiguration, ErrUnsupportedCapability, ErrUnauthenticated, ErrInvalidIdentity, ErrInvalidRequest} {
		if errors.Is(err, known) {
			if known == context.Canceled || known == context.DeadlineExceeded {
				return errors.Join(ErrUnavailable, known)
			}
			return known
		}
	}
	return ErrUnavailable
}
