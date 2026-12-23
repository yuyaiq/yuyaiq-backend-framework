package security

import (
	"context"
	"net/url"
	"reflect"
	"strings"
	"sync"
)

// DelegationMechanism specifies the evidence an authorizer may receive.
type DelegationMechanism uint8

const (
	// InProcess receives identity and a context with no upstream values.
	InProcess DelegationMechanism = iota + 1
	// NativeEvidence retains the same instance's existing private evidence.
	NativeEvidence
	// VerifiedIdentityHTTPS carries identity only to an explicitly bound endpoint.
	VerifiedIdentityHTTPS
)

// TrustBinding explicitly binds an authenticator instance to one authorization
// port on a recipient instance. RemoteAcceptsIdentity records the operator's
// contract with a verified-identity receiver, not an authorization decision.
type TrustBinding struct {
	Source                Authenticator
	Recipient             any
	Capability            Capabilities
	Mechanism             DelegationMechanism
	Destination           string
	RemoteAcceptsIdentity bool
}

// CompositionConfig is construction-time configuration. Provider values are
// borrowed non-nil pointers. Their owner manages concurrency and closure.
// AuthenticationEndpoint is exact and required for a remote authenticator.
type CompositionConfig struct {
	Bindings               Bindings
	Required               Capabilities
	Authority              string
	AuthenticationEndpoint string
	Trust                  []TrustBinding
}

// Descriptors are intentionally structural to avoid Core depending on adapters.
type compositionAuthentication interface {
	CompositionAuthentication() (authority, endpoint string)
}
type compositionAuthorization interface {
	CompositionAuthorization(Capabilities) (authority, endpoint string, mechanism DelegationMechanism)
}

type composition struct {
	authority           string
	operation, resource TrustBinding
}

func providerInstance(v any) bool {
	if v == nil {
		return false
	}
	p := reflect.ValueOf(v)
	return p.Kind() == reflect.Ptr && !p.IsNil() && p.Type().Elem().Size() != 0
}
func explicitHTTPS(s string) bool {
	if !identifier(s) || len(s) > 2048 || strings.ContainsAny(s, "#?\\%") {
		return false
	}
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.Path != "" && u.String() == s
}

// NewComposedBoundary builds an opt-in, fail-closed composition. Authentication
// and authorization are request-scoped through AuthenticateRequest or
// AuthorizeResourceRequest, not stand-alone Authenticate. No provider is owned
// or closed by the composition. Trust is not proof of a remote policy.
func NewComposedBoundary(c CompositionConfig) (Boundary, error) {
	b, e := NewBoundary(c.Bindings, c.Required)
	if e != nil {
		return Boundary{}, e
	}
	auth := c.Bindings.Authenticator
	if c.Required&Authentication == 0 || !providerInstance(auth) || !identifier(c.Authority) {
		return Boundary{}, ErrInvalidConfiguration
	}
	if desc, ok := auth.(compositionAuthentication); ok {
		authority, endpoint := desc.CompositionAuthentication()
		if authority != c.Authority || endpoint != c.AuthenticationEndpoint || !explicitHTTPS(endpoint) {
			return Boundary{}, ErrInvalidConfiguration
		}
	} else if c.AuthenticationEndpoint != "" {
		return Boundary{}, ErrInvalidConfiguration
	}
	cfg := &composition{authority: c.Authority}
	for _, t := range c.Trust {
		var slot *TrustBinding
		var port any
		switch t.Capability {
		case OperationAuthorization:
			slot = &cfg.operation
			port = c.Bindings.OperationAuthorizer
		case ResourceAuthorization:
			slot = &cfg.resource
			port = c.Bindings.ResourceAuthorizer
		default:
			return Boundary{}, ErrInvalidConfiguration
		}
		if slot.Capability != 0 || !providerInstance(t.Source) || t.Source != auth || !providerInstance(port) ||
			!providerInstance(t.Recipient) || t.Recipient != port {
			return Boundary{}, ErrInvalidConfiguration
		}
		desc, remote := port.(compositionAuthorization)
		switch t.Mechanism {
		case InProcess:
			if remote || t.Destination != "" || t.RemoteAcceptsIdentity {
				return Boundary{}, ErrInvalidConfiguration
			}
		case NativeEvidence, VerifiedIdentityHTTPS:
			if !remote || !explicitHTTPS(t.Destination) {
				return Boundary{}, ErrInvalidConfiguration
			}
			authority, endpoint, mode := desc.CompositionAuthorization(t.Capability)
			if authority != c.Authority || endpoint != t.Destination || mode != t.Mechanism {
				return Boundary{}, ErrInvalidConfiguration
			}
			if t.Mechanism == NativeEvidence && (t.Recipient != any(auth) || t.RemoteAcceptsIdentity) {
				return Boundary{}, ErrInvalidConfiguration
			}
			if t.Mechanism == VerifiedIdentityHTTPS && !t.RemoteAcceptsIdentity {
				return Boundary{}, ErrInvalidConfiguration
			}
		default:
			return Boundary{}, ErrInvalidConfiguration
		}
		*slot = t
	}
	if (c.Bindings.OperationAuthorizer != nil) != (cfg.operation.Capability != 0) ||
		(c.Bindings.ResourceAuthorizer != nil) != (cfg.resource.Capability != 0) {
		return Boundary{}, ErrInvalidConfiguration
	}
	b.composition = cfg
	return b, nil
}

// No incoming context values are inherited in a composed evidence scope,
// or exposed to an identity-only recipient. Cancellation/deadlines are inherited.
type valueFreeContext struct{ context.Context }

func (valueFreeContext) Value(any) any { return nil }

type compositionScopeKey struct{}
type compositionProofKey struct{}
type delegationKey struct{}
type compositionScope struct {
	owner   *composition
	done    <-chan struct{}
	mu      sync.Mutex
	current *compositionProof
}
type compositionProof struct {
	scope *compositionScope
	id    Identity
}

func (s *compositionScope) begin() *compositionProof {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &compositionProof{scope: s}
	s.current = p
	return p
}
func (p *compositionProof) finish(ctx context.Context, id Identity) bool {
	s := p.scope
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != p || ctx.Err() != nil {
		return false
	}
	p.id = id
	return true
}
func (p *compositionProof) valid(ctx context.Context, id Identity) bool {
	s := p.scope
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current == p && p.id == id && id.valid() && ctx.Err() == nil
}

type delegationGrant struct {
	proof     *compositionProof
	binding   TrustBinding
	identity  Identity
	operation Operation
	resource  Resource
	lifetime  context.Context
}

// VerifyDelegation checks an active identity-only authorization call. It can
// only consume the adapter-bound grant created internally by Boundary; it
// cannot mint evidence from an Identity. Called before dispatch and after I/O.
func VerifyDelegation(ctx context.Context, recipient any, id Identity, op Operation, r *Resource, destination string) bool {
	if ctx == nil || ctx.Err() != nil || !providerInstance(recipient) {
		return false
	}
	g, _ := ctx.Value(delegationKey{}).(*delegationGrant)
	if g == nil || g.binding.Recipient != recipient || g.identity != id || g.operation != op ||
		g.binding.Destination != destination || g.binding.Mechanism != VerifiedIdentityHTTPS {
		return false
	}
	if r == nil {
		if g.binding.Capability != OperationAuthorization {
			return false
		}
	} else if g.binding.Capability != ResourceAuthorization || g.resource != *r {
		return false
	}
	return g.proof.valid(g.lifetime, id)
}

func (b Boundary) authorizeComposed(ctx context.Context, id Identity, op Operation, r *Resource) (Decision, error) {
	proof, _ := ctx.Value(compositionProofKey{}).(*compositionProof)
	if proof == nil || proof.scope.owner != b.composition || proof.scope.done != ctx.Done() || !proof.valid(ctx, id) {
		return Unavailable, ErrUnauthenticated
	}
	t := b.composition.operation
	if r != nil {
		t = b.composition.resource
	}
	target := ctx
	if t.Mechanism != NativeEvidence {
		var cancel context.CancelFunc
		target, cancel = context.WithCancel(ctx)
		target = valueFreeContext{target}
		defer cancel()
		if t.Mechanism == VerifiedIdentityHTTPS {
			g := &delegationGrant{proof: proof, binding: t, identity: id, operation: op, lifetime: target}
			if r != nil {
				g.resource = *r
			}
			target = context.WithValue(target, delegationKey{}, g)
			target = context.WithValue(target, identityKey{}, id)
		}
	}
	var d Decision
	var err error
	if r == nil {
		d, err = b.bindings.OperationAuthorizer.AuthorizeOperation(target, id, op)
	} else {
		d, err = b.bindings.ResourceAuthorizer.AuthorizeResource(target, id, op, *r)
	}
	if e := usableContext(ctx); e != nil {
		return Unavailable, e
	}
	if !proof.valid(ctx, id) {
		return Unavailable, ErrUnauthenticated
	}
	return checkedDecision(ctx, d, err)
}
