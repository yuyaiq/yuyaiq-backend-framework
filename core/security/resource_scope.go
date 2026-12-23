package security

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
)

// ErrOperationDenied means the operation was explicitly denied before a resource
// scope could be issued. It is not a resource decision.
var ErrOperationDenied = errors.New("security: operation denied")

// ErrResourceScopeClosed means no further decisions can be made with this handle.
var ErrResourceScopeClosed = errors.New("security: resource authorization scope closed")

// ResourceScope delegates exact-resource decisions for one verified identity and
// declared operation. A copy shares the same lifetime; its zero value is closed.
type ResourceScope struct{ state *resourceScopeState }

type resourceScopeState struct {
	mu     sync.Mutex
	active *resourceBinding // nil after close; never returned to the consumer
}

// Format prevents ordinary formatting, including %#v, from revealing private state.
func (ResourceScope) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "security.ResourceScope")
}

// AuthorizeResource uses only the resource supplied by the caller. Calls may
// run concurrently if the provider supports it. Only Allow with nil permits access.
func (s ResourceScope) AuthorizeResource(resource Resource) (Decision, error) {
	if s.state == nil {
		return Unavailable, closedResourceScope()
	}
	state := s.state
	state.mu.Lock()
	binding := state.active
	state.mu.Unlock()
	if binding == nil {
		return Unavailable, closedResourceScope()
	}

	decision, err := binding.boundary.AuthorizeResource(binding.verified, binding.operation, resource)

	// Commit the decision under the same lock that linearizes close. Boundary
	// also checks cancellation before calling and after returning from the port.
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.active == nil {
		return Unavailable, closedResourceScope()
	}
	if stopping := usableContext(binding.verified); stopping != nil {
		return Unavailable, stopping
	}
	return decision, err
}

type resourceBinding struct {
	verified  context.Context
	boundary  Boundary
	operation Operation
}

func closedResourceScope() error {
	return errors.Join(ErrUnavailable, ErrResourceScopeClosed)
}

func (s *resourceScopeState) close() {
	s.mu.Lock()
	s.active = nil
	s.mu.Unlock()
}

// AuthorizeResourceRequest authenticates a fresh request and requires an
// explicit operation Allow before invoking run. run receives only the projected
// business context and an opaque resource scope. The scope closes on return or
// panic, then private evidence is canceled. An already accepted decision is not revoked.
func (b Boundary) AuthorizeResourceRequest(ctx context.Context, prepare func(context.Context) (context.Context, error), operation Operation, run func(context.Context, ResourceScope)) error {
	if run == nil || ValidateOperation(operation) != nil {
		return ErrInvalidConfiguration
	}
	if err := b.Require(Authentication | OperationAuthorization | ResourceAuthorization); err != nil {
		return err
	}
	return b.withAuthenticatedRequest(ctx, prepare, func(verified context.Context) error {
		d, err := b.AuthorizeOperation(verified, operation)
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return context.DeadlineExceeded
		case err != nil:
			return ErrUnavailable
		case d == Deny:
			return ErrOperationDenied
		case d != Allow:
			return ErrUnavailable
		default:
			return nil
		}
	}, func(verified, business context.Context) {
		state := &resourceScopeState{active: &resourceBinding{verified: verified, boundary: b, operation: operation}}
		defer state.close()
		run(business, ResourceScope{state: state})
	})
}
