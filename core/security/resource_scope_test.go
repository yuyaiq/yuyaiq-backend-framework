package security

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type scopeFixture struct {
	id       Identity
	authz    Decision
	resource func(context.Context, Identity, Operation, Resource) (Decision, error)
}

type scopeEvidenceKey struct{}

func (f scopeFixture) Authenticate(ctx context.Context) (Identity, error) {
	if ctx.Value(scopeEvidenceKey{}) != "private-fixture" {
		return Identity{}, ErrUnauthenticated
	}
	return f.id, nil
}
func (f scopeFixture) AuthorizeOperation(context.Context, Identity, Operation) (Decision, error) {
	return f.authz, nil
}
func (f scopeFixture) AuthorizeResource(ctx context.Context, id Identity, op Operation, r Resource) (Decision, error) {
	return f.resource(ctx, id, op, r)
}

func newScopeFixture(t *testing.T, port func(context.Context, Identity, Operation, Resource) (Decision, error)) scopeFixture {
	t.Helper()
	id, err := NewIdentity(SubjectKey{Authority: "issuer-A", Subject: "shared"}, "external-A", Human)
	if err != nil {
		t.Fatal(err)
	}
	return scopeFixture{id: id, authz: Allow, resource: port}
}

func scopeBoundary(t *testing.T, f scopeFixture) Boundary {
	t.Helper()
	b, e := NewBoundary(Bindings{f, f, f}, allCapabilities)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func scopePrepare(ctx context.Context) (context.Context, error) {
	return context.WithValue(ctx, scopeEvidenceKey{}, "private-fixture"), nil
}

func TestResourceScopeDecisions(t *testing.T) {
	for _, tc := range []struct {
		name          string
		resource      Resource
		provided      Decision
		providerError error
		want          Decision
		wantError     error
		calls         int
	}{
		{"allow", Resource{"asset", "one"}, Allow, nil, Allow, nil, 1},
		{"deny", Resource{"asset", "two"}, Deny, nil, Deny, nil, 1},
		{"unavailable", Resource{"asset", "one"}, Unavailable, nil, Unavailable, ErrUnavailable, 1},
		{"unknown", Resource{"asset", "one"}, Decision(255), nil, Unavailable, ErrUnavailable, 1},
		{"allow_error", Resource{"asset", "one"}, Allow, errors.New("provider-private-marker"), Unavailable, ErrUnavailable, 1},
		{"typed_provider_error", Resource{"asset", "one"}, Deny, fmt.Errorf("provider-private-marker: %w", ErrUnavailable), Unavailable, ErrUnavailable, 1},
		{"empty_type", Resource{"", "one"}, Allow, nil, Unavailable, ErrInvalidRequest, 0},
		{"invalid_type", Resource{" asset", "one"}, Allow, nil, Unavailable, ErrInvalidRequest, 0},
		{"empty_reference", Resource{"asset", ""}, Allow, nil, Unavailable, ErrInvalidRequest, 0},
		{"invalid_reference", Resource{"asset", "one\x00"}, Allow, nil, Unavailable, ErrInvalidRequest, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var f scopeFixture
			f = newScopeFixture(t, func(ctx context.Context, id Identity, op Operation, r Resource) (Decision, error) {
				calls++
				if id != f.id || op != "asset.update" || r != tc.resource || ctx.Value(scopeEvidenceKey{}) != "private-fixture" {
					t.Error("bad exact binding")
				}
				return tc.provided, tc.providerError
			})
			b := scopeBoundary(t, f)
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			prior, _ := NewIdentity(SubjectKey{Authority: "old", Subject: "old"}, "", Workload)
			parent = context.WithValue(parent, identityKey{}, prior)
			var retained ResourceScope
			if err := b.AuthorizeResourceRequest(parent, scopePrepare, "asset.update", func(ctx context.Context, scope ResourceScope) {
				id, ok := IdentityFromContext(ctx)
				if !ok || id != f.id || ctx.Value(scopeEvidenceKey{}) != nil || strings.Contains(fmt.Sprintf("%+v %#v %v", scope, scope, scope), "private-fixture") {
					t.Error("unexpected business projection")
				}
				d, e := scope.AuthorizeResource(tc.resource)
				if d != tc.want || !errors.Is(e, tc.wantError) || (e != nil && strings.Contains(e.Error(), "provider-private-marker")) {
					t.Errorf("decision=%v err=%v", d, e)
				}
				retained = scope
			}); err != nil {
				t.Fatal(err)
			}
			if parent.Err() != nil {
				t.Fatal("closed original context")
			}
			if d, e := retained.AuthorizeResource(tc.resource); d != Unavailable || !errors.Is(e, ErrResourceScopeClosed) {
				t.Fatalf("after handler: %v %v", d, e)
			}
			if calls != tc.calls {
				t.Fatalf("provider calls=%d, want %d", calls, tc.calls)
			}
		})
	}
}

func TestResourceScopeCloseDuringDecision(t *testing.T) {
	for _, mode := range []string{"return", "error_response", "panic", "cancel", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			entered := make(chan context.Context, 1)
			released := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(released) }) }
			defer release()
			decision := make(chan error, 1)
			var calls atomic.Int32
			f := newScopeFixture(t, func(ctx context.Context, _ Identity, _ Operation, _ Resource) (Decision, error) {
				calls.Add(1)
				entered <- ctx
				<-released
				return Allow, nil // intentionally ignores cancellation
			})
			b := scopeBoundary(t, f)
			var scope ResourceScope
			var private context.Context
			parent, cancel := context.WithCancel(context.Background())
			if mode == "deadline" {
				cancel()
				parent, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
			}
			defer cancel()
			originalDeadline, expectedDeadline := parent.Deadline()
			run := func(ctx context.Context, s ResourceScope) {
				scope = s
				go func() {
					d, e := s.AuthorizeResource(Resource{"asset", "one"})
					if d != Unavailable {
						decision <- fmt.Errorf("expected unavailable, got %v", d)
						return
					}
					decision <- e
				}()
				select {
				case private = <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("provider did not enter")
				}
				got, ok := private.Deadline()
				if ok != expectedDeadline || !got.Equal(originalDeadline) {
					t.Error("deadline changed")
				}
				switch mode {
				case "panic":
					panic("fixture panic")
				case "error_response":
					return // caller abandons the action on its error path
				case "cancel", "deadline":
					if mode == "cancel" {
						cancel()
					}
					select {
					case <-private.Done():
					case <-time.After(3 * time.Second):
						t.Error("provider did not receive cancellation")
					}
					release()
					select {
					case e := <-decision:
						if !errors.Is(e, parent.Err()) || !errors.Is(e, ErrUnavailable) {
							t.Errorf("cancellation decision=%v", e)
						}
					case <-time.After(3 * time.Second):
						t.Error("decision blocked")
					}
				}
			}
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				if e := b.AuthorizeResourceRequest(parent, scopePrepare, "asset.update", run); e != nil {
					t.Error(e)
				}
			}()
			if (recovered != nil) != (mode == "panic") || (mode == "panic" && recovered != "fixture panic") {
				t.Fatalf("unexpected panic: %v", recovered)
			}
			if private == nil || private.Err() == nil {
				t.Fatal("evidence still active")
			}
			scope.state.close() // internal repeated close must have no effect
			if d, e := scope.AuthorizeResource(Resource{"asset", "two"}); d != Unavailable || !errors.Is(e, ErrResourceScopeClosed) {
				t.Fatalf("closed=%v %v", d, e)
			}
			if mode != "cancel" && mode != "deadline" {
				release()
				select {
				case e := <-decision:
					if !errors.Is(e, ErrResourceScopeClosed) {
						t.Errorf("late allow not rejected on close: %v", e)
					}
				case <-time.After(3 * time.Second):
					t.Error("blocked after close")
				}
			}
			if calls.Load() != 1 {
				t.Fatal("unexpected extra remote call")
			}
		})
	}
}

func TestResourceScopeComposition(t *testing.T) {
	f := newScopeFixture(t, func(context.Context, Identity, Operation, Resource) (Decision, error) {
		t.Error("unexpected resource port call")
		return Allow, nil
	})
	for _, test := range []struct {
		name     string
		bindings Bindings
		op       Operation
		prepare  func(context.Context) (context.Context, error)
		err      error
	}{
		{"no_authentication", Bindings{nil, f, f}, "asset.read", scopePrepare, ErrUnsupportedCapability},
		{"no_operation_authorization", Bindings{f, nil, f}, "asset.read", scopePrepare, ErrUnsupportedCapability},
		{"no_resource_authorization", Bindings{f, f, nil}, "asset.read", scopePrepare, ErrUnsupportedCapability},
		{"invalid_operation", Bindings{f, f, f}, "asset.read ", scopePrepare, ErrInvalidConfiguration},
		{"empty_operation", Bindings{f, f, f}, "", scopePrepare, ErrInvalidConfiguration},
		{"no_preparer", Bindings{f, f, f}, "asset.read", nil, ErrInvalidConfiguration},
		{"wrong_lifetime", Bindings{f, f, f}, "asset.read", func(context.Context) (context.Context, error) { return context.Background(), nil }, ErrInvalidConfiguration},
		{"no_credential", Bindings{f, f, f}, "asset.read", func(c context.Context) (context.Context, error) { return c, nil }, ErrUnauthenticated},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, e := NewBoundary(test.bindings, 0)
			if e != nil {
				t.Fatal(e)
			}
			e = b.AuthorizeResourceRequest(context.Background(), test.prepare, test.op, func(context.Context, ResourceScope) { t.Error("scope issued unexpectedly") })
			if !errors.Is(e, test.err) {
				t.Fatalf("got %v want %v", e, test.err)
			}
		})
	}
	f.authz = Deny
	if e := scopeBoundary(t, f).AuthorizeResourceRequest(context.Background(), scopePrepare, "asset.read", func(context.Context, ResourceScope) { t.Error("scope issued on operation deny") }); !errors.Is(e, ErrOperationDenied) {
		t.Fatal(e)
	}
	if d, e := (ResourceScope{}).AuthorizeResource(Resource{"asset", "one"}); d != Unavailable || !errors.Is(e, ErrResourceScopeClosed) {
		t.Fatalf("zero scope: %v %v", d, e)
	}
}

func TestResourceScopeFreshDecisionForSameResource(t *testing.T) {
	var calls int
	f := newScopeFixture(t, func(context.Context, Identity, Operation, Resource) (Decision, error) {
		calls++
		if calls == 1 {
			return Allow, nil
		}
		return Deny, nil
	})
	b := scopeBoundary(t, f)
	err := b.AuthorizeResourceRequest(context.Background(), scopePrepare, "asset.read", func(_ context.Context, s ResourceScope) {
		r := Resource{Type: "asset", Reference: "same-resource"}
		for _, want := range []Decision{Allow, Deny} {
			if d, e := s.AuthorizeResource(r); d != want || e != nil {
				t.Errorf("decision %v %v; wanted %v", d, e, want)
			}
		}
	})
	if err != nil || calls != 2 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}
