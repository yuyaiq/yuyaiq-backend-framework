package security_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

type authnFunc func(context.Context) (security.Identity, error)

func (f authnFunc) Authenticate(ctx context.Context) (security.Identity, error) { return f(ctx) }

type operationFunc func(context.Context, security.Identity, security.Operation) (security.Decision, error)

func (f operationFunc) AuthorizeOperation(ctx context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
	return f(ctx, id, op)
}

type resourceFunc func(context.Context, security.Identity, security.Operation, security.Resource) (security.Decision, error)

func (f resourceFunc) AuthorizeResource(ctx context.Context, id security.Identity, op security.Operation, r security.Resource) (security.Decision, error) {
	return f(ctx, id, op, r)
}

func makeID(t testing.TB, authority, subject, externalTenant string) security.Identity {
	t.Helper()
	id, err := security.NewIdentity(security.SubjectKey{Authority: authority, Subject: subject}, externalTenant, security.Human)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func boundary(t testing.TB, b security.Bindings, required security.Capabilities) security.Boundary {
	t.Helper()
	p, err := security.NewBoundary(b, required)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func authn(t testing.TB) authnFunc {
	t.Helper()
	id := makeID(t, "fixture/realm", "actor-17", "tenant-external")
	return func(context.Context) (security.Identity, error) { return id, nil }
}

const getOperation security.Operation = "GET-inventory"

func resource(ref string) security.Resource {
	return security.Resource{Type: "Inventory", Reference: ref}
}

// Independent table-backed fixture. These checks exist only in tests.
type directoryFixture struct {
	identity security.Identity
	ops      map[security.Operation]struct{}
	objects  map[security.Resource]struct{}
}

func (f directoryFixture) Authenticate(context.Context) (security.Identity, error) {
	return f.identity, nil
}

func (f directoryFixture) AuthorizeOperation(_ context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
	_, ok := f.ops[op]
	if id.Subject() == f.identity.Subject() && ok {
		return security.Allow, nil
	}
	return security.Deny, nil
}

func (f directoryFixture) AuthorizeResource(_ context.Context, id security.Identity, op security.Operation, r security.Resource) (security.Decision, error) {
	_, ok := f.objects[r]
	if id.Subject() == f.identity.Subject() && op == getOperation && ok {
		return security.Allow, nil
	}
	return security.Deny, nil
}

// Independent fixture that represents a pre-resolved assertion and exact target.
type assertionFixture struct {
	identity security.Identity
	target   security.Resource
}

func (f assertionFixture) Authenticate(context.Context) (security.Identity, error) {
	return f.identity, nil
}

func (f assertionFixture) AuthorizeOperation(_ context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
	switch {
	case op != getOperation:
		return security.Deny, nil
	case id != f.identity:
		return security.Deny, nil
	default:
		return security.Allow, nil
	}
}

func (f assertionFixture) AuthorizeResource(_ context.Context, id security.Identity, op security.Operation, r security.Resource) (security.Decision, error) {
	switch r.Reference {
	case "temporarily-unavailable":
		return security.Unavailable, security.ErrUnavailable
	default:
		if r == f.target && id == f.identity && op == getOperation {
			return security.Allow, nil
		}
		return security.Deny, nil
	}
}

// The consuming routine is identical for both independently implemented ports.
func readInventory(ctx context.Context, b security.Boundary, r security.Resource) (security.Decision, error) {
	ctx, err := b.Authenticate(ctx)
	if err != nil {
		return security.Unavailable, err
	}
	if d, err := b.AuthorizeOperation(ctx, getOperation); d != security.Allow || err != nil {
		return d, err
	}
	return b.AuthorizeResource(ctx, getOperation, r)
}

func TestProviderInterchangeability(t *testing.T) {
	a := directoryFixture{makeID(t, "directory/tenant-1", "17", "tenant-1"), map[security.Operation]struct{}{getOperation: {}},
		map[security.Resource]struct{}{resource("alpha"): {}}}
	b := assertionFixture{makeID(t, "assertion/realm-2", "17", "realm-2"), resource("beta")}
	for _, tc := range []struct {
		name     string
		ports    security.Bindings
		object   security.Resource
		other    security.Resource
		whenDown error
	}{
		{"directory", security.Bindings{Authenticator: a, OperationAuthorizer: a, ResourceAuthorizer: a}, resource("alpha"), resource("beta"), nil},
		{"assertion", security.Bindings{Authenticator: b, OperationAuthorizer: b, ResourceAuthorizer: b}, resource("beta"), resource("alpha"), security.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := boundary(t, tc.ports, security.Authentication|security.OperationAuthorization|security.ResourceAuthorization)
			if d, e := readInventory(context.Background(), c, tc.object); d != security.Allow || e != nil {
				t.Fatalf("expected allow; got %v, %v", d, e)
			}
			if d, e := readInventory(context.Background(), c, tc.other); d != security.Deny || e != nil {
				t.Fatalf("operation ALLOW cannot authorize another ref; got %v, %v", d, e)
			}
			want := security.Deny
			if tc.whenDown != nil {
				want = security.Unavailable
			}
			if d, e := readInventory(context.Background(), c, resource("temporarily-unavailable")); d != want || !errors.Is(e, tc.whenDown) {
				t.Fatalf("got %v, %v; want %v, %v", d, e, want, tc.whenDown)
			}
		})
	}
}

func TestIndependentAuthoritiesAndCapabilities(t *testing.T) {
	const badCapability security.Capabilities = 1 << 7
	var noProvider *directoryFixture
	for _, tc := range []struct {
		name string
		b    security.Bindings
		need security.Capabilities
		want error
	}{
		{"missing exact resource", security.Bindings{Authenticator: authn(t)}, security.ResourceAuthorization, security.ErrUnsupportedCapability},
		{"missing authenticator", security.Bindings{}, security.Authentication, security.ErrUnsupportedCapability},
		{"unknown required bit", security.Bindings{Authenticator: authn(t)}, badCapability, security.ErrInvalidConfiguration},
		{"no ports", security.Bindings{}, 0, security.ErrInvalidConfiguration},
		{"typed nil pointer", security.Bindings{Authenticator: noProvider}, 0, security.ErrInvalidConfiguration},
		{"typed nil function", security.Bindings{Authenticator: authnFunc(nil)}, 0, security.ErrInvalidConfiguration},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, e := security.NewBoundary(tc.b, tc.need)
			if !errors.Is(e, tc.want) || b.Capabilities() != 0 {
				t.Fatalf("want %v and empty boundary; got %v and %v", tc.want, e, b.Capabilities())
			}
		})
	}
	authenticate := boundary(t, security.Bindings{Authenticator: authn(t)}, security.Authentication)
	ctx, err := authenticate.Authenticate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	operationCalls := 0
	op := boundary(t, security.Bindings{OperationAuthorizer: operationFunc(func(_ context.Context, id security.Identity, _ security.Operation) (security.Decision, error) {
		operationCalls++
		if id.Subject().Subject == "actor-17" {
			return security.Allow, nil
		}
		return security.Deny, nil
	})}, security.OperationAuthorization)
	if d, e := op.AuthorizeOperation(ctx, getOperation); d != security.Allow || e != nil {
		t.Fatalf("separate operation authority: %v, %v", d, e)
	}
	if d, e := op.AuthorizeResource(ctx, getOperation, resource("alpha")); d != security.Unavailable || !errors.Is(e, security.ErrUnsupportedCapability) || operationCalls != 1 {
		t.Fatalf("resource fell back or failed ambiguously: %v, %v, %d", d, e, operationCalls)
	}
	exact := boundary(t, security.Bindings{ResourceAuthorizer: resourceFunc(func(_ context.Context, id security.Identity, op security.Operation, r security.Resource) (security.Decision, error) {
		if id.Subject().Authority == "fixture/realm" && r.Reference == "alpha" && op == getOperation {
			return security.Allow, nil
		}
		return security.Deny, nil
	})}, security.ResourceAuthorization)
	if d, e := exact.AuthorizeResource(ctx, getOperation, resource("alpha")); d != security.Allow || e != nil {
		t.Fatalf("separate resource authority: %v, %v", d, e)
	}
	if d, e := exact.AuthorizeOperation(ctx, getOperation); d == security.Allow || !errors.Is(e, security.ErrUnsupportedCapability) {
		t.Fatalf("resource-only composition must not authorize operation: %v, %v", d, e)
	}
}

func TestIdentityNamespacesAndTenantBoundary(t *testing.T) {
	a := makeID(t, "one/realm", "用户42", "external-north")
	b := makeID(t, "two/realm", "用户42", "external-north")
	c := makeID(t, "one", "realm/用户42", "external-north")
	keys := map[security.SubjectKey]bool{a.Subject(): true, b.Subject(): true, c.Subject(): true}
	if len(keys) != 3 || a.Kind() != security.Human {
		t.Fatal("identity key collision or principal kind changed")
	}
	if i, err := security.NewIdentity(a.Subject(), "", security.Unspecified); err != nil || i.ExternalTenant() != "" || i.Kind() != security.Unspecified {
		t.Fatalf("optional fields: %v, %v", i, err)
	}
	for _, tc := range []struct {
		key    security.SubjectKey
		tenant string
		kind   security.PrincipalKind
	}{
		{security.SubjectKey{}, "", security.Human},
		{security.SubjectKey{Authority: "issuer", Subject: "actor\n"}, "", security.Human},
		{a.Subject(), "  ", security.Human},
		{a.Subject(), "", security.PrincipalKind(200)},
	} {
		if _, e := security.NewIdentity(tc.key, tc.tenant, tc.kind); !errors.Is(e, security.ErrInvalidIdentity) {
			t.Fatal("accepted an invalid identity")
		}
	}
	p := boundary(t, security.Bindings{Authenticator: authnFunc(func(context.Context) (security.Identity, error) { return a, nil })}, security.Authentication)
	type headerLike struct{}
	caller := context.WithValue(context.Background(), headerLike{}, b)
	if _, ok := security.IdentityFromContext(caller); ok {
		t.Fatal("outside context material became an identity")
	}
	ctx, err := p.Authenticate(caller)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := security.IdentityFromContext(ctx); !ok || id != a {
		t.Fatal("authenticated identity not stored")
	}
	if _, ok := tenant.FromContext(ctx); ok {
		t.Fatal("external tenant was implicitly mapped")
	}
	local := tenant.Scope{TenantID: 7, CallerID: "local-record"}
	if got, ok := tenant.FromContext(tenant.WithTrustedScope(ctx, local)); !ok || got != local {
		t.Fatal("explicit application tenant scope not compatible")
	}
}

func TestAuthorizationFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		d       security.Decision
		err     error
		want    security.Decision
		wantErr error
	}{
		{"allow", security.Allow, nil, security.Allow, nil},
		{"deny", security.Deny, nil, security.Deny, nil},
		{"zero", security.Decision(0), nil, security.Unavailable, security.ErrUnavailable},
		{"unknown", security.Decision(255), nil, security.Unavailable, security.ErrUnavailable},
		{"allow plus error", security.Allow, errors.New("private provider detail"), security.Unavailable, security.ErrUnavailable},
		{"deny plus error", security.Deny, errors.New("private provider detail"), security.Unavailable, security.ErrUnavailable},
		{"explicit unsupported", security.Unavailable, security.ErrUnsupportedCapability, security.Unavailable, security.ErrUnsupportedCapability},
		{"invalid provider configuration", security.Allow, security.ErrInvalidConfiguration, security.Unavailable, security.ErrInvalidConfiguration},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := boundary(t, security.Bindings{Authenticator: authn(t),
				OperationAuthorizer: operationFunc(func(context.Context, security.Identity, security.Operation) (security.Decision, error) {
					return tc.d, tc.err
				}),
				ResourceAuthorizer: resourceFunc(func(context.Context, security.Identity, security.Operation, security.Resource) (security.Decision, error) {
					return tc.d, tc.err
				}),
			}, security.Authentication|security.OperationAuthorization|security.ResourceAuthorization)
			ctx, e := b.Authenticate(context.Background())
			if e != nil {
				t.Fatal(e)
			}
			for _, check := range []func() (security.Decision, error){
				func() (security.Decision, error) { return b.AuthorizeOperation(ctx, getOperation) },
				func() (security.Decision, error) { return b.AuthorizeResource(ctx, getOperation, resource("alpha")) },
			} {
				d, err := check()
				if d != tc.want || !errors.Is(err, tc.wantErr) || (err != nil && strings.Contains(err.Error(), "private provider detail")) {
					t.Fatalf("decision=%v error=%v, want %v %v", d, err, tc.want, tc.wantErr)
				}
			}
		})
	}
}

func TestRequestValidationBeforeAuthority(t *testing.T) {
	b := boundary(t, security.Bindings{Authenticator: authn(t),
		OperationAuthorizer: operationFunc(func(context.Context, security.Identity, security.Operation) (security.Decision, error) {
			t.Fatal("operation provider unexpectedly invoked")
			return 0, nil
		}),
		ResourceAuthorizer: resourceFunc(func(context.Context, security.Identity, security.Operation, security.Resource) (security.Decision, error) {
			t.Fatal("resource provider unexpectedly invoked")
			return 0, nil
		}),
	}, security.Authentication|security.OperationAuthorization|security.ResourceAuthorization)
	if d, e := b.AuthorizeOperation(context.Background(), getOperation); d == security.Allow || !errors.Is(e, security.ErrUnauthenticated) {
		t.Fatalf("unauthenticated: %v, %v", d, e)
	}
	ctx, err := b.Authenticate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d, e := b.AuthorizeOperation(ctx, ""); d == security.Allow || !errors.Is(e, security.ErrInvalidRequest) {
		t.Fatalf("invalid operation: %v, %v", d, e)
	}
	if d, e := b.AuthorizeResource(ctx, getOperation, resource("")); d == security.Allow || !errors.Is(e, security.ErrInvalidRequest) {
		t.Fatalf("invalid resource: %v, %v", d, e)
	}
}

func TestAuthenticationFailsClosed(t *testing.T) {
	verified, err := boundary(t, security.Bindings{Authenticator: authn(t)}, security.Authentication).Authenticate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		err, want error
	}{
		{"provider rejects", fmt.Errorf("remote detail: %w", security.ErrUnauthenticated), security.ErrUnauthenticated},
		{"provider unavailable", errors.New("remote detail"), security.ErrUnavailable},
		{"invalid provider identity", nil, security.ErrInvalidIdentity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := boundary(t, security.Bindings{Authenticator: authnFunc(func(context.Context) (security.Identity, error) { return security.Identity{}, tc.err })}, security.Authentication)
			if returned, err := b.Authenticate(verified); returned != nil || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "remote detail") {
				t.Fatalf("prior identity reused or bad error: %v %v", returned, err)
			}
		})
	}
}

func TestCancellationBeforeAndDuringCalls(t *testing.T) {
	for _, tc := range []string{"auth", "operation", "resource"} {
		t.Run(tc, func(t *testing.T) {
			calls := 0
			raw, cancel := context.WithCancel(context.Background())
			defer cancel()
			id := makeID(t, "transport", "subject", "")
			b := boundary(t, security.Bindings{
				Authenticator: authnFunc(func(context.Context) (security.Identity, error) {
					calls++
					if tc == "auth" {
						cancel()
					}
					return id, nil
				}),
				OperationAuthorizer: operationFunc(func(context.Context, security.Identity, security.Operation) (security.Decision, error) {
					calls++
					cancel()
					return security.Allow, nil
				}),
				ResourceAuthorizer: resourceFunc(func(context.Context, security.Identity, security.Operation, security.Resource) (security.Decision, error) {
					calls++
					cancel()
					return security.Allow, nil
				}),
			}, security.Authentication|security.OperationAuthorization|security.ResourceAuthorization)
			ctx, e := b.Authenticate(raw)
			if tc == "auth" {
				if ctx != nil || !errors.Is(e, context.Canceled) {
					t.Fatalf("late identity: %v %v", ctx, e)
				}
			} else {
				if e != nil {
					t.Fatal(e)
				}
				var result security.Decision
				if tc == "operation" {
					result, e = b.AuthorizeOperation(ctx, getOperation)
				} else {
					result, e = b.AuthorizeResource(ctx, getOperation, resource("b"))
				}
				if result != security.Unavailable || !errors.Is(e, context.Canceled) {
					t.Fatalf("late decision: %v %v", result, e)
				}
				if _, ok := security.IdentityFromContext(ctx); ok {
					t.Fatal("canceled context exposed identity")
				}
			}
			before := calls
			if c, e := b.Authenticate(raw); c != nil || !errors.Is(e, context.Canceled) || calls != before {
				t.Fatal("canceled context invoked provider")
			}
			expired, clear := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer clear()
			if _, e := b.AuthorizeOperation(expired, getOperation); !errors.Is(e, context.DeadlineExceeded) || calls != before {
				t.Fatal("expired deadline reached provider")
			}
		})
	}
}

func TestConcurrentSharedBoundary(t *testing.T) {
	f := assertionFixture{makeID(t, "assertion", "tech-neutral-42", ""), resource("alpha")}
	b := boundary(t, security.Bindings{Authenticator: f, OperationAuthorizer: f, ResourceAuthorizer: f}, security.Authentication|security.OperationAuthorization|security.ResourceAuthorization)
	var wg sync.WaitGroup
	for i := 0; i < 48; i++ {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if d, e := readInventory(ctx, b, resource("alpha")); d != security.Allow || e != nil {
				t.Errorf("request: %v %v", d, e)
			}
			if d, e := readInventory(ctx, b, resource("other")); d != security.Deny || e != nil {
				t.Errorf("wrong resource: %v %v", d, e)
			}
		})
	}
	wg.Wait()
}

// TestConcurrentMultiIdentityIsolation exercises one Boundary and independent
// request contexts. Authorization rules belong to the fixture, not the Boundary.
func TestConcurrentMultiIdentityIsolation(t *testing.T) {
	type evidenceKey struct{}
	type requestKey struct{}
	type identityFields struct {
		subject security.SubjectKey
		tenant  string
		kind    security.PrincipalKind
	}
	north := identityFields{security.SubjectKey{Authority: "fixture/east", Subject: "shared"}, "north", security.Human}
	south := identityFields{security.SubjectKey{Authority: "fixture/west", Subject: "shared"}, "south", security.Workload}
	other := identityFields{security.SubjectKey{Authority: "fixture/east", Subject: "other"}, "north", security.Human}
	wrongTenant := identityFields{north.subject, "south", security.Human}
	fields := func(id security.Identity) identityFields {
		return identityFields{id.Subject(), id.ExternalTenant(), id.Kind()}
	}
	identities := make(map[int]security.Identity)
	for i, f := range []identityFields{north, south, other, wrongTenant} {
		id, err := security.NewIdentity(f.subject, f.tenant, f.kind)
		if err != nil {
			t.Fatal(err)
		}
		identities[i+1] = id
	}
	const read, write, remove security.Operation = "inventory.read", "inventory.write", "inventory.remove"
	northA, northB, southA := resource("north/a"), resource("north/b"), resource("south/a")
	type scenario struct {
		name                         string
		evidence                     int
		identity                     identityFields
		op                           security.Operation
		target                       security.Resource
		opDecision, resourceDecision security.Decision
		authError, resourceError     error
		hold, cancel                 bool
	}
	cases := []scenario{
		{name: "north_allow", evidence: 1, identity: north, op: read, target: northA, opDecision: security.Allow, resourceDecision: security.Allow, hold: true},
		{name: "south_allow", evidence: 2, identity: south, op: write, target: southA, opDecision: security.Allow, resourceDecision: security.Allow},
		{name: "other_subject_allow", evidence: 3, identity: other, op: read, target: northB, opDecision: security.Allow, resourceDecision: security.Allow},
		{name: "same_subject_wrong_authority", evidence: 2, identity: south, op: read, target: northA, opDecision: security.Allow, resourceDecision: security.Deny},
		{name: "same_subject_wrong_tenant", evidence: 4, identity: wrongTenant, op: read, target: northA, opDecision: security.Deny, resourceDecision: security.Deny},
		{name: "other_request_subject", evidence: 3, identity: other, op: read, target: northA, opDecision: security.Allow, resourceDecision: security.Deny},
		{name: "different_exact_object", evidence: 1, identity: north, op: read, target: northB, opDecision: security.Allow, resourceDecision: security.Deny},
		{name: "operation_denied", evidence: 1, identity: north, op: remove, target: northA, opDecision: security.Deny, resourceDecision: security.Deny},
		{name: "missing_evidence", op: read, target: northA, authError: security.ErrUnauthenticated},
		{name: "auth_unavailable", evidence: -1, op: read, target: southA, authError: security.ErrUnavailable},
		{name: "resource_unavailable", evidence: 1, identity: north, op: read, target: resource("north/unavailable"), opDecision: security.Allow, resourceDecision: security.Unavailable, resourceError: security.ErrUnavailable},
		{name: "canceled_during_resource_check", evidence: 1, identity: north, op: read, target: northA, opDecision: security.Allow, resourceDecision: security.Unavailable, resourceError: context.Canceled, hold: true, cancel: true},
	}
	// Separate the provider's fixed grants from the expected outcomes above.
	operations := map[identityFields]map[security.Operation]bool{
		north: {read: true}, south: {read: true, write: true}, other: {read: true},
	}
	type grant struct {
		identity identityFields
		op       security.Operation
		target   security.Resource
	}
	resources := map[grant]bool{{north, read, northA}: true, {south, write, southA}: true, {other, read, northB}: true}
	const repeats = 4
	total := len(cases) * repeats
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	type request struct {
		scenario scenario
		ID       int
	}
	start := make(chan struct{})
	release := make(chan struct{})
	ready := make(chan struct{}, total)
	entered := make(chan request, total)
	var wg sync.WaitGroup
	defer wg.Wait()
	mismatch := func(ctx context.Context, id security.Identity, op security.Operation) (request, bool) {
		req, ok := ctx.Value(requestKey{}).(request)
		if !ok || req.scenario.authError != nil || fields(id) != req.scenario.identity || op != req.scenario.op {
			t.Errorf("request %d: authorizer received wrong context, identity or operation", req.ID)
			return req, true
		}
		return req, false
	}
	b := boundary(t, security.Bindings{
		Authenticator: authnFunc(func(ctx context.Context) (security.Identity, error) {
			ev, ok := ctx.Value(evidenceKey{}).(int)
			if !ok {
				return security.Identity{}, security.ErrUnauthenticated
			}
			if ev == -1 {
				return security.Identity{}, security.ErrUnavailable
			}
			id, ok := identities[ev]
			if !ok {
				return security.Identity{}, security.ErrUnauthenticated
			}
			return id, nil
		}),
		OperationAuthorizer: operationFunc(func(ctx context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
			if _, wrong := mismatch(ctx, id, op); wrong {
				return security.Unavailable, security.ErrInvalidRequest
			}
			if operations[fields(id)][op] {
				return security.Allow, nil
			}
			return security.Deny, nil
		}),
		ResourceAuthorizer: resourceFunc(func(ctx context.Context, id security.Identity, op security.Operation, target security.Resource) (security.Decision, error) {
			req, wrong := mismatch(ctx, id, op)
			if wrong || target != req.scenario.target {
				t.Errorf("request %d: authorizer received wrong exact resource", req.ID)
				return security.Unavailable, security.ErrInvalidRequest
			}
			if req.scenario.hold {
				entered <- req
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			if target == (security.Resource{Type: "Inventory", Reference: "north/unavailable"}) {
				return security.Unavailable, security.ErrUnavailable
			}
			if resources[grant{fields(id), op, target}] {
				return security.Allow, nil
			}
			return security.Deny, nil
		}),
	}, security.Authentication|security.OperationAuthorization|security.ResourceAuthorization)

	check := func(req request, stage string, d security.Decision, err error, want security.Decision, wantErr error) {
		if d != want || !errors.Is(err, wantErr) {
			t.Errorf("request %d %s %s: got %v/%v, want %v/%v", req.ID, req.scenario.name, stage, d, err, want, wantErr)
		}
	}
	var cancelHeld []context.CancelFunc
	for i := 0; i < total; i++ {
		sc := cases[i%len(cases)]
		req := request{sc, i}
		raw, cancel := context.WithCancel(ctx)
		if sc.cancel {
			cancelHeld = append(cancelHeld, cancel)
		}
		wg.Go(func() {
			defer cancel()
			var input context.Context = context.WithValue(raw, requestKey{}, req)
			if sc.evidence != 0 {
				input = context.WithValue(input, evidenceKey{}, sc.evidence)
			}
			ready <- struct{}{}
			select {
			case <-start:
			case <-ctx.Done():
				return
			}
			authed, err := b.Authenticate(input)
			if sc.authError != nil {
				if authed != nil || !errors.Is(err, sc.authError) {
					t.Errorf("request %d %s: authentication %v", i, sc.name, err)
				}
				d, e := b.AuthorizeOperation(input, sc.op)
				check(req, "operation without identity", d, e, security.Unavailable, security.ErrUnauthenticated)
				d, e = b.AuthorizeResource(input, sc.op, sc.target)
				check(req, "resource without identity", d, e, security.Unavailable, security.ErrUnauthenticated)
				return
			}
			if err != nil {
				t.Errorf("request %d %s: authentication %v", i, sc.name, err)
				return
			}
			if id, ok := security.IdentityFromContext(authed); !ok || fields(id) != sc.identity {
				t.Errorf("request %d %s: wrong trusted identity", i, sc.name)
			}
			if _, ok := security.IdentityFromContext(input); ok {
				t.Errorf("request %d: input context was contaminated", i)
			}
			d, e := b.AuthorizeOperation(authed, sc.op)
			check(req, "operation", d, e, sc.opDecision, nil)
			d, e = b.AuthorizeResource(authed, sc.op, sc.target)
			check(req, "resource", d, e, sc.resourceDecision, sc.resourceError)
			id, ok := security.IdentityFromContext(authed)
			if sc.cancel && ok || !sc.cancel && (!ok || fields(id) != sc.identity) {
				t.Errorf("request %d %s: wrong identity after delegation", i, sc.name)
			}
		})
	}
	for i := 0; i < total; i++ {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("request start barrier timed out")
		}
	}
	close(start)
	// Hold both surviving and canceled requests inside the resource provider.
	// Cancel only the latter, then let the survivors complete at the same gate.
	for i := 0; i < 2*repeats; i++ {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("resource overlap barrier timed out")
		}
	}
	for _, cancel := range cancelHeld {
		cancel()
	}
	close(release)
	wg.Wait()
}
