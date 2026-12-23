package securityhttp_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	sh "github.com/yuyaiq/yuyaiq-backend-framework/core/securityhttp"
)

type compositionProof struct{}

type compositionFixtureCase struct {
	identity         security.Identity
	operation        security.Operation
	resource         security.Resource
	opDecision       security.Decision
	resourceDecision security.Decision
	resourceError    error
	cancellable      bool
}

type compositionAuthenticator struct {
	authority string
	cases     map[int]compositionFixtureCase
	calls     atomic.Int32
}

func (f *compositionAuthenticator) Authenticate(ctx context.Context) (security.Identity, error) {
	f.calls.Add(1)
	index, ok := ctx.Value(compositionProof{}).(int)
	item, exists := f.cases[index]
	if !ok || !exists {
		return security.Identity{}, security.ErrUnauthenticated
	}
	return item.identity, nil
}

type compositionAuthorizer struct {
	authorities            map[string]bool
	cases                  map[int]compositionFixtureCase
	opCalls, resourceCalls atomic.Int32
	violations             atomic.Int32
	exactResourceCalls     map[int]*atomic.Int32
	arrived                chan struct{}
	canceled               chan struct{}
}

func (f *compositionAuthorizer) checked(ctx context.Context, id security.Identity) bool {
	if !f.authorities[id.Subject().Authority] || ctx.Value(compositionProof{}) != nil {
		f.violations.Add(1)
		return false
	}
	return true
}

func (f *compositionAuthorizer) AuthorizeOperation(ctx context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
	f.opCalls.Add(1)
	if !f.checked(ctx, id) {
		return security.Unavailable, security.ErrUnavailable
	}
	for _, item := range f.cases {
		if item.identity == id && item.operation == op {
			return item.opDecision, nil
		}
	}
	f.violations.Add(1)
	return security.Unavailable, security.ErrUnavailable
}

func (f *compositionAuthorizer) AuthorizeResource(ctx context.Context, id security.Identity, op security.Operation, res security.Resource) (security.Decision, error) {
	f.resourceCalls.Add(1)
	if !f.checked(ctx, id) {
		return security.Unavailable, security.ErrUnavailable
	}
	for index, item := range f.cases {
		if item.identity != id || item.operation != op || item.resource != res {
			continue
		}
		if n := f.exactResourceCalls[index]; n != nil {
			n.Add(1)
		}
		if item.cancellable {
			f.arrived <- struct{}{}
			<-ctx.Done()
			f.canceled <- struct{}{}
			// A provider can already have computed Allow while the caller canceled.
			// Boundary's final check must still withhold it from the application.
			return security.Allow, nil
		}
		return item.resourceDecision, item.resourceError
	}
	f.violations.Add(1)
	return security.Unavailable, security.ErrUnavailable
}

func compositionIdentity(t *testing.T, auth, sub, tenant string, kind security.PrincipalKind) security.Identity {
	t.Helper()
	id, e := security.NewIdentity(security.SubjectKey{Authority: auth, Subject: sub}, tenant, kind)
	if e != nil {
		t.Fatal(e)
	}
	return id
}

func compositionBoundary(t *testing.T, a *compositionAuthenticator, z *compositionAuthorizer) security.Boundary {
	t.Helper()
	b, e := security.NewComposedBoundary(security.CompositionConfig{
		Bindings:  security.Bindings{Authenticator: a, OperationAuthorizer: z, ResourceAuthorizer: z},
		Required:  security.Authentication | security.OperationAuthorization | security.ResourceAuthorization,
		Authority: a.authority,
		Trust: []security.TrustBinding{
			{Source: a, Recipient: z, Capability: security.OperationAuthorization, Mechanism: security.InProcess},
			{Source: a, Recipient: z, Capability: security.ResourceAuthorization, Mechanism: security.InProcess},
		},
	})
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func compositionWrap(t *testing.T, b security.Boundary, op security.Operation, h http.Handler) http.Handler {
	t.Helper()
	s, e := sh.Wrap(b, sh.Bearer(func(ctx context.Context, s string) (context.Context, error) {
		i, e := strconv.Atoi(s)
		if e != nil {
			return nil, security.ErrUnauthenticated
		}
		return context.WithValue(ctx, compositionProof{}, i), nil
	}), sh.Route{Mode: sh.ResourceProtected, Operation: op}, h)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func compositionSignal(t *testing.T, ctx context.Context, c <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-c:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func TestComposedBoundaryHTTPConcurrency48(t *testing.T) {
	const total = 48
	issuers := [2]string{"https://alpha.issuer.invalid", "https://beta.issuer.invalid"}
	ids := [4]security.Identity{
		compositionIdentity(t, issuers[0], "same-subject", "external-one", security.Human),
		compositionIdentity(t, issuers[1], "same-subject", "external-one", security.Human),
		compositionIdentity(t, issuers[0], "other-subject", "external-two", security.Workload),
		compositionIdentity(t, issuers[1], "other-subject", "external-two", security.Workload),
	}
	ops := [4]security.Operation{"catalog.read", "catalog.update", "catalog.legacy", "catalog.pending"}
	operationIndex := func(i int) int {
		if i >= 8 && i < 16 {
			return 2
		}
		if i >= 16 && i < 24 {
			return 3
		}
		return (i / 4) % 2
	}
	byIssuer := [2]map[int]compositionFixtureCase{{}, {}}
	var items [total]compositionFixtureCase
	for i := range total {
		it := compositionFixtureCase{identity: ids[i%4], operation: ops[operationIndex(i)],
			resource:   security.Resource{Type: "record", Reference: fmt.Sprintf("resource-%d", i)},
			opDecision: security.Allow, resourceDecision: security.Allow, cancellable: i < 8,
		}
		switch {
		case i < 8:
		case i < 16:
			it.opDecision = security.Deny
		case i < 24:
			it.opDecision = security.Unavailable
		case i < 32:
			it.resourceDecision = security.Deny
		case i < 40:
			it.resourceDecision, it.resourceError = security.Unavailable, errors.New("provider-private-integration-text")
		}
		byIssuer[i%2][i] = it
		items[i] = it
	}
	ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	var calls atomic.Int32
	consumer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i, e := strconv.Atoi(r.URL.Query().Get("i"))
		id, ok := security.IdentityFromContext(r.Context())
		if e != nil || i < 0 || i >= len(items) || !ok || id != items[i].identity || r.Context().Value(compositionProof{}) != nil ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
			w.WriteHeader(500)
			return
		}
		if !sh.RequireResource(w, r, items[i].resource) {
			return
		}
		calls.Add(1)
		w.WriteHeader(204)
	})
	var routes [2][4]http.Handler
	var az [2]*compositionAuthorizer
	var auth [2]*compositionAuthenticator
	for i, issuer := range issuers {
		auth[i] = &compositionAuthenticator{authority: issuer, cases: byIssuer[i]}
		az[i] = &compositionAuthorizer{authorities: map[string]bool{issuer: true}, cases: byIssuer[i],
			arrived: make(chan struct{}, 4), canceled: make(chan struct{}, 4), exactResourceCalls: map[int]*atomic.Int32{}}
		for index := range byIssuer[i] {
			az[i].exactResourceCalls[index] = new(atomic.Int32)
		}
		b := compositionBoundary(t, auth[i], az[i])
		for j, op := range ops {
			routes[i][j] = compositionWrap(t, b, op, consumer)
		}
	}
	type outcome struct {
		index, status int
		body          string
	}
	out := make(chan outcome, total)
	var cancel [8]context.CancelFunc
	for i := range total {
		reqCtx := ctx
		if i < 8 {
			reqCtx, cancel[i] = context.WithCancel(ctx)
			defer cancel[i]()
		}
		go func() {
			request := httptest.NewRequestWithContext(reqCtx, "GET", fmt.Sprintf("https://consumer.invalid/?i=%d", i), nil)
			request.Header.Set("Authorization", "Bearer "+strconv.Itoa(i))
			request.Header.Set("Proxy-Authorization", "fixture-proxy")
			request.Header.Set("X-Subject", "untrusted-integration-identity")
			w := httptest.NewRecorder()
			routes[i%2][operationIndex(i)].ServeHTTP(w, request)
			out <- outcome{i, w.Code, w.Body.String()}
		}()
	}
	for _, z := range az {
		for range 4 {
			compositionSignal(t, ctx, z.arrived, "resource decision cancellation barrier")
		}
	}
	for _, c := range cancel {
		c()
	}
	for _, z := range az {
		for range 4 {
			compositionSignal(t, ctx, z.canceled, "resource provider observed cancel")
		}
	}
	var seen [total]bool
	for range total {
		select {
		case r := <-out:
			if seen[r.index] {
				t.Fatalf("duplicate decision %d", r.index)
			}
			seen[r.index] = true
			want := 204
			switch {
			case r.index < 8:
				if r.body != "" || r.status != 200 {
					t.Errorf("canceled request %d emitted response: %d", r.index, r.status)
				}
				continue
			case r.index < 16 || r.index >= 24 && r.index < 32:
				want = 403
			case r.index < 24 || r.index < 40 && r.index >= 32:
				want = 503
			}
			if r.status != want || strings.Contains(r.body, "provider-private-integration-text") {
				t.Errorf("participant %d status %d want %d, or provider detail leaked", r.index, r.status, want)
			}
		case <-ctx.Done():
			t.Fatal("one or more middleware requests did not finish")
		}
	}
	if calls.Load() != 8 {
		t.Fatalf("admitted protected action count=%d; want 8", calls.Load())
	}
	for i, z := range az {
		if n := z.violations.Load(); n != 0 {
			t.Fatalf("provider %d saw %d identity/operation/resource violations", i, n)
		}
		if z.opCalls.Load() != 24 || z.resourceCalls.Load() != 16 || auth[i].calls.Load() != 24 {
			t.Errorf("issuer %d calls authn=%d op=%d resource=%d", i, auth[i].calls.Load(), z.opCalls.Load(), z.resourceCalls.Load())
		}
		for index, n := range z.exactResourceCalls {
			want := int32(1)
			if index >= 8 && index < 24 {
				want = 0
			}
			if n.Load() != want {
				t.Errorf("exact resource index %d dispatched %d times, want %d", index, n.Load(), want)
			}
		}
	}
}

func TestComposedBoundarySharedProviderPanicAndScopeClose(t *testing.T) {
	const first = "https://first.issuer.invalid"
	const second = "https://second.issuer.invalid"
	idA := compositionIdentity(t, first, "shared", "tenant-one", security.Human)
	idB := compositionIdentity(t, second, "shared", "tenant-two", security.Workload)
	caseA := compositionFixtureCase{identity: idA, operation: "catalog.read", resource: security.Resource{Type: "record", Reference: "a"}, opDecision: security.Allow, resourceDecision: security.Allow}
	caseB := compositionFixtureCase{identity: idB, operation: "catalog.update", resource: security.Resource{Type: "record", Reference: "b"}, opDecision: security.Allow, resourceDecision: security.Allow}
	z := &compositionAuthorizer{authorities: map[string]bool{first: true, second: true}, cases: map[int]compositionFixtureCase{64: caseA, 65: caseB}}
	a := &compositionAuthenticator{authority: first, cases: map[int]compositionFixtureCase{64: caseA}}
	b := &compositionAuthenticator{authority: second, cases: map[int]compositionFixtureCase{65: caseB}}
	ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	ready := make(chan struct{})
	finish := make(chan struct{})
	out := make(chan int, 1)
	var scopeA, scopeB security.ResourceScope
	panicMarker := errors.New("fixture business panic")
	consA := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ok bool
		scopeA, ok = sh.ResourceScopeFromContext(r.Context())
		if !ok || r.Context().Value(compositionProof{}) != nil || !sh.RequireResource(w, r, caseA.resource) {
			return
		}
		panic(panicMarker)
	})
	consB := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ok bool
		scopeB, ok = sh.ResourceScopeFromContext(r.Context())
		close(ready)
		select {
		case <-finish:
		case <-r.Context().Done():
			return
		}
		if ok && r.Context().Value(compositionProof{}) == nil && sh.RequireResource(w, r, caseB.resource) {
			w.WriteHeader(204)
		}
	})
	hA := compositionWrap(t, compositionBoundary(t, a, z), caseA.operation, consA)
	hB := compositionWrap(t, compositionBoundary(t, b, z), caseB.operation, consB)
	go func() {
		r := httptest.NewRequestWithContext(ctx, "GET", "https://consumer.invalid/", nil)
		r.Header.Set("Authorization", "Bearer 65")
		w := httptest.NewRecorder()
		hB.ServeHTTP(w, r)
		out <- w.Code
	}()
	compositionSignal(t, ctx, ready, "second composition resource scope")
	func() {
		defer func() {
			if p := recover(); p != panicMarker {
				t.Errorf("expected business handler panic, got %v", p)
			}
		}()
		r := httptest.NewRequestWithContext(ctx, "GET", "https://consumer.invalid/", nil)
		r.Header.Set("Authorization", "Bearer 64")
		hA.ServeHTTP(httptest.NewRecorder(), r)
	}()
	if d, e := scopeA.AuthorizeResource(caseA.resource); d != security.Unavailable || !errors.Is(e, security.ErrResourceScopeClosed) {
		t.Errorf("panicked handler's scope leaked past lifetime: %v %v", d, e)
	}
	if d, e := scopeB.AuthorizeResource(caseB.resource); d != security.Allow || e != nil {
		t.Errorf("other composition's live scope affected: %v %v", d, e)
	}
	close(finish)
	select {
	case code := <-out:
		if code != 204 {
			t.Errorf("surviving composition returned HTTP %d", code)
		}
	case <-ctx.Done():
		t.Fatal("surviving composition did not finish")
	}
	if d, e := scopeB.AuthorizeResource(caseB.resource); d != security.Unavailable || !errors.Is(e, security.ErrResourceScopeClosed) {
		t.Errorf("normally returned handler's scope leaked past lifetime: %v %v", d, e)
	}
	if z.opCalls.Load() != 2 || z.resourceCalls.Load() != 3 || z.violations.Load() != 0 {
		t.Errorf("unexpected shared provider calls: %d %d %d", z.opCalls.Load(), z.resourceCalls.Load(), z.violations.Load())
	}
}
