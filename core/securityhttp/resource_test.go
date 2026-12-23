package securityhttp_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	sh "github.com/yuyaiq/yuyaiq-backend-framework/core/securityhttp"
)

type resourcePort func(context.Context, security.Identity, security.Operation, security.Resource) (security.Decision, error)

func (p resourcePort) AuthorizeResource(ctx context.Context, id security.Identity, op security.Operation, r security.Resource) (security.Decision, error) {
	return p(ctx, id, op, r)
}

const allResourcePorts = security.Authentication | security.OperationAuthorization | security.ResourceAuthorization

func TestResourceRouteConfiguration(t *testing.T) {
	a := authentication(func(context.Context) (security.Identity, error) { panic("composition must not call provider") })
	z := authorization(func(context.Context, security.Identity, security.Operation) (security.Decision, error) {
		panic("composition must not call provider")
	})
	res := resourcePort(func(context.Context, security.Identity, security.Operation, security.Resource) (security.Decision, error) {
		panic("composition must not call provider")
	})
	attach := sh.Bearer(func(ctx context.Context, _ string) (context.Context, error) { return ctx, nil })
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, c := range []struct {
		name     string
		bindings security.Bindings
		route    sh.Route
		evidence sh.Evidence
		want     error
	}{
		{"complete", security.Bindings{Authenticator: a, OperationAuthorizer: z, ResourceAuthorizer: res}, sh.Route{Mode: sh.ResourceProtected, Operation: "item.read"}, attach, nil},
		{"no_auth", security.Bindings{OperationAuthorizer: z, ResourceAuthorizer: res}, sh.Route{Mode: sh.ResourceProtected, Operation: "item.read"}, attach, security.ErrUnsupportedCapability},
		{"no_operation", security.Bindings{Authenticator: a, ResourceAuthorizer: res}, sh.Route{Mode: sh.ResourceProtected, Operation: "item.read"}, attach, security.ErrUnsupportedCapability},
		{"no_resource", security.Bindings{Authenticator: a, OperationAuthorizer: z}, sh.Route{Mode: sh.ResourceProtected, Operation: "item.read"}, attach, security.ErrUnsupportedCapability},
		{"missing_operation_value", security.Bindings{Authenticator: a, OperationAuthorizer: z, ResourceAuthorizer: res}, sh.Route{Mode: sh.ResourceProtected}, attach, security.ErrInvalidConfiguration},
		{"invalid_operation_value", security.Bindings{Authenticator: a, OperationAuthorizer: z, ResourceAuthorizer: res}, sh.Route{Mode: sh.ResourceProtected, Operation: "invalid\noperation"}, attach, security.ErrInvalidConfiguration},
		{"no_preparer", security.Bindings{Authenticator: a, OperationAuthorizer: z, ResourceAuthorizer: res}, sh.Route{Mode: sh.ResourceProtected, Operation: "item.read"}, sh.Evidence{}, security.ErrInvalidConfiguration},
		{"existing_public", security.Bindings{Authenticator: a}, sh.Route{Mode: sh.Public}, sh.Evidence{}, nil},
		{"existing_auth", security.Bindings{Authenticator: a}, sh.Route{Mode: sh.Authenticated}, attach, nil},
		{"existing_operation", security.Bindings{Authenticator: a, OperationAuthorizer: z}, sh.Route{Mode: sh.OperationProtected, Operation: "item.read"}, attach, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, e := security.NewBoundary(c.bindings, 0)
			if e != nil {
				t.Fatal(e)
			}
			if h, e := sh.Wrap(b, c.evidence, c.route, next); !errors.Is(e, c.want) || (h != nil) != (c.want == nil) {
				t.Fatalf("result %T %v; expected %v", h, e, c.want)
			}
		})
	}
}

func TestResourceGateFailureAndOptIn(t *testing.T) {
	id := identity(t, "issuer", "subject", "external")
	for _, c := range []struct {
		name                        string
		op, res                     security.Decision
		opErr, resErr               error
		mode                        sh.Mode
		status                      int
		handlerCalls, resourceCalls int
	}{
		{"operation_denied", security.Deny, security.Allow, nil, nil, sh.ResourceProtected, 403, 0, 0},
		{"operation_technical", security.Allow, security.Allow, errors.New("private-provider-error"), nil, sh.ResourceProtected, 503, 0, 0},
		{"resource_denied", security.Allow, security.Deny, nil, nil, sh.ResourceProtected, 403, 1, 1},
		{"resource_error", security.Allow, security.Allow, nil, errors.New("private-provider-error"), sh.ResourceProtected, 503, 1, 1},
		{"no_scope_outside_resource_route", security.Allow, security.Allow, nil, nil, sh.OperationProtected, 503, 1, 0},
		{"no_opt_in", security.Allow, security.Allow, nil, nil, 0, 204, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			handlers, resources, actions := 0, 0, 0
			a := authentication(func(context.Context) (security.Identity, error) { return id, nil })
			z := authorization(func(context.Context, security.Identity, security.Operation) (security.Decision, error) {
				return c.op, c.opErr
			})
			port := resourcePort(func(context.Context, security.Identity, security.Operation, security.Resource) (security.Decision, error) {
				resources++
				return c.res, c.resErr
			})
			b, e := security.NewBoundary(security.Bindings{Authenticator: a, OperationAuthorizer: z, ResourceAuthorizer: port}, allResourcePorts)
			if e != nil {
				t.Fatal(e)
			}
			var h http.Handler
			if c.mode == 0 {
				h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if _, ok := sh.ResourceScopeFromContext(r.Context()); ok {
						t.Error("out-of-scope route acquired capability")
					}
					w.WriteHeader(204)
				})
			} else {
				h, e = sh.Wrap(b, sh.Bearer(func(ctx context.Context, _ string) (context.Context, error) { return ctx, nil }), sh.Route{Mode: c.mode, Operation: "item.read"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					handlers++
					if !sh.RequireResource(w, r, security.Resource{Type: "item", Reference: "exact-341"}) {
						return
					}
					actions++
					w.WriteHeader(204)
				}))
				if e != nil {
					t.Fatal(e)
				}
			}
			r := httptest.NewRequest("GET", "/anything", nil)
			r.Header.Set("Authorization", "Bearer fixture-a")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.status || handlers != c.handlerCalls || resources != c.resourceCalls || actions != 0 || strings.Contains(w.Body.String(), "private-provider-error") {
				t.Errorf("status=%d handler=%d port=%d actions=%d", w.Code, handlers, resources, actions)
			}
		})
	}
}

type resourceRoundProof struct{}
type roundSlot struct {
	entered chan struct{}
	release chan struct{}
	closed  chan error
	calls   atomic.Int32
}

func roundOperation(n int) security.Operation {
	if (n/6)%2 == 0 {
		return "item.read"
	}
	return "item.update"
}
func TestResourceConcurrentLifecycle(t *testing.T) {
	const count = 48
	ids := [4]security.Identity{
		identity(t, "issuer-A", "shared", "tenant-1"), identity(t, "issuer-B", "shared", "tenant-1"),
		identity(t, "issuer-A", "other", "tenant-2"), identity(t, "issuer-B", "other", "tenant-2"),
	}
	ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	wait := func(ch <-chan struct{}) bool {
		select {
		case <-ch:
			return true
		case <-ctx.Done():
			return false
		}
	}
	var slots [count]roundSlot
	for i := range slots {
		slots[i] = roundSlot{entered: make(chan struct{}, 1), release: make(chan struct{}), closed: make(chan error, 1)}
	}
	survivorRelease := make(chan struct{})
	var once sync.Once
	releaseSurvivors := func() { once.Do(func() { close(survivorRelease) }) }
	defer releaseSurvivors()
	cancelObserved := make(chan struct{}, count)

	a := authentication(func(c context.Context) (security.Identity, error) {
		n, ok := c.Value(resourceRoundProof{}).(int)
		if !ok || n < 0 || n >= count {
			return security.Identity{}, security.ErrUnauthenticated
		}
		return ids[n%4], nil
	})
	z := authorization(func(c context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
		n, ok := c.Value(resourceRoundProof{}).(int)
		if !ok || ids[n%4] != id || op != roundOperation(n) {
			t.Error("operation contamination")
			return security.Unavailable, security.ErrUnavailable
		}
		return security.Allow, nil
	})
	provider := resourcePort(func(c context.Context, id security.Identity, op security.Operation, r security.Resource) (security.Decision, error) {
		n, ok := c.Value(resourceRoundProof{}).(int)
		if !ok || ids[n%4] != id || op != roundOperation(n) || r.Type != "item" || !strings.HasPrefix(r.Reference, fmt.Sprintf("%d/", n)) {
			t.Error("resource binding contamination")
			return security.Unavailable, security.ErrUnavailable
		}
		slots[n].calls.Add(1)
		switch r.Reference[strings.IndexByte(r.Reference, '/')+1:] {
		case "first":
			slots[n].entered <- struct{}{}
			switch n % 6 {
			case 0:
				if wait(c.Done()) {
					cancelObserved <- struct{}{}
				} else {
					t.Error("cancellation not propagated")
				}
				return security.Allow, nil
			case 1:
				if !wait(slots[n].release) {
					t.Error("scope close not observed")
				}
				return security.Allow, nil // stale decision, after outer wrapper returned
			default:
				if !wait(survivorRelease) {
					t.Error("survivor barrier not released")
				}
				if c.Err() != nil {
					t.Error("unrelated scope canceled")
				}
				return security.Allow, nil
			}
		case "second", "parallel":
			if n%6 == 3 || n%6 == 5 {
				return security.Deny, nil
			}
			if n%6 == 4 {
				return security.Unavailable, errors.New("fixture-provider-fault")
			}
			return security.Allow, nil
		default:
			t.Error("provider received noncanonical resource")
			return security.Unavailable, security.ErrInvalidRequest
		}
	})
	b, e := security.NewBoundary(security.Bindings{Authenticator: a, OperationAuthorizer: z, ResourceAuthorizer: provider}, allResourcePorts)
	if e != nil {
		t.Fatal(e)
	}
	evidence := sh.Bearer(func(c context.Context, token string) (context.Context, error) {
		n, e := strconv.Atoi(token)
		if e != nil || n < 0 || n >= count {
			return nil, security.ErrUnauthenticated
		}
		return context.WithValue(c, resourceRoundProof{}, n), nil
	})
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, e := strconv.Atoi(r.PathValue("id"))
		if e != nil || n < 0 || n >= count {
			w.WriteHeader(400)
			return
		}
		scope, ok := sh.ResourceScopeFromContext(r.Context())
		got, has := security.IdentityFromContext(r.Context())
		if !ok || !has || got != ids[n%4] || r.Context().Value(resourceRoundProof{}) != nil || r.Header.Get("Authorization") != "" {
			t.Error("wrong business projection")
			w.WriteHeader(500)
			return
		}
		target := func(name string) security.Resource {
			return security.Resource{Type: "item", Reference: fmt.Sprintf("%d/%s", n, name)}
		}
		if n%6 == 1 {
			go func() {
				d, e := scope.AuthorizeResource(target("first"))
				if d != security.Unavailable || !errors.Is(e, security.ErrResourceScopeClosed) {
					slots[n].closed <- fmt.Errorf("late decision: %v %v", d, e)
					return
				}
				if d, e := scope.AuthorizeResource(target("second")); d != security.Unavailable || !errors.Is(e, security.ErrResourceScopeClosed) {
					slots[n].closed <- fmt.Errorf("post-close decision: %v %v", d, e)
					return
				}
				slots[n].closed <- nil
			}()
			if !wait(slots[n].entered) {
				t.Error("authorization did not start")
			}
			w.WriteHeader(204)
			return
		}
		if !sh.RequireResource(w, r, target("first")) {
			return
		}
		if n%6 == 0 {
			t.Error("ALLOW accepted after cancellation")
			return
		}
		parallelResult := make(chan error, 1)
		go func() {
			d, e := scope.AuthorizeResource(target("parallel"))
			if (n%6 == 2 && d == security.Allow && e == nil) || ((n%6 == 3 || n%6 == 5) && d == security.Deny && e == nil) || (n%6 == 4 && d == security.Unavailable && errors.Is(e, security.ErrUnavailable)) {
				parallelResult <- nil
				return
			}
			parallelResult <- fmt.Errorf("parallel=%v %v", d, e)
		}()
		// Sequential use of the same capability after the first Allow; can
		// overlap the parallel call without sharing the resource argument.
		ok = sh.RequireResource(w, r, target("second"))
		select {
		case e := <-parallelResult:
			if e != nil {
				t.Error(e)
			}
		case <-ctx.Done():
			t.Error("parallel decision blocked")
		}
		if ok {
			w.WriteHeader(204)
		}
	})
	mux := http.NewServeMux()
	for _, op := range []security.Operation{"item.read", "item.update"} {
		h, e := sh.Wrap(b, evidence, sh.Route{Mode: sh.ResourceProtected, Operation: op}, next)
		if e != nil {
			t.Fatal(e)
		}
		pattern := "GET /" + string(op) + "/{id}"
		mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r)
			n, _ := strconv.Atoi(r.PathValue("id"))
			if n%6 == 1 {
				close(slots[n].release)
			}
		}))
	}
	app := httptest.NewServer(mux)
	defer app.Close()
	type response struct {
		status int
		err    error
	}
	results := make([]chan response, count)
	cancels := make([]context.CancelFunc, count)
	for n := range count {
		var c context.Context
		c, cancels[n] = context.WithCancel(ctx)
		defer cancels[n]()
		results[n] = make(chan response, 1)
		go func() {
			req, e := http.NewRequestWithContext(c, "GET", fmt.Sprintf("%s/%s/%d?operation=forged", app.URL, roundOperation(n), n), nil)
			if e != nil {
				results[n] <- response{err: e}
				return
			}
			req.Header.Set("Authorization", fmt.Sprintf("Bearer %d", n))
			req.Header.Set("X-Operation", "forged-operation")
			req.Header.Set("X-User-ID", "forged-user")
			res, e := app.Client().Do(req)
			if e != nil {
				results[n] <- response{err: e}
				return
			}
			_, e = io.Copy(io.Discard, res.Body)
			res.Body.Close()
			results[n] <- response{res.StatusCode, e}
		}()
	}
	for n := range count {
		if n%6 != 1 && !wait(slots[n].entered) {
			t.Fatalf("request %d missed barrier", n)
		}
	}
	for n := 0; n < count; n += 6 {
		cancels[n]()
	}
	releaseSurvivors()
	status := [6]int{0, 204, 204, 403, 503, 403}
	for n := range count {
		select {
		case r := <-results[n]:
			if n%6 == 0 {
				if !errors.Is(r.err, context.Canceled) {
					t.Errorf("client %d cancellation %v", n, r.err)
				}
			} else if r.err != nil || r.status != status[n%6] {
				t.Errorf("client %d status %d: %v", n, r.status, r.err)
			}
		case <-ctx.Done():
			t.Fatalf("client %d unfinished", n)
		}
		if n%6 == 1 {
			select {
			case e := <-slots[n].closed:
				if e != nil {
					t.Error(e)
				}
			case <-ctx.Done():
				t.Fatal("in-flight decision stuck")
			}
		}
		want := int32(3)
		if n%6 <= 1 {
			want = 1
		}
		if slots[n].calls.Load() != want {
			t.Errorf("request %d calls=%d want=%d", n, slots[n].calls.Load(), want)
		}
	}
	for range 8 {
		if !wait(cancelObserved) {
			t.Fatal("server did not observe all eight selective cancellations")
		}
	}
}

func TestResourceHTTPHandlerExitClosesScope(t *testing.T) {
	for _, mode := range []string{"normal", "error_status", "panic"} {
		t.Run(mode, func(t *testing.T) {
			var calls int
			a := authentication(func(context.Context) (security.Identity, error) {
				return identity(t, "issuer", "subject", "tenant"), nil
			})
			z := authorization(func(context.Context, security.Identity, security.Operation) (security.Decision, error) {
				return security.Allow, nil
			})
			port := resourcePort(func(context.Context, security.Identity, security.Operation, security.Resource) (security.Decision, error) {
				calls++
				return security.Allow, nil
			})
			b, e := security.NewBoundary(security.Bindings{Authenticator: a, OperationAuthorizer: z, ResourceAuthorizer: port}, allResourcePorts)
			if e != nil {
				t.Fatal(e)
			}
			var retained security.ResourceScope
			var wireContext context.Context
			evidence := sh.Bearer(func(ctx context.Context, _ string) (context.Context, error) { wireContext = ctx; return ctx, nil })
			h, e := sh.Wrap(b, evidence, sh.Route{Mode: sh.ResourceProtected, Operation: "item.read"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var ok bool
				retained, ok = sh.ResourceScopeFromContext(r.Context())
				if !ok || wireContext.Err() != nil {
					t.Error("scope was not active in handler")
				}
				if mode == "error_status" {
					w.WriteHeader(500)
					return
				}
				if mode == "panic" {
					panic("fixture panic")
				}
				w.WriteHeader(204)
			}))
			if e != nil {
				t.Fatal(e)
			}
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("Authorization", "Bearer fixture-a")
			rec := httptest.NewRecorder()
			var value any
			func() { defer func() { value = recover() }(); h.ServeHTTP(rec, r) }()
			if mode == "panic" {
				if value != "fixture panic" {
					t.Fatalf("panic not propagated: %v", value)
				}
			} else if value != nil || (mode == "error_status" && rec.Code != 500) || (mode == "normal" && rec.Code != 204) {
				t.Fatalf("unexpected exit %v %d", value, rec.Code)
			}
			if r.Context().Err() != nil || wireContext == nil || !errors.Is(wireContext.Err(), context.Canceled) {
				t.Error("wrong cancellation lifetime")
			}
			if d, e := retained.AuthorizeResource(security.Resource{Type: "item", Reference: "target"}); d != security.Unavailable || !errors.Is(e, security.ErrResourceScopeClosed) || calls != 0 {
				t.Fatalf("post-exit decision %v %v, calls %d", d, e, calls)
			}
		})
	}
}
