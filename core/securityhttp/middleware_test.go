package securityhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	sh "github.com/yuyaiq/yuyaiq-backend-framework/core/securityhttp"
)

type authentication func(context.Context) (security.Identity, error)

func (f authentication) Authenticate(ctx context.Context) (security.Identity, error) { return f(ctx) }

type authorization func(context.Context, security.Identity, security.Operation) (security.Decision, error)

func (f authorization) AuthorizeOperation(ctx context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
	return f(ctx, id, op)
}

type proofKey struct{}
type upstreamKey struct{}

func identity(t testing.TB, authority, user, tenant string) security.Identity {
	t.Helper()
	i, e := security.NewIdentity(security.SubjectKey{Authority: authority, Subject: user}, tenant, security.Human)
	if e != nil {
		t.Fatal(e)
	}
	return i
}

func setup(t testing.TB, a authentication, z authorization) security.Boundary {
	t.Helper()
	var bindings security.Bindings
	if a != nil {
		bindings.Authenticator = a
	}
	if z != nil {
		bindings.OperationAuthorizer = z
	}
	b, e := security.NewBoundary(bindings, 0)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func attach(ctx context.Context, token string) (context.Context, error) {
	return context.WithValue(ctx, proofKey{}, token), nil
}

func wrap(t testing.TB, b security.Boundary, e sh.Evidence, mode sh.Mode, op security.Operation, h http.Handler) http.Handler {
	t.Helper()
	n, err := sh.Wrap(b, e, sh.Route{Mode: mode, Operation: op}, h)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCompositionRejectsInvalidRoutes(t *testing.T) {
	auth := setup(t, func(context.Context) (security.Identity, error) { return security.Identity{}, security.ErrUnavailable }, nil)
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	e := sh.Bearer(attach)
	for _, x := range []struct {
		name  string
		b     security.Boundary
		e     sh.Evidence
		route sh.Route
		h     http.Handler
		err   error
	}{
		{"undeclared", auth, e, sh.Route{}, next, security.ErrInvalidConfiguration},
		{"unknown_mode", auth, e, sh.Route{Mode: 91}, next, security.ErrInvalidConfiguration},
		{"public_with_operation", auth, e, sh.Route{Mode: sh.Public, Operation: "x"}, next, security.ErrInvalidConfiguration},
		{"authenticated_with_operation", auth, e, sh.Route{Mode: sh.Authenticated, Operation: "x"}, next, security.ErrInvalidConfiguration},
		{"protected_without_operation", auth, e, sh.Route{Mode: sh.OperationProtected}, next, security.ErrInvalidConfiguration},
		{"protected_invalid_operation", auth, e, sh.Route{Mode: sh.OperationProtected, Operation: "read\n"}, next, security.ErrInvalidConfiguration},
		{"no_authentication", security.Boundary{}, e, sh.Route{Mode: sh.Authenticated}, next, security.ErrUnsupportedCapability},
		{"no_authorization", auth, e, sh.Route{Mode: sh.OperationProtected, Operation: "read"}, next, security.ErrUnsupportedCapability},
		{"missing_evidence", auth, sh.Evidence{}, sh.Route{Mode: sh.Authenticated}, next, security.ErrInvalidConfiguration},
		{"nil_bearer_attachment", auth, sh.Bearer(nil), sh.Route{Mode: sh.Authenticated}, next, security.ErrInvalidConfiguration},
		{"invalid_challenge", auth, sh.Evidence{Prepare: e.Prepare, Challenge: "Bearer\r\nX-Bad: x"}, sh.Route{Mode: sh.Authenticated}, next, security.ErrInvalidConfiguration},
		{"nil_handler", auth, e, sh.Route{Mode: sh.Public}, nil, security.ErrInvalidConfiguration},
		{"typed_nil_handler", auth, e, sh.Route{Mode: sh.Public}, http.HandlerFunc(nil), security.ErrInvalidConfiguration},
	} {
		t.Run(x.name, func(t *testing.T) {
			h, err := sh.Wrap(x.b, x.e, x.route, x.h)
			if h != nil || !errors.Is(err, x.err) {
				t.Fatalf("handler=%v error=%v", h != nil, err)
			}
		})
	}
}

func TestWireBearerSyntax(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fields    []string
		alias, ok bool
	}{
		{"missing", nil, false, false}, {"valid", []string{"Bearer sample-value"}, false, true},
		{"scheme_case_spaces", []string{"bEaReR  value+._~/=="}, false, true},
		{"duplicate", []string{"Bearer a", "Bearer b"}, false, false},
		{"empty_first", []string{"", "Bearer value"}, false, false},
		{"case_alias", []string{"Bearer value"}, true, false},
		{"comma", []string{"Bearer a, Bearer b"}, false, false},
		{"basic", []string{"Basic xx"}, false, false}, {"empty", []string{"Bearer   "}, false, false},
		{"tab", []string{"Bearer\tvalue"}, false, false}, {"tail", []string{"Bearer value "}, false, false},
		{"newline", []string{"Bearer value\n"}, false, false}, {"nul", []string{"Bearer a\x00b"}, false, false},
		{"padding_only", []string{"Bearer =="}, false, false}, {"middle_equals", []string{"Bearer a=b"}, false, false},
		{"non_ascii", []string{"Bearer café"}, false, false}, {"max", []string{"Bearer " + strings.Repeat("a", 4096)}, false, true},
		{"too_large", []string{"Bearer " + strings.Repeat("a", 4097)}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/?access_token=not-used", nil)
			r.AddCookie(&http.Cookie{Name: "access_token", Value: "not-used"})
			for _, v := range tc.fields {
				r.Header.Add("Authorization", v)
			}
			if tc.alias {
				r.Header["authorization"] = []string{"Bearer other"}
			}
			var hit int
			e := sh.Bearer(func(c context.Context, v string) (context.Context, error) { hit++; return attach(c, v) })
			c, err := e.Prepare(r)
			if tc.ok && (err != nil || c == nil || hit != 1) {
				t.Fatalf("valid evidence: %v", err)
			}
			if !tc.ok && (err != security.ErrUnauthenticated || c != nil || hit != 0) {
				t.Fatalf("invalid evidence: %v", err)
			}
		})
	}
}

func TestSecurityModesAndProblemHTTP(t *testing.T) {
	alice := identity(t, "configured", "one", "external-north")
	type scenario struct {
		name                         string
		mode                         sh.Mode
		header                       string
		aerr                         error
		decision                     security.Decision
		zerr                         error
		status, auth, authz, handler int
		code                         string
	}
	for _, s := range []scenario{
		{"public", sh.Public, "Bearer a", nil, 0, nil, 204, 0, 0, 1, ""},
		{"authenticated", sh.Authenticated, "Bearer a", nil, 0, nil, 204, 1, 0, 1, ""},
		{"missing", sh.Authenticated, "", nil, 0, nil, 401, 0, 0, 0, "UNAUTHENTICATED"},
		{"invalid", sh.Authenticated, "Bearer a", security.ErrUnauthenticated, 0, nil, 401, 1, 0, 0, "UNAUTHENTICATED"},
		{"fault", sh.Authenticated, "Bearer a", errors.New("private fixture detail"), 0, nil, 503, 1, 0, 0, "SECURITY_UNAVAILABLE"},
		{"invalid_identity", sh.Authenticated, "Bearer a", security.ErrInvalidIdentity, 0, nil, 503, 1, 0, 0, "SECURITY_UNAVAILABLE"},
		{"allow", sh.OperationProtected, "Bearer a", nil, security.Allow, nil, 204, 1, 1, 1, ""},
		{"deny", sh.OperationProtected, "Bearer a", nil, security.Deny, nil, 403, 1, 1, 0, "FORBIDDEN"},
		{"unavailable", sh.OperationProtected, "Bearer a", nil, security.Unavailable, nil, 503, 1, 1, 0, "SECURITY_UNAVAILABLE"},
		{"unknown", sh.OperationProtected, "Bearer a", nil, 91, nil, 503, 1, 1, 0, "SECURITY_UNAVAILABLE"},
		{"allow_with_error", sh.OperationProtected, "Bearer a", nil, security.Allow, errors.New("private fixture detail"), 503, 1, 1, 0, "SECURITY_UNAVAILABLE"},
		{"decision_invalid_credential", sh.OperationProtected, "Bearer a", nil, security.Unavailable, security.ErrUnauthenticated, 503, 1, 1, 0, "SECURITY_UNAVAILABLE"},
		{"decision_deadline", sh.OperationProtected, "Bearer a", nil, security.Allow, context.DeadlineExceeded, 503, 1, 1, 0, "TIMEOUT"},
	} {
		t.Run(s.name, func(t *testing.T) {
			var ac, zc, hc atomic.Int32
			b := setup(t, func(ctx context.Context) (security.Identity, error) {
				ac.Add(1)
				if _, ok := security.IdentityFromContext(ctx); ok || ctx.Value(proofKey{}) != "a" {
					return security.Identity{}, errors.New("invalid fixture context")
				}
				if s.aerr != nil {
					return security.Identity{}, s.aerr
				}
				return alice, nil
			}, func(ctx context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
				zc.Add(1)
				if op != "trusted.read" || id != alice || ctx.Value(proofKey{}) != "a" {
					return 0, errors.New("operation or proof changed")
				}
				return s.decision, s.zerr
			})
			var op security.Operation
			if s.mode == sh.OperationProtected {
				op = "trusted.read"
			}
			h := wrap(t, b, sh.Bearer(attach), s.mode, op, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hc.Add(1)
				id, ok := security.IdentityFromContext(r.Context())
				if ok != (s.mode != sh.Public) || ok && id != alice || r.Context().Value(proofKey{}) != nil || r.Header.Get("Authorization") != "" {
					t.Error("unexpected business identity or evidence")
				}
				if _, has := r.Context().Deadline(); !has || httpx.CorrelationID(r.Context()) != "trace-test" {
					t.Error("request scope lost")
				}
				w.WriteHeader(204)
			}))
			mux := http.NewServeMux()
			mux.Handle("POST /objects/{key}", h)
			srv := httptest.NewServer(httpx.RequestScope(2*time.Second, mux))
			defer srv.Close()
			req, _ := http.NewRequest("POST", srv.URL+"/objects/one?operation=client.override&access_token=not-used", strings.NewReader(`{"operation":"client.override"}`))
			if s.header != "" {
				req.Header.Set("Authorization", s.header)
			}
			for _, k := range []string{"X-User-ID", "X-Tenant-ID", "X-Roles", "X-Permissions", "X-Authenticated-User", "X-Operation"} {
				req.Header.Set(k, "client.override")
			}
			req.Header.Set(httpx.CorrelationHeader, "trace-test")
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != s.status || int(ac.Load()) != s.auth || int(zc.Load()) != s.authz || int(hc.Load()) != s.handler {
				t.Fatalf("status %d, calls %d/%d/%d", res.StatusCode, ac.Load(), zc.Load(), hc.Load())
			}
			if res.Header.Get("WWW-Authenticate") != map[bool]string{true: "Bearer", false: ""}[s.status == 401] {
				t.Error("unexpected challenge")
			}
			if s.code != "" {
				var p problem.Details
				if err := json.NewDecoder(res.Body).Decode(&p); err != nil || res.Header.Get("Content-Type") != "application/problem+json" ||
					res.Header.Get("Cache-Control") != "no-store" || p.Status != s.status || p.Code != s.code || p.Title != http.StatusText(s.status) ||
					p.Type != "urn:ybf:problem:"+s.code || p.CorrelationID != "trace-test" || strings.Contains(p.Detail, "fixture") {
					t.Fatalf("unexpected problem representation: %#v, %v", p, err)
				}
			}
		})
	}
}

func TestExistingIdentityAndEvidenceScope(t *testing.T) {
	old := identity(t, "upstream", "old", "outside")
	current := identity(t, "current", "new", "external")
	up := setup(t, func(context.Context) (security.Identity, error) { return old, nil }, nil)
	p, err := up.Authenticate(context.WithValue(t.Context(), upstreamKey{}, "keep"))
	if err != nil {
		t.Fatal(err)
	}
	var hits int
	b := setup(t, func(ctx context.Context) (security.Identity, error) {
		hits++
		if _, ok := security.IdentityFromContext(ctx); ok {
			t.Error("upstream identity reached authenticator")
		}
		if ctx.Value(proofKey{}) != "new" {
			return security.Identity{}, security.ErrUnauthenticated
		}
		return current, nil
	}, nil)
	for _, tc := range []struct {
		name   string
		e      sh.Evidence
		mode   sh.Mode
		status int
		auth   int
	}{
		{"public_masks", sh.Evidence{}, sh.Public, 204, 0},
		{"protected_reauthenticates", sh.Bearer(attach), sh.Authenticated, 204, 1},
		{"wrong_evidence_never_uses_upstream", sh.Bearer(func(c context.Context, _ string) (context.Context, error) { return attach(c, "wrong") }), sh.Authenticated, 401, 1},
		{"detached_scope", sh.Evidence{Prepare: func(*http.Request) (context.Context, error) { return p, nil }}, sh.Authenticated, 503, 0},
		{"changed_lifetime", sh.Evidence{Prepare: func(r *http.Request) (context.Context, error) { return context.WithoutCancel(r.Context()), nil }}, sh.Authenticated, 503, 0},
		{"non_bearer_failure", sh.Evidence{Prepare: func(*http.Request) (context.Context, error) { return nil, security.ErrUnauthenticated }}, sh.Authenticated, 401, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits = 0
			req := httptest.NewRequest("GET", "/", nil).WithContext(p)
			req.Header.Set("Authorization", "Bearer new")
			rr := httptest.NewRecorder()
			handler := wrap(t, b, tc.e, tc.mode, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id, ok := security.IdentityFromContext(r.Context())
				if (tc.mode == sh.Public && ok) || (tc.mode == sh.Authenticated && (!ok || id != current)) || r.Context().Value(upstreamKey{}) != "keep" {
					t.Error("unexpected projected context")
				}
				w.WriteHeader(204)
			}))
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.status || hits != tc.auth {
				t.Fatalf("status=%d attempts=%d", rr.Code, hits)
			}
			if tc.name == "non_bearer_failure" && rr.Header().Get("WWW-Authenticate") != "" {
				t.Fatal("unexpected bearer challenge")
			}
		})
	}
}

func TestDetectedCancellationPreventsAllow(t *testing.T) {
	for _, stage := range []string{"authentication", "authorization", "before_request", "deadline"} {
		t.Run(stage, func(t *testing.T) {
			id := identity(t, "issuer", "one", "north")
			var checkCalls, handlerCalls int
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if stage == "deadline" {
				var finish context.CancelFunc
				ctx, finish = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer finish()
			}
			b := setup(t, func(ctx context.Context) (security.Identity, error) {
				if stage == "authentication" {
					cancel()
				}
				return id, nil
			}, func(ctx context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
				checkCalls++
				cancel()
				return security.Allow, nil
			})
			if stage == "before_request" {
				cancel()
			}
			h := wrap(t, b, sh.Bearer(attach), sh.OperationProtected, "read", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { handlerCalls++ }))
			r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer fixture")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if handlerCalls != 0 || checkCalls != map[bool]int{true: 1}[stage == "authorization"] {
				t.Fatal("execution after invalidation")
			}
			if stage == "deadline" && (w.Code != 503 || !strings.Contains(w.Body.String(), `"code":"TIMEOUT"`)) {
				t.Fatal("deadline mapping")
			}
			if stage != "deadline" && w.Body.Len() != 0 {
				t.Fatal("wrote after incoming cancellation")
			}
		})
	}
}

func TestConcurrentRequestsHTTP(t *testing.T) {
	const n = 48
	bucket := func(i int) int { return (i + 6 - (i/6)%2) % 6 }
	type key struct{ index int }
	base, end := context.WithTimeout(t.Context(), 15*time.Second)
	defer end()
	ready, canceled := make(chan int, n), make(chan int, n)
	release := make(chan struct{})
	var closed bool
	defer func() {
		if !closed {
			close(release)
		}
	}()
	cancelFn := make([]context.CancelFunc, n)
	identities := [4]security.Identity{
		identity(t, "A", "one", "north"), identity(t, "B", "one", "south"),
		identity(t, "A", "two", "north"), identity(t, "B", "two", "south"),
	}
	var handlerCalls, checks atomic.Int32
	mux := http.NewServeMux()
	for a := range 2 {
		b := setup(t, func(ctx context.Context) (security.Identity, error) {
			x, ok := ctx.Value(proofKey{}).(key)
			if !ok || x.index < 0 || x.index >= n || x.index%2 != a {
				return security.Identity{}, security.ErrUnauthenticated
			}
			return identities[x.index%4], nil
		}, func(ctx context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
			x, ok := ctx.Value(proofKey{}).(key)
			if !ok || id != identities[x.index%4] || x.index%2 != a || op != security.Operation(fmt.Sprintf("op/%d", x.index/2%2)) {
				t.Error("request identity or operation mixed")
				return 0, security.ErrUnavailable
			}
			checks.Add(1)
			ready <- x.index
			if bucket(x.index) == 0 {
				select {
				case <-ctx.Done():
					canceled <- x.index
				case <-base.Done():
				}
				return security.Allow, nil
			}
			select {
			case <-release:
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-base.Done():
				return 0, base.Err()
			}
			switch bucket(x.index) {
			case 1, 2:
				return security.Deny, nil
			case 3:
				return security.Unavailable, nil
			default:
				return security.Allow, nil
			}
		})
		e := sh.Evidence{Prepare: func(r *http.Request) (context.Context, error) {
			var i int
			if _, err := fmt.Sscanf(r.Header.Get("Authorization"), "Fixture index-%d", &i); err != nil {
				return nil, security.ErrUnauthenticated
			}
			return context.WithValue(r.Context(), proofKey{}, key{i}), nil
		}}
		for o := range 2 {
			mux.Handle(fmt.Sprintf("GET /%d/%d", a, o), wrap(t, b, e, sh.OperationProtected, security.Operation(fmt.Sprintf("op/%d", o)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handlerCalls.Add(1)
				id, ok := security.IdentityFromContext(r.Context())
				if !ok || id != identities[a+2*o] || r.Context().Value(proofKey{}) != nil || r.Header.Get("Authorization") != "" {
					t.Error("business request mixed or evidence exposed")
				}
				w.WriteHeader(204)
			})))
		}
	}
	s := httptest.NewServer(mux)
	defer s.Close()
	result := make(chan struct {
		i, status int
		err       error
	}, n)
	for i := range n {
		ctx, cancel := context.WithCancel(base)
		cancelFn[i] = cancel
		defer cancel()
		go func() {
			req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/%d/%d?operation=untrusted", s.URL, i%2, i/2%2), nil)
			req.Header.Set("Authorization", fmt.Sprintf("Fixture index-%d", i))
			r, e := s.Client().Do(req)
			status := 0
			if r != nil {
				status = r.StatusCode
				r.Body.Close()
			}
			result <- struct {
				i, status int
				err       error
			}{i, status, e}
		}()
	}
	seen := map[int]bool{}
	for range n {
		select {
		case i := <-ready:
			if seen[i] {
				t.Fatalf("duplicate authority call %d", i)
			}
			seen[i] = true
		case <-base.Done():
			t.Fatal("authentication/decision barrier timed out")
		}
	}
	for i := range n {
		if bucket(i) == 0 {
			cancelFn[i]()
		}
	}
	for range n / 6 {
		select {
		case <-canceled:
		case <-base.Done():
			t.Fatal("authority did not receive cancellation")
		}
	}
	close(release)
	closed = true
	for range n {
		select {
		case r := <-result:
			if bucket(r.i) == 0 {
				if !errors.Is(r.err, context.Canceled) {
					t.Errorf("client cancel %d: %v", r.i, r.err)
				}
				continue
			}
			if want := []int{0, 403, 403, 503, 204, 204}[bucket(r.i)]; r.err != nil || r.status != want {
				t.Errorf("client %d: %d, %v; want %d", r.i, r.status, r.err, want)
			}
		case <-base.Done():
			t.Fatal("response barrier timed out")
		}
	}
	if handlerCalls.Load() != 16 || checks.Load() != n {
		t.Fatalf("unexpected calls: %d/%d", handlerCalls.Load(), checks.Load())
	}
}

func TestEvidenceScopeCannotCrossRequests(t *testing.T) {
	id := identity(t, "issuer", "one", "external")
	var previous context.Context
	var auth, handlers int
	b := setup(t, func(ctx context.Context) (security.Identity, error) {
		auth++
		if ctx.Value(proofKey{}) != "ephemeral" {
			return security.Identity{}, security.ErrUnauthenticated
		}
		return id, nil
	}, nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers++
		if r.Context().Err() != nil || r.Context().Value(proofKey{}) != nil {
			t.Error("business lifetime or proof isolation incorrect")
		}
		w.WriteHeader(204)
	})
	evidence := sh.Evidence{Prepare: func(r *http.Request) (context.Context, error) {
		if previous == nil {
			previous, _ = attach(r.Context(), "ephemeral")
		}
		return previous, nil
	}}
	h := wrap(t, b, evidence, sh.Authenticated, "", next)
	for _, want := range []int{204, 503} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		if rec.Code != want {
			t.Fatalf("got %d, want %d", rec.Code, want)
		}
	}
	if auth != 1 || handlers != 1 || !errors.Is(previous.Err(), context.Canceled) {
		t.Fatal("prior evidence scope survived or reached another request")
	}
}

func TestIncomingDeadlineHTTP(t *testing.T) {
	id := identity(t, "issuer", "one", "external")
	var calls, handlerCalls atomic.Int32
	b := setup(t, func(context.Context) (security.Identity, error) { return id, nil },
		func(ctx context.Context, _ security.Identity, _ security.Operation) (security.Decision, error) {
			calls.Add(1)
			if _, ok := ctx.Deadline(); !ok {
				t.Error("authority lost HTTP deadline")
				return security.Unavailable, security.ErrUnavailable
			}
			<-ctx.Done()
			return security.Allow, nil
		})
	h := wrap(t, b, sh.Bearer(attach), sh.OperationProtected, "read", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		handlerCalls.Add(1)
	}))
	s := httptest.NewServer(httpx.RequestScope(150*time.Millisecond, h))
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", s.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer fixture")
	res, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var p problem.Details
	if e := json.NewDecoder(res.Body).Decode(&p); e != nil || res.StatusCode != 503 || p.Code != "TIMEOUT" ||
		calls.Load() != 1 || handlerCalls.Load() != 0 {
		t.Fatalf("deadline yielded status %d, code %s, calls %d/%d, error %v", res.StatusCode, p.Code, calls.Load(), handlerCalls.Load(), e)
	}
}
