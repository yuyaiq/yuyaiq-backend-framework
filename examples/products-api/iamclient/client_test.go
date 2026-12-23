package iamclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api"
)

const iamTenant = "11111111-1111-7111-8111-111111111111"
const actor = "22222222-2222-7222-8222-222222222222"
const resource = "33333333-3333-7333-8333-333333333333"
const goodScope = "{\"actor\":\"" + actor + "\",\"tenant\":\"" + iamTenant + "\"}"

func config(s *httptest.Server) Config {
	return Config{Origin: s.URL, OperationPath: "/operation", ResourcePath: "/resource", IAMTenantID: iamTenant, ProductsTenantID: 10, Timeout: 500 * time.Millisecond,
		TrustRoots: s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Credential: func(context.Context) (string, error) { return strings.Repeat("a", 32), nil },
	}
}
func validOperation(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, goodScope)
}

func TestAuthorizeConsultsEachDecisionAndRejectsRevocation(t *testing.T) {
	var calls, reads, fresh atomic.Int32
	var deny atomic.Bool
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer fixture-token" || len(r.Header.Values(backendHeader)) != 1 {
			t.Error("authority request not authenticated")
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/operation":
			if r.ContentLength != 0 {
				t.Error("unexpected operation payload")
			}
			validOperation(w)
		case "/resource":
			data, _ := io.ReadAll(r.Body)
			if string(data) != "{\"resourceRef\":\""+resource+"\"}" {
				t.Errorf("unexpected ref %q", data)
			}
			reads.Add(1)
			if deny.Load() {
				w.WriteHeader(403)
				return
			}
			w.WriteHeader(200)
		default:
			t.Error("unknown decision endpoint")
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	c := config(s)
	c.Credential = func(context.Context) (string, error) { fresh.Add(1); return strings.Repeat("b", 32), nil }
	client, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for _, denied := range []bool{false, true} {
		deny.Store(denied)
		scope, exact, err := client.Authorize(t.Context(), "fixture-token")
		if err != nil || scope.TenantID != 10 || scope.CallerID != actor {
			t.Fatalf("operation scope=%+v err=%v", scope, err)
		}
		allow, err := exact(t.Context(), resource)
		if denied && (allow || !errors.Is(err, products.ErrForbidden)) || !denied && (!allow || err != nil) {
			t.Fatalf("denied=%v allow=%v err=%v", denied, allow, err)
		}
		if ok, err := exact(t.Context(), "invalid"); ok || !errors.Is(err, ErrUnavailable) {
			t.Fatal("invalid reference was not rejected locally")
		}
	}
	if calls.Load() != 4 || reads.Load() != 2 || fresh.Load() != 4 {
		t.Fatalf("decision or credential reuse: %d %d %d", calls.Load(), reads.Load(), fresh.Load())
	}
}

func TestRejectsAmbiguousAuthorityResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body, media string
		status            int
		want              error
	}{
		{"unauthenticated", "sensitive", "text/plain", 401, products.ErrUnauthenticated},
		{"forbidden", "sensitive", "text/plain", 403, products.ErrForbidden},
		{"unexpected 2xx", goodScope, "application/json", 204, ErrUnavailable},
		{"unknown status", "sensitive", "text/plain", 502, ErrUnavailable},
		{"wrong tenant", strings.ReplaceAll(goodScope, iamTenant, resource), "application/json", 200, ErrUnavailable},
		{"duplicate actor", "{\"actor\":\"" + actor + "\",\"actor\":\"" + resource + "\",\"tenant\":\"" + iamTenant + "\"}", "application/json", 200, ErrUnavailable},
		{"noncanonical key", strings.ReplaceAll(goodScope, "\"actor\"", "\"Actor\""), "application/json", 200, ErrUnavailable},
		{"wrong media", goodScope, "text/plain", 200, ErrUnavailable},
		{"oversized", strings.Repeat(" ", 256) + goodScope, "application/json", 200, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.media)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer s.Close()
			client, err := New(config(s))
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			scope, check, err := client.Authorize(t.Context(), "fixture-token")
			if scope != (tenant.Scope{}) || check != nil || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("scope=%+v err=%v", scope, err)
			}
		})
	}
}
func TestNoRedirectNoPlaintextAndDeadline(t *testing.T) {
	var redirected atomic.Bool
	for _, mode := range []string{"redirect", "timeout", "untrusted TLS"} {
		t.Run(mode, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					redirected.Store(true)
					validOperation(w)
					return
				}
				if mode == "redirect" {
					http.Redirect(w, r, "/redirected", 307)
					return
				}
				<-r.Context().Done()
			}))
			defer s.Close()
			cfg := config(s)
			bad := cfg
			bad.Origin = strings.Replace(cfg.Origin, "https://", "http://", 1)
			if _, err := New(bad); err == nil {
				t.Fatal("accepted plaintext origin")
			}
			cfg.Timeout = 100 * time.Millisecond
			if mode == "untrusted TLS" {
				cfg.TrustRoots = nil
			}
			c, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.CloseIdleConnections()
			start := time.Now()
			_, _, err = c.Authorize(t.Context(), "fixture-token")
			if !errors.Is(err, ErrUnavailable) || time.Since(start) > 2*time.Second || redirected.Load() {
				t.Fatalf("err=%v, redirected=%v", err, redirected.Load())
			}
		})
	}
}
func TestResourceMustReturnEmptyAllow(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/operation" {
			validOperation(w)
			return
		}
		_, _ = io.WriteString(w, "{\"allowed\":true}")
	}))
	defer s.Close()
	c, err := New(config(s))
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	_, check, err := c.Authorize(t.Context(), "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := check(t.Context(), resource); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unexpected allow %v %v", ok, err)
	}
}
