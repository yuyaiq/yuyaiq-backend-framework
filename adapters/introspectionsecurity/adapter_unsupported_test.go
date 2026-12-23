//go:build !linux || android

package introspectionsecurity

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/secureconfig"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	sh "github.com/yuyaiq/yuyaiq-backend-framework/core/securityhttp"
)

func TestUnsupportedCredentialFileFailsClosed(t *testing.T) {
	c := localConfig(t)
	// Prove the fixture is valid and the failure is the platform capability,
	// not a missing/malformed file or invalid adapter configuration.
	if raw, err := os.ReadFile(c.SecretFile); err != nil || string(raw) != "fixture value +:% " {
		t.Fatal("invalid fixture")
	}
	if raw, err := secureconfig.ReadSecretFile("client_secret", c.SecretFile, secureconfig.FileOptions{MaxBytes: maxSecretBytes}); raw != nil {
		t.Fatal("unsupported file custody returned bytes")
	} else {
		var issue secureconfig.Issue
		if !errors.As(err, &issue) || issue.Code() != secureconfig.Unsupported {
			t.Fatal("expected explicit unsupported custody")
		}
	}
	var provider, transport atomic.Int32
	c.Endpoint, c.RootCAFile = unitTLS(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { provider.Add(1) }))
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	real := a.client.Transport
	a.client.Transport = testRoundTrip(func(r *http.Request) (*http.Response, error) {
		transport.Add(1)
		return real.RoundTrip(r)
	})
	ctx, err := WithBearerEvidence(t.Context(), "genuine-opaque-fixture")
	if err != nil {
		t.Fatal(err)
	}
	check := func(ctx context.Context, want error) {
		t.Helper()
		id, err := a.Authenticate(ctx)
		if !errors.Is(err, want) || !reflect.DeepEqual(id, security.Identity{}) || transport.Load() != 0 || provider.Load() != 0 {
			t.Fatal("unsupported credential did not fail closed before outbound request")
		}
	}
	check(ctx, security.ErrUnavailable)
	if e := os.WriteFile(c.SecretFile, []byte("rotated-fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	check(ctx, security.ErrUnavailable)
	check(t.Context(), security.ErrUnauthenticated)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	check(canceled, context.Canceled)
	b, err := security.NewBoundary(a.Bindings(), security.Authentication)
	if err != nil || b.Capabilities() != security.Authentication {
		t.Fatal("introspection authentication-only contract changed")
	}
	var business atomic.Int32
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { business.Add(1) })
	ev := sh.Bearer(WithBearerEvidence)
	if _, err := sh.Wrap(b, ev, sh.Route{Mode: sh.ResourceProtected, Operation: "catalog.read"}, handler); !errors.Is(err, security.ErrUnsupportedCapability) {
		t.Fatal("unexpected authorization capability")
	}
	protected, err := sh.Wrap(b, ev, sh.Route{Mode: sh.Authenticated}, handler)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token  string
		status int
	}{{"", 401}, {"genuine-opaque-fixture", 503}} {
		r := httptest.NewRequest("GET", "https://consumer.invalid/", nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		protected.ServeHTTP(w, r)
		if w.Code != tc.status || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/problem+json") ||
			(tc.status == 401 && w.Header().Get("WWW-Authenticate") != "Bearer") ||
			(tc.token != "" && strings.Contains(w.Body.String(), tc.token)) ||
			business.Load() != 0 || transport.Load() != 0 || provider.Load() != 0 {
			t.Fatal("unsupported file custody escaped the authenticated boundary")
		}
	}
	a.Close()
	check(ctx, security.ErrUnavailable)
}
