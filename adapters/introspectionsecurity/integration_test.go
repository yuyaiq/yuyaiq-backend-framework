//go:build linux && !android

package introspectionsecurity_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	is "github.com/yuyaiq/yuyaiq-backend-framework/adapters/introspectionsecurity"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	sh "github.com/yuyaiq/yuyaiq-backend-framework/core/securityhttp"
)

const integrationAPI = "fixture-api"

// A harmless compact-shaped test value, never parsed or verified locally.
var integrationCompact = fixtureCompact()

func fixtureCompact() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(`{"iss":"fixture"}`)) + "." + enc([]byte("not-a-signature"))
}

type providerGate struct {
	entered  chan struct{}
	released chan struct{}
	canceled chan struct{}
}

type introspectionFixture struct {
	server                     *httptest.Server
	root, issuer, client, file string
	credential                 atomic.Pointer[string]
	gate                       atomic.Pointer[providerGate]
	calls                      atomic.Int32
	inactive                   atomic.Bool
	rejectTechnical            atomic.Bool
}

func newIntrospectionFixture(t *testing.T, name string) *introspectionFixture {
	t.Helper()
	f := &introspectionFixture{
		issuer: "https://" + name + ".issuer.invalid", client: "lab-client-" + name,
		file: filepath.Join(t.TempDir(), "credential"),
	}
	f.rotate(t, "fixture-technical-"+name)
	f.server, f.root = integrationTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		client, secret, ok := r.BasicAuth()
		if !ok || client != f.client || secret != *f.credential.Load() || f.rejectTechnical.Load() {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, "private-provider-marker")
			return
		}
		if r.URL.Path != "/introspect" || r.Method != http.MethodPost || r.ParseForm() != nil {
			t.Error("unexpected trusted endpoint HTTP request")
			w.WriteHeader(400)
			return
		}
		if h := r.PostForm.Get("token_type_hint"); h != "" && h != "access_token" {
			t.Error("wrong token type hint")
			w.WriteHeader(400)
			return
		}
		token := r.PostForm.Get("token")
		if token == "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("introspection request did not isolate credentials")
			w.WriteHeader(400)
			return
		}
		if g := f.gate.Load(); g != nil {
			g.entered <- struct{}{}
			select {
			case <-g.released:
			case <-r.Context().Done():
				g.canceled <- struct{}{}
				return
			}
		}
		s := strings.Split(token, "-")
		n, err := strconv.Atoi(s[len(s)-1])
		w.Header().Set("Content-Type", "application/json")
		if ((!strings.HasPrefix(token, "opaque-"+name+"-") || err != nil || n%5 == 4) && !(token == integrationCompact && name == "a")) || f.inactive.Load() {
			_ = json.NewEncoder(w).Encode(map[string]bool{"active": false})
			return
		}
		subject, tenant, kind := "same-subject", "tenant-one", "human"
		if n%4 >= 2 {
			subject, tenant, kind = "another-subject", "tenant-two", "workload"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active": true, "iss": f.issuer, "sub": subject, "aud": []string{integrationAPI},
			"typ": "Bearer", "token_type": "Bearer", "org": tenant, "principal_kind": kind,
		})
	}))
	return f
}

func (f *introspectionFixture) rotate(t *testing.T, value string) {
	t.Helper()
	dir := filepath.Dir(f.file)
	tmp, e := os.CreateTemp(dir, "rotation-")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = tmp.WriteString(value); e != nil {
		_ = tmp.Close()
		t.Fatal(e)
	}
	if e = tmp.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(tmp.Name(), f.file); e != nil {
		t.Fatal(e)
	}
	f.credential.Store(&value)
}

func (f *introspectionFixture) cfg() is.Config {
	return is.Config{Issuer: f.issuer, Endpoint: f.server.URL + "/introspect", Audience: integrationAPI, ClientID: f.client,
		SecretFile: f.file, RootCAFile: f.root, Profile: is.BearerClaim, TenantClaim: "org", KindClaim: "principal_kind", Timeout: 5 * time.Second}
}

// integrationTLS creates a fresh private CA and a loopback-only TLS 1.3
// leaf in memory. Only the public CA is written to the test temp directory.
func integrationTLS(t *testing.T, handler http.Handler) (*httptest.Server, string) {
	t.Helper()
	caPub, caKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leafPub, leafKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "introspection-integration-fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if e != nil {
		t.Fatal(e)
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, leafPub, caKey)
	if e != nil {
		t.Fatal(e)
	}
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	path := filepath.Join(t.TempDir(), "trust.pem")
	if e = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); e != nil {
		t.Fatal(e)
	}
	return s, path
}

type integrationIdentity struct {
	Authority, Subject, Tenant string
	Kind                       security.PrincipalKind
}

func integrationBusiness(inspect func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := security.IdentityFromContext(r.Context())
		if !ok || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || (inspect != nil && !inspect(r.Context())) {
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(integrationIdentity{id.Subject().Authority, id.Subject().Subject, id.ExternalTenant(), id.Kind()})
	})
}

func integrationAdapter(t *testing.T, f *introspectionFixture, h http.Handler) (*is.Adapter, http.Handler) {
	t.Helper()
	a, e := is.New(f.cfg())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(a.Close)
	b, e := security.NewBoundary(a.Bindings(), security.Authentication)
	if e != nil {
		t.Fatal(e)
	}
	if b.Capabilities() != security.Authentication {
		t.Fatal("introspection must expose authentication only")
	}
	ev := sh.Bearer(is.WithBearerEvidence)
	if _, e = sh.Wrap(b, ev, sh.Route{Mode: sh.ResourceProtected, Operation: "catalog.read"}, h); !errors.Is(e, security.ErrUnsupportedCapability) {
		t.Fatalf("ResourceProtected without authorization ports: %v", e)
	}
	protected, e := sh.Wrap(b, ev, sh.Route{Mode: sh.Authenticated}, h)
	if e != nil {
		t.Fatal(e)
	}
	return a, protected
}

func wireToken(n int) string { return fmt.Sprintf("opaque-%s-%d", []string{"a", "b"}[n%2], n) }

func TestIntrospectionHTTPSMiddlewareContract(t *testing.T) {
	p := [2]*introspectionFixture{newIntrospectionFixture(t, "a"), newIntrospectionFixture(t, "b")}
	var as [2]*is.Adapter
	m := http.NewServeMux()
	consumer := integrationBusiness(func(ctx context.Context) bool {
		for _, a := range as {
			if _, e := a.Authenticate(ctx); !errors.Is(e, security.ErrUnauthenticated) {
				return false
			}
		}
		return true
	})
	for i, f := range p {
		var h http.Handler
		as[i], h = integrationAdapter(t, f, consumer)
		m.Handle(fmt.Sprintf("/a/%d", i), h)
	}
	s, _ := integrationTLS(t, m)
	check := func(t *testing.T, path, token string, status int, want integrationIdentity) {
		t.Helper()
		req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Proxy-Authorization", "not-for-provider")
		req.Header.Set("X-Subject", "untrusted")
		req.Header.Set("X-Tenant", "untrusted")
		resp, e := s.Client().Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		body, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != status {
			t.Fatalf("status %d want %d", resp.StatusCode, status)
		}
		if status == 200 {
			var got integrationIdentity
			if json.Unmarshal(body, &got) != nil || got != want {
				t.Fatalf("identity projection mismatch: %v", got)
			}
		} else {
			if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") || !json.Valid(body) || strings.Contains(string(body), "private-provider-marker") || (token != "" && strings.Contains(string(body), token)) {
				t.Fatal("expected sanitized problem response")
			}
			if status == 401 && resp.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("Bearer challenge missing")
			}
		}
	}
	t.Run("same_consumer_first_authority", func(t *testing.T) {
		check(t, "/a/0", wireToken(0), 200, integrationIdentity{p[0].issuer, "same-subject", "tenant-one", security.Human})
	})
	t.Run("same_consumer_second_authority_and_same_subject", func(t *testing.T) {
		check(t, "/a/1", wireToken(1), 200, integrationIdentity{p[1].issuer, "same-subject", "tenant-one", security.Human})
	})
	t.Run("cross_authority_inactive", func(t *testing.T) {
		check(t, "/a/1", wireToken(0), 401, integrationIdentity{})
	})
	t.Run("missing_evidence", func(t *testing.T) {
		check(t, "/a/0", "", 401, integrationIdentity{})
	})
	t.Run("active_then_inactive_is_not_cached", func(t *testing.T) {
		before := p[0].calls.Load()
		check(t, "/a/0", wireToken(0), 200, integrationIdentity{p[0].issuer, "same-subject", "tenant-one", security.Human})
		p[0].inactive.Store(true)
		defer p[0].inactive.Store(false)
		check(t, "/a/0", wireToken(0), 401, integrationIdentity{})
		if p[0].calls.Load() != before+2 {
			t.Fatal("every request must obtain a fresh decision")
		}
	})
	t.Run("rotate_file_without_recreating_consumer", func(t *testing.T) {
		p[0].rotate(t, "fixture-replacement-a")
		check(t, "/a/0", wireToken(0), 200, integrationIdentity{p[0].issuer, "same-subject", "tenant-one", security.Human})
	})
	t.Run("provider_rejects_technical_credential", func(t *testing.T) {
		p[0].rejectTechnical.Store(true)
		defer p[0].rejectTechnical.Store(false)
		check(t, "/a/0", wireToken(0), 503, integrationIdentity{})
	})
	t.Run("compact_shaped_input_has_no_local_jwt_fallback", func(t *testing.T) {
		before := p[0].calls.Load()
		check(t, "/a/0", integrationCompact, 200, integrationIdentity{p[0].issuer, "same-subject", "tenant-one", security.Human})
		p[0].inactive.Store(true)
		defer p[0].inactive.Store(false)
		check(t, "/a/0", integrationCompact, 401, integrationIdentity{})
		if p[0].calls.Load() != before+2 {
			t.Fatal("compact-shaped evidence must be delegated on both attempts")
		}
	})
}

func integrationWait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(8 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestIntrospectionConcurrency48(t *testing.T) {
	p := [2]*introspectionFixture{newIntrospectionFixture(t, "a"), newIntrospectionFixture(t, "b")}
	var routes [2]http.Handler
	var gates [2]*providerGate
	h := integrationBusiness(nil)
	for i, f := range p {
		_, routes[i] = integrationAdapter(t, f, h)
		gates[i] = &providerGate{entered: make(chan struct{}, 24), released: make(chan struct{}), canceled: make(chan struct{}, 24)}
		f.gate.Store(gates[i])
	}
	var released sync.Once
	release := func() {
		released.Do(func() {
			for _, g := range gates {
				close(g.released)
			}
		})
	}
	defer release()
	const n = 48
	type outcome struct {
		index, code int
		id          integrationIdentity
	}
	out := make(chan outcome, n)
	var cancels [n]context.CancelFunc
	defer func() {
		for _, cancel := range cancels {
			if cancel != nil {
				cancel()
			}
		}
	}()
	launch := func(i int) {
		ctx, cancel := context.WithCancel(t.Context())
		cancels[i] = cancel
		go func() {
			r := httptest.NewRequestWithContext(ctx, "GET", "https://consumer.invalid/", nil)
			r.Header.Set("Authorization", "Bearer "+wireToken(i))
			w := httptest.NewRecorder()
			routes[i%2].ServeHTTP(w, r)
			var id integrationIdentity
			_ = json.Unmarshal(w.Body.Bytes(), &id)
			out <- outcome{i, w.Code, id}
		}()
	}
	for i := range 24 {
		launch(i)
	}
	for _, g := range gates {
		for range 12 {
			integrationWait(t, g.entered, "old credential request barrier")
		}
	}
	// All first-wave requests reached the provider with their original
	// credential. The pending responses remain blocked during rotation.
	for i, f := range p {
		f.rotate(t, "fixture-rotated-"+strconv.Itoa(i))
	}
	for i := 24; i < n; i++ {
		launch(i)
	}
	for _, g := range gates {
		for range 12 {
			integrationWait(t, g.entered, "rotated credential request barrier")
		}
	}
	for i := range 8 {
		cancels[i]()
	}
	for _, g := range gates {
		for range 4 {
			integrationWait(t, g.canceled, "provider observed request cancellation")
		}
	}
	var seen [n]bool
	for range 8 {
		select {
		case result := <-out:
			if result.index >= 8 || seen[result.index] || result.id.Authority != "" {
				t.Fatalf("canceled participant %d unexpectedly admitted", result.index)
			}
			seen[result.index] = true
		case <-time.After(8 * time.Second):
			t.Fatal("canceled callers did not return")
		}
	}
	release()
	active, inactive := 0, 0
	for range n - 8 {
		select {
		case r := <-out:
			i := r.index
			if i < 8 || seen[i] {
				t.Fatalf("invalid result participant %d", i)
			}
			seen[i] = true
			if i%5 == 4 {
				if r.code != 401 || r.id.Authority != "" {
					t.Fatalf("inactive participant %d unexpectedly admitted", i)
				}
				inactive++
			} else {
				want := integrationIdentity{p[i%2].issuer, "same-subject", "tenant-one", security.Human}
				if i%4 >= 2 {
					want.Subject, want.Tenant, want.Kind = "another-subject", "tenant-two", security.Workload
				}
				if r.code != 200 || r.id != want {
					t.Fatalf("participant %d status=%d, identity=%v", i, r.code, r.id)
				}
				active++
			}
		case <-time.After(8 * time.Second):
			t.Fatal("survivors failed to finish")
		}
	}
	if active != 32 || inactive != 8 || p[0].calls.Load() != 24 || p[1].calls.Load() != 24 {
		t.Fatalf("unexpected metrics active=%d inactive=%d calls=%d/%d", active, inactive, p[0].calls.Load(), p[1].calls.Load())
	}
}

func TestIntrospectionCloseWhileWaitingForProvider(t *testing.T) {
	p := newIntrospectionFixture(t, "a")
	a, _ := integrationAdapter(t, p, integrationBusiness(nil))
	g := &providerGate{entered: make(chan struct{}, 1), released: make(chan struct{}), canceled: make(chan struct{}, 1)}
	p.gate.Store(g)
	defer close(g.released)
	ctx, err := is.WithBearerEvidence(t.Context(), wireToken(0))
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan error, 1)
	go func() { _, e := a.Authenticate(ctx); out <- e }()
	integrationWait(t, g.entered, "provider delayed response")
	a.Close()
	integrationWait(t, g.canceled, "adapter close cancellation")
	select {
	case e := <-out:
		if !errors.Is(e, security.ErrUnavailable) {
			t.Fatalf("closed introspection request: %v", e)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("closed introspection request did not return")
	}
	a.Close()
	if _, e := a.Authenticate(ctx); !errors.Is(e, security.ErrUnavailable) || p.calls.Load() != 1 {
		t.Fatalf("closed adapter did not fail closed: %v", e)
	}
}
