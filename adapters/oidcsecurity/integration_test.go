package oidcsecurity_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/adapters/oidcsecurity"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	sh "github.com/yuyaiq/yuyaiq-backend-framework/core/securityhttp"
)

const integrationAudience = "integration-resource"

type integrationKey struct {
	id      string
	private *rsa.PrivateKey
}

var integrationKeys struct {
	once sync.Once
	keys [4]integrationKey
	err  error
}

func getIntegrationKeys(t *testing.T) [4]integrationKey {
	t.Helper()
	integrationKeys.once.Do(func() {
		for i := range integrationKeys.keys {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				integrationKeys.err = err
				return
			}
			integrationKeys.keys[i] = integrationKey{id: fmt.Sprintf("fixture-%d", i), private: key}
		}
	})
	if integrationKeys.err != nil {
		t.Fatal("could not generate fixture RSA keys")
	}
	return integrationKeys.keys
}

func integrationToken(t *testing.T, k integrationKey, issuer, subject, tenant, kind string) string {
	t.Helper()
	return integrationTokenWithKid(t, k, k.id, issuer, subject, tenant, kind)
}

func integrationTokenWithKid(t *testing.T, k integrationKey, kid, issuer, subject, tenant, kind string) string {
	t.Helper()
	now := time.Now().Unix()
	header := map[string]string{"alg": "RS256", "typ": "at+jwt", "kid": kid}
	claim := map[string]any{"iss": issuer, "sub": subject, "aud": integrationAudience, "exp": now + 120, "iat": now, "jti": "integration-case", "client_id": "integration-client", "ext_tenant": tenant}
	if kind != "" {
		claim["principal_kind"] = kind
	}
	enc := func(v any) string {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	signed := enc(header) + "." + enc(claim)
	digest := sha256.Sum256([]byte(signed))
	sig, e := rsa.SignPKCS1v15(rand.Reader, k.private, crypto.SHA256, digest[:])
	if e != nil {
		t.Fatal("could not sign fixture")
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type integrationProvider struct {
	issuer   string
	root     string
	key      atomic.Pointer[integrationKey]
	requests atomic.Int32
	failing  atomic.Bool
	gate     atomic.Pointer[integrationGate]
}

type integrationGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newIntegrationProvider(t *testing.T, key integrationKey) *integrationProvider {
	t.Helper()
	p := new(integrationProvider)
	p.key.Store(&key)
	srv, root := newIntegrationTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realm/.well-known/openid-configuration":
			issuer := "https://" + r.Host + "/realm"
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/keys"})
		case "/realm/keys":
			p.requests.Add(1)
			if g := p.gate.Load(); g != nil {
				g.once.Do(func() { close(g.entered) })
				select {
				case <-g.release:
				case <-r.Context().Done():
					return
				}
			}
			if p.failing.Load() {
				w.WriteHeader(503)
				_, _ = io.WriteString(w, "fixture-sensitive-upstream-response")
				return
			}
			k := p.key.Load()
			n := base64.RawURLEncoding.EncodeToString(k.private.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.private.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": k.id, "n": n, "e": e}}})
		default:
			http.NotFound(w, r)
		}
	}))
	p.issuer, p.root = srv.URL+"/realm", root
	return p
}

// newIntegrationTLS creates a fresh private CA and a loopback-only TLS 1.3
// leaf in memory. Only the public CA is written to the test temp directory.
func newIntegrationTLS(t *testing.T, handler http.Handler) (*httptest.Server, string) {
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
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "oidc-integration-fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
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

func integrationConfig(p *integrationProvider) oidcsecurity.Config {
	return oidcsecurity.Config{
		Issuer: p.issuer, Audience: integrationAudience, Profile: oidcsecurity.RFC9068,
		Algorithms: []string{"RS256"}, JWKSPath: "/realm/keys", RootCAFile: p.root,
		TenantClaim: "ext_tenant", KindClaim: "principal_kind", Timeout: 3 * time.Second,
		KeyTTL: 3 * time.Second, RefreshMinInterval: 15 * time.Millisecond,
	}
}

func integrationConsumer(t *testing.T, cfg oidcsecurity.Config, handler http.Handler) (*oidcsecurity.Adapter, http.Handler, *security.Boundary) {
	t.Helper()
	a, e := oidcsecurity.New(cfg)
	if e != nil {
		t.Fatalf("adapter config: %v", e)
	}
	t.Cleanup(a.Close)
	b, e := security.NewBoundary(a.Bindings(), security.Authentication)
	if e != nil {
		t.Fatal(e)
	}
	h, e := sh.Wrap(b, sh.Bearer(oidcsecurity.WithBearerEvidence), sh.Route{Mode: sh.Authenticated}, handler)
	if e != nil {
		t.Fatal(e)
	}
	return a, h, &b
}

type integrationIdentity struct {
	Authority string
	Subject   string
	Tenant    string
	Kind      security.PrincipalKind
}

func integrationBusiness(audit func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := security.IdentityFromContext(r.Context())
		if !ok || (audit != nil && !audit(r.Context())) || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" {
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(integrationIdentity{id.Subject().Authority, id.Subject().Subject, id.ExternalTenant(), id.Kind()})
	})
}

func TestOIDCHTTPSMiddlewareContract(t *testing.T) {
	keys := getIntegrationKeys(t)
	p := [2]*integrationProvider{newIntegrationProvider(t, keys[0]), newIntegrationProvider(t, keys[1])}
	var adapters [2]*oidcsecurity.Adapter
	handler := integrationBusiness(func(ctx context.Context) bool {
		for _, a := range adapters {
			if _, e := a.Authenticate(ctx); !errors.Is(e, security.ErrUnauthenticated) {
				return false
			}
		}
		return true
	})
	app := http.NewServeMux()
	for i, v := range p {
		cfg := integrationConfig(v)
		a, h, b := integrationConsumer(t, cfg, handler)
		adapters[i] = a
		app.Handle(fmt.Sprintf("/a/%d", i), h)
		if b.Capabilities() != security.Authentication {
			t.Fatal("unexpected non-authentication capability")
		}
		if _, e := sh.Wrap(*b, sh.Bearer(oidcsecurity.WithBearerEvidence), sh.Route{Mode: sh.ResourceProtected, Operation: "catalog.read"}, handler); !errors.Is(e, security.ErrUnsupportedCapability) {
			t.Fatalf("ResourceProtected with authentication only: %v", e)
		}
	}
	public, e := sh.Wrap(security.Boundary{}, sh.Evidence{}, sh.Route{Mode: sh.Public}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := security.IdentityFromContext(r.Context()); ok {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	}))
	if e != nil {
		t.Fatal(e)
	}
	app.Handle("/public", public)

	// A new authority failing during its initial refresh has no trusted keyset.
	bad := newIntegrationProvider(t, keys[2])
	bad.failing.Store(true)
	_, failed, _ := integrationConsumer(t, integrationConfig(bad), handler)
	app.Handle("/down", failed)
	s, _ := newIntegrationTLS(t, app)
	alpha := integrationToken(t, keys[0], p[0].issuer, "same-subject", "alpha", "human")
	beta := integrationToken(t, keys[1], p[1].issuer, "same-subject", "beta", "")
	down := integrationToken(t, keys[2], bad.issuer, "down-subject", "alpha", "")
	for _, tc := range []struct {
		name, path, token string
		status            int
		id                integrationIdentity
	}{
		{"public", "/public", "", 204, integrationIdentity{}},
		{"issuer_a", "/a/0", alpha, 200, integrationIdentity{p[0].issuer, "same-subject", "alpha", security.Human}},
		{"issuer_b", "/a/1", beta, 200, integrationIdentity{p[1].issuer, "same-subject", "beta", security.Unspecified}},
		{"no_credentials", "/a/0", "", 401, integrationIdentity{}},
		{"invalid_credentials", "/a/0", "not-a-jwt", 401, integrationIdentity{}},
		{"issuer_isolation", "/a/0", beta, 401, integrationIdentity{}},
		{"outage", "/down", down, 503, integrationIdentity{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, e := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL+tc.path, nil)
			if e != nil {
				t.Fatal(e)
			}
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			req.Header.Set("Proxy-Authorization", "fixture-proxy-header")
			req.Header.Set("X-Subject", "spoofed-subject")
			req.Header.Set("X-Tenant", "spoofed-tenant")
			resp, e := s.Client().Do(req)
			if e != nil {
				t.Fatal(e)
			}
			defer resp.Body.Close()
			body, e := io.ReadAll(resp.Body)
			if e != nil {
				t.Fatal(e)
			}
			if resp.StatusCode != tc.status {
				t.Fatalf("HTTP status = %d, want %d", resp.StatusCode, tc.status)
			}
			switch tc.status {
			case 200:
				var got integrationIdentity
				if json.Unmarshal(body, &got) != nil || got != tc.id {
					t.Errorf("unexpected projected identity: %v", got)
				}
			case 401, 503:
				if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/problem+json") || !json.Valid(body) || strings.Contains(string(body), "fixture-sensitive-upstream-response") || (tc.token != "" && strings.Contains(string(body), tc.token)) {
					t.Fatal("expected sanitized problem JSON")
				}
				if tc.status == 401 && resp.Header.Get("WWW-Authenticate") != "Bearer" {
					t.Error("missing Bearer challenge")
				}
			}
		})
	}
}

func waitIntegrationChannel(t *testing.T, ch <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(6 * time.Second):
		t.Fatalf("timed out: %s", description)
	}
}

func TestOIDCConcurrentRotation48(t *testing.T) {
	keys := getIntegrationKeys(t)
	p := [2]*integrationProvider{newIntegrationProvider(t, keys[0]), newIntegrationProvider(t, keys[1])}
	var adapters [2]*oidcsecurity.Adapter
	var routes [2]http.Handler
	business := integrationBusiness(nil)
	oldTokens := [2]string{}
	for i, v := range p {
		cfg := integrationConfig(v)
		adapters[i], routes[i], _ = integrationConsumer(t, cfg, business)
		oldTokens[i] = integrationToken(t, keys[i], v.issuer, "warmup-subject", "alpha", "")
		ctx, e := oidcsecurity.WithBearerEvidence(t.Context(), oldTokens[i])
		if e != nil {
			t.Fatal(e)
		}
		if _, e = adapters[i].Authenticate(ctx); e != nil {
			t.Fatalf("warmup: %v", e)
		}
		if v.requests.Load() != 1 {
			t.Fatal("expected one initial JWKS request")
		}
	}
	// Rotation starts after the configured unknown-kid refresh pacing interval.
	<-time.After(2 * integrationConfig(p[0]).RefreshMinInterval)
	for i, v := range p {
		v.key.Store(&keys[i+2])
		g := &integrationGate{entered: make(chan struct{}), release: make(chan struct{})}
		v.gate.Store(g)
	}
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			for _, v := range p {
				close(v.gate.Load().release)
			}
		})
	}
	defer release()

	type result struct {
		idx             int
		status          int
		id              integrationIdentity
		enteredBusiness bool
	}
	const consumers = 48
	results := make(chan result, consumers)
	ready := make(chan struct{}, consumers)
	start := make(chan struct{})
	var workers sync.WaitGroup
	var cancels [consumers]context.CancelFunc
	var expected [consumers]integrationIdentity
	var tokens [4]string
	for id := range tokens {
		authority := id % 2
		tenant, subject, kind, pk := "alpha", "same-subject", "human", security.Human
		if id >= 2 {
			tenant, subject, kind, pk = "beta", "other-subject", "workload", security.Workload
		}
		tokens[id] = integrationToken(t, keys[authority+2], p[authority].issuer, subject, tenant, kind)
		for i := id; i < consumers; i += 4 {
			expected[i] = integrationIdentity{p[authority].issuer, subject, tenant, pk}
		}
	}
	for i := range consumers {
		ctx, cancel := context.WithCancel(t.Context())
		cancels[i] = cancel
		defer cancel()
		workers.Add(1)
		go func() {
			defer workers.Done()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://consumer.invalid/", nil)
			req.Header.Set("Authorization", "Bearer "+tokens[i%4])
			w := httptest.NewRecorder()
			ready <- struct{}{}
			<-start
			routes[i%2].ServeHTTP(w, req)
			var id integrationIdentity
			entered := w.Body.Len() > 0 && json.Unmarshal(w.Body.Bytes(), &id) == nil && id.Authority != ""
			results <- result{i, w.Code, id, entered}
		}()
	}
	for range consumers {
		waitIntegrationChannel(t, ready, "consumer barrier")
	}
	close(start)
	for _, v := range p {
		waitIntegrationChannel(t, v.gate.Load().entered, "one in-flight refresh per issuer")
	}
	for i := range 8 {
		cancels[i]()
	}
	for range 8 {
		select {
		case r := <-results:
			if r.idx >= 8 || r.enteredBusiness {
				t.Fatalf("unexpected result before refresh release: participant %d", r.idx)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("canceled consumer did not leave shared refresh")
		}
	}
	release()
	for range consumers - 8 {
		select {
		case r := <-results:
			if r.idx < 8 || !r.enteredBusiness || r.status != 200 || r.id != expected[r.idx] {
				t.Fatalf("incorrect survivor %d response: status=%d identity=%v", r.idx, r.status, r.id)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("surviving consumer did not complete")
		}
	}
	workers.Wait()
	for i, v := range p {
		if got := v.requests.Load(); got != 2 {
			t.Fatalf("issuer %d requests=%d, expected initial fetch and one shared rotation fetch", i, got)
		}
		ctx, e := oidcsecurity.WithBearerEvidence(t.Context(), oldTokens[i])
		if e != nil {
			t.Fatal(e)
		}
		if _, e = adapters[i].Authenticate(ctx); !errors.Is(e, security.ErrUnauthenticated) {
			t.Fatalf("issuer %d retired key: %v", i, e)
		}
	}
}

func TestOIDCUnknownKeyRefreshCoalesced(t *testing.T) {
	k := getIntegrationKeys(t)[0]
	p := newIntegrationProvider(t, k)
	cfg := integrationConfig(p)
	cfg.RefreshMinInterval = 600 * time.Millisecond
	a, _, _ := integrationConsumer(t, cfg, integrationBusiness(nil))
	authenticate := func(ctx context.Context, token string) error {
		in, e := oidcsecurity.WithBearerEvidence(ctx, token)
		if e != nil {
			return e
		}
		_, e = a.Authenticate(in)
		return e
	}
	known := integrationToken(t, k, p.issuer, "subject", "alpha", "")
	if e := authenticate(t.Context(), known); e != nil {
		t.Fatal(e)
	}
	if e := authenticate(t.Context(), known); e != nil || p.requests.Load() != 1 {
		t.Fatalf("initial key not reused: %v", e)
	}
	<-time.After(cfg.RefreshMinInterval + 20*time.Millisecond)
	g := &integrationGate{entered: make(chan struct{}), release: make(chan struct{})}
	p.gate.Store(g)
	var once sync.Once
	release := func() { once.Do(func() { close(g.release) }) }
	defer release()
	const misses = 32
	result := make(chan error, misses)
	start := make(chan struct{})
	for i := range misses {
		token := integrationTokenWithKid(t, k, fmt.Sprintf("not-published-%d", i), p.issuer, "subject", "alpha", "")
		go func() { <-start; result <- authenticate(t.Context(), token) }()
	}
	close(start)
	waitIntegrationChannel(t, g.entered, "unknown kid refresh")
	if e := authenticate(t.Context(), known); e != nil {
		t.Fatal("known cached key blocked or invalidated by unrelated misses")
	}
	release()
	for range misses {
		select {
		case e := <-result:
			if !errors.Is(e, security.ErrUnauthenticated) {
				t.Errorf("unknown kid result: %v", e)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("unknown kid waiter timed out")
		}
	}
	if calls := p.requests.Load(); calls != 2 {
		t.Fatalf("JWKS request count %d (expected initial + 1 bounded miss refresh)", calls)
	}
}

func TestOIDCExpiredCacheFailureRecovery(t *testing.T) {
	k := getIntegrationKeys(t)[0]
	p := newIntegrationProvider(t, k)
	cfg := integrationConfig(p)
	cfg.KeyTTL = 120 * time.Millisecond
	cfg.RefreshMinInterval = 30 * time.Millisecond
	a, _, _ := integrationConsumer(t, cfg, integrationBusiness(nil))
	token := integrationToken(t, k, p.issuer, "subject", "alpha", "")
	ctx, e := oidcsecurity.WithBearerEvidence(t.Context(), token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.Authenticate(ctx); e != nil {
		t.Fatal(e)
	}
	p.failing.Store(true)
	<-time.After(cfg.KeyTTL + 20*time.Millisecond)
	if _, e = a.Authenticate(ctx); !errors.Is(e, security.ErrUnavailable) {
		t.Fatalf("expired snapshot after failed refresh: %v", e)
	}
	if p.requests.Load() != 2 {
		t.Fatal("expired snapshot did not trigger a refresh")
	}
	p.failing.Store(false)
	<-time.After(cfg.RefreshMinInterval + 20*time.Millisecond)
	if _, e = a.Authenticate(ctx); e != nil {
		t.Fatalf("could not recover after valid refresh: %v", e)
	}
	if p.requests.Load() != 3 {
		t.Fatal("recovery did not replace the expired snapshot")
	}
}

func TestOIDCWaiterDeadlineDoesNotCancelSharedRefresh(t *testing.T) {
	k := getIntegrationKeys(t)[0]
	p := newIntegrationProvider(t, k)
	cfg := integrationConfig(p)
	a, _, _ := integrationConsumer(t, cfg, integrationBusiness(nil))
	g := &integrationGate{entered: make(chan struct{}), release: make(chan struct{})}
	p.gate.Store(g)
	var once sync.Once
	release := func() { once.Do(func() { close(g.release) }) }
	defer release()
	token := integrationToken(t, k, p.issuer, "subject", "alpha", "")
	evidence, e := oidcsecurity.WithBearerEvidence(t.Context(), token)
	if e != nil {
		t.Fatal(e)
	}
	survivor := make(chan error, 1)
	go func() { _, e := a.Authenticate(evidence); survivor <- e }()
	waitIntegrationChannel(t, g.entered, "in-flight JWKS")
	ctx, cancel := context.WithTimeout(evidence, 20*time.Millisecond)
	defer cancel()
	if _, e := a.Authenticate(ctx); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("waiter deadline: %v", e)
	}
	release()
	select {
	case e := <-survivor:
		if e != nil {
			t.Fatalf("shared refresh survived but returned error: %v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shared refresh did not complete")
	}
	if p.requests.Load() != 1 {
		t.Fatal("unexpected second refresh after caller deadline")
	}
}

func TestOIDCAdapterCloseCancelsRefresh(t *testing.T) {
	k := getIntegrationKeys(t)[0]
	p := newIntegrationProvider(t, k)
	cfg := integrationConfig(p)
	a, _, _ := integrationConsumer(t, cfg, integrationBusiness(nil))
	g := &integrationGate{entered: make(chan struct{}), release: make(chan struct{})}
	p.gate.Store(g)
	defer close(g.release)
	token := integrationToken(t, k, p.issuer, "subject", "alpha", "")
	input, e := oidcsecurity.WithBearerEvidence(t.Context(), token)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { _, e := a.Authenticate(input); done <- e }()
	waitIntegrationChannel(t, g.entered, "before adapter close")
	a.Close()
	select {
	case e := <-done:
		if !errors.Is(e, security.ErrUnavailable) {
			t.Fatalf("closed refresh: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel in-flight refresh")
	}
	a.Close()
	if _, e := a.Authenticate(input); !errors.Is(e, security.ErrUnavailable) {
		t.Fatalf("closed adapter admitted auth: %v", e)
	}
	if p.requests.Load() != 1 {
		t.Fatal("authentication contacted provider after Close")
	}
}
