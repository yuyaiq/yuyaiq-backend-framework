package httpsecurity_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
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

	hs "github.com/yuyaiq/yuyaiq-backend-framework/adapters/httpsecurity"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

const caps = security.Authentication | security.OperationAuthorization | security.ResourceAuthorization
const fixtureBearer = "synthetic-subject"
const fixtureTechnical = "synthetic-caller"
const techHeader = "X-Authority-Credential"

type pki struct {
	ca   *x509.Certificate
	key  ed25519.PrivateKey
	path string
}

func newPKI(t *testing.T) pki {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "loopback fixture CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return pki{c, key, path}
}
func (p pki) leaf(t *testing.T, client, wrongHost, expired bool) (tls.Certificate, []byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature}
	if expired {
		cert.NotBefore = now.Add(-time.Hour)
		cert.NotAfter = now.Add(-time.Minute)
	}
	if client {
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		cert.DNSNames = []string{"loopback-client.invalid"}
	} else {
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if wrongHost {
			cert.DNSNames = []string{"wrong-host.invalid"}
		} else {
			cert.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, p.ca, pub, p.key)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPEM, keyPEM
}
func start(t *testing.T, p pki, h http.Handler, wrongHost, expired, legacy, mtls bool) *httptest.Server {
	t.Helper()
	leaf, _, _ := p.leaf(t, false, wrongHost, expired)
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13}
	if legacy {
		s.TLS.MinVersion = tls.VersionTLS12
		s.TLS.MaxVersion = tls.VersionTLS12
	}
	if mtls {
		pool := x509.NewCertPool()
		pool.AddCert(p.ca)
		s.TLS.ClientCAs = pool
		s.TLS.ClientAuth = tls.RequireAndVerifyClientCert
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}
func configuration(origin, ca, authority string, f hs.DecisionFormat) hs.Config {
	return hs.Config{Origin: origin, Authority: authority, AuthenticationPath: "/identity", Operation: hs.AuthorizationEndpoint{Path: "/operation", Format: f, ForwardBearer: true}, Resource: hs.AuthorizationEndpoint{Path: "/exact", Format: f, ForwardBearer: true}, Declared: caps, Timeout: 3 * time.Second, TLS: tlsconfig.ClientConfig{RootCAFile: ca}}
}
func compose(t *testing.T, c hs.Config, cred hs.CredentialSource, required security.Capabilities) (*hs.Adapter, security.Boundary) {
	t.Helper()
	a, err := hs.New(c, cred, required)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.CloseIdleConnections)
	b, err := security.NewBoundary(a.Bindings(), required)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}
func evidence(t testing.TB, ctx context.Context, value string) context.Context {
	t.Helper()
	c, err := hs.WithBearerEvidence(ctx, value)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func authenticate(t *testing.T, b security.Boundary) context.Context {
	t.Helper()
	c, err := b.Authenticate(evidence(t, t.Context(), fixtureBearer))
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func identityResponse(w http.ResponseWriter, authority, subject, tenant, kind string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"authority": authority, "subject": subject, "tenant": tenant, "kind": kind})
}
func sendDecision(w http.ResponseWriter, f hs.DecisionFormat, allow bool) {
	if f == hs.StatusDecision {
		if !allow {
			w.WriteHeader(403)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if allow {
		io.WriteString(w, `{"decision":"allow"}`)
	} else {
		io.WriteString(w, `{"decision":"deny"}`)
	}
}

// consume is the same business call shape for both independently run
// fixtures: it names a business operation and exact resource, never a vendor.
func consume(ctx context.Context, b security.Boundary, target security.Resource) (security.Identity, security.Decision, error) {
	ctx, err := b.Authenticate(ctx)
	if err != nil {
		return security.Identity{}, security.Unavailable, err
	}
	id, _ := security.IdentityFromContext(ctx)
	if d, e := b.AuthorizeOperation(ctx, "inventory.read"); d != security.Allow || e != nil {
		return id, d, e
	}
	d, e := b.AuthorizeResource(ctx, "inventory.read", target)
	return id, d, e
}

func TestRealProfilesSameConsumer(t *testing.T) {
	root := newPKI(t)
	for _, f := range []struct {
		format                  hs.DecisionFormat
		authority, tenant, kind string
		forward                 bool
		principal               security.PrincipalKind
	}{
		{hs.JSONDecision, "authority/json", "north", "human", true, security.Human},
		{hs.StatusDecision, "authority/status", "south", "workload", false, security.Workload},
	} {
		t.Run(f.authority, func(t *testing.T) {
			connections := sync.Map{}
			calls := atomic.Int32{}
			srv := start(t, root, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				connections.Store(r.RemoteAddr, true)
				if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get(techHeader) != fixtureTechnical || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.ProtoMajor != 1 {
					t.Error("invalid wire request")
					w.WriteHeader(500)
					return
				}
				if r.URL.Path == "/identity" {
					b, _ := io.ReadAll(r.Body)
					if string(b) != "{}" || r.Header.Get("Authorization") != "Bearer "+fixtureBearer {
						w.WriteHeader(401)
						return
					}
					identityResponse(w, f.authority, "same-id", f.tenant, f.kind)
					return
				}
				if f.forward && r.Header.Get("Authorization") != "Bearer "+fixtureBearer || !f.forward && r.Header.Get("Authorization") != "" {
					t.Error("unexpected evidence forwarding")
					w.WriteHeader(500)
					return
				}
				var z struct {
					Identity  struct{ Authority, Subject, Tenant, Kind string }
					Operation string
					Resource  *struct{ Type, Reference string }
				}
				if json.NewDecoder(r.Body).Decode(&z) != nil || z.Identity.Authority != f.authority || z.Identity.Subject != "same-id" || z.Identity.Tenant != f.tenant || z.Identity.Kind != f.kind {
					t.Error("identity or tenant changed in delegation")
					w.WriteHeader(500)
					return
				}
				switch r.URL.Path {
				case "/operation":
					sendDecision(w, f.format, z.Operation == "inventory.read" && z.Resource == nil)
				case "/exact":
					sendDecision(w, f.format, z.Operation == "inventory.read" && z.Resource != nil && z.Resource.Type == "Item" && z.Resource.Reference == "north/% item")
				default:
					w.WriteHeader(404)
				}
			}), false, false, false, false)
			cfg := configuration(srv.URL, root.path, f.authority, f.format)
			cfg.RequireTechnicalCredential = true
			cfg.Operation.ForwardBearer = f.forward
			cfg.Resource.ForwardBearer = f.forward
			cfg.Operation.DelegateIdentity = !f.forward
			cfg.Resource.DelegateIdentity = !f.forward
			a, b := compose(t, cfg, func(context.Context) (string, error) { return fixtureTechnical, nil }, caps)
			for _, tc := range []struct {
				ref  string
				want security.Decision
			}{{"north/% item", security.Allow}, {"other", security.Deny}} {
				id, d, err := consume(evidence(t, t.Context(), fixtureBearer), b, security.Resource{Type: "Item", Reference: tc.ref})
				if id.Subject() != (security.SubjectKey{Authority: f.authority, Subject: "same-id"}) || id.ExternalTenant() != f.tenant || id.Kind() != f.principal || d != tc.want || err != nil {
					t.Fatalf("unexpected composed result: %v %v", d, err)
				}
			}
			ctx := authenticate(t, b)
			if d, e := b.AuthorizeOperation(ctx, "inventory.delete"); d != security.Deny || e != nil {
				t.Fatal("wrong operation was not denied")
			}
			connCount := func() int { n := 0; connections.Range(func(_, _ any) bool { n++; return true }); return n }
			if calls.Load() != 8 || connCount() != 1 {
				t.Fatalf("unexpected reuse: %d calls %d connections", calls.Load(), connCount())
			}
			a.CloseIdleConnections()
			authenticate(t, b)
			if connCount() != 2 {
				t.Fatal("idle connection was not released")
			}
		})
	}
}

func TestConfigurationAndEffectiveCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*hs.Config)
		want   error
	}{
		{"plain", func(c *hs.Config) { c.Origin = "http://127.0.0.1" }, security.ErrInvalidConfiguration},
		{"userinfo", func(c *hs.Config) { c.Origin = "https://user@example.invalid" }, security.ErrInvalidConfiguration},
		{"port", func(c *hs.Config) { c.Origin = "https://example.invalid:65536" }, security.ErrInvalidConfiguration},
		{"basepath", func(c *hs.Config) { c.Origin += "/path" }, security.ErrInvalidConfiguration},
		{"query", func(c *hs.Config) { c.Origin += "?x=y" }, security.ErrInvalidConfiguration},
		{"fragment", func(c *hs.Config) { c.Origin += "#fragment" }, security.ErrInvalidConfiguration},
		{"authority", func(c *hs.Config) { c.Authority = "bad\nname" }, security.ErrInvalidConfiguration},
		{"absolute", func(c *hs.Config) { c.Operation.Path = "https://other.invalid" }, security.ErrInvalidConfiguration},
		{"scheme-relative", func(c *hs.Config) { c.Operation.Path = "//other.invalid" }, security.ErrInvalidConfiguration},
		{"encoded", func(c *hs.Config) { c.Operation.Path = "/%2fsecret" }, security.ErrInvalidConfiguration},
		{"traverse", func(c *hs.Config) { c.Operation.Path = "/a/../b" }, security.ErrInvalidConfiguration},
		{"backslash", func(c *hs.Config) { c.Operation.Path = "/a\\b" }, security.ErrInvalidConfiguration},
		{"duplicate", func(c *hs.Config) { c.Resource.Path = c.Operation.Path }, security.ErrInvalidConfiguration},
		{"required-source", func(c *hs.Config) { c.RequireTechnicalCredential = true }, security.ErrInvalidConfiguration},
		{"disabled-with-options", func(c *hs.Config) { c.Resource.Path = "" }, security.ErrInvalidConfiguration},
		{"forward-without-auth", func(c *hs.Config) { c.AuthenticationPath = ""; c.Operation.ForwardBearer = true }, security.ErrInvalidConfiguration},
		{"tls-override", func(c *hs.Config) { c.TLS.ServerName = "other.invalid" }, security.ErrInvalidConfiguration},
		{"tls-legacy", func(c *hs.Config) { c.TLS.MinVersion = tls.VersionTLS12 }, security.ErrInvalidConfiguration},
		{"missing-ca", func(c *hs.Config) { c.TLS.RootCAFile = "/nonexistent/ca.pem" }, security.ErrInvalidConfiguration},
		{"timeout", func(c *hs.Config) { c.Timeout = 0 }, security.ErrInvalidConfiguration},
		{"size", func(c *hs.Config) { c.MaxResponseBytes = 1 << 20 }, security.ErrInvalidConfiguration},
		{"impossible_response_limit", func(c *hs.Config) { c.MaxResponseBytes = 1 }, security.ErrInvalidConfiguration},
		{"undeclared", func(c *hs.Config) { c.Declared = security.Authentication }, security.ErrUnsupportedCapability},
		{"unsupported-format", func(c *hs.Config) { c.Resource.Format = 99 }, security.ErrUnsupportedCapability},
		{"not-configured", func(c *hs.Config) { c.Resource = hs.AuthorizationEndpoint{} }, security.ErrUnsupportedCapability},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := configuration("https://example.invalid", "", "issuer", hs.JSONDecision)
			tc.change(&c)
			if _, err := hs.New(c, nil, caps); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v; got %v", tc.want, err)
			}
		})
	}
	c := configuration("https://example.invalid", "", "issuer", hs.JSONDecision)
	c.Operation = hs.AuthorizationEndpoint{}
	c.Resource = hs.AuthorizationEndpoint{}
	a, b := compose(t, c, nil, security.Authentication)
	have := a.Capabilities()
	if have.Implemented != caps || have.Configured != security.Authentication || have.Declared != caps || have.Verified != 0 ||
		a.Bindings().OperationAuthorizer != nil || a.Bindings().ResourceAuthorizer != nil ||
		!errors.Is(b.Require(security.ResourceAuthorization), security.ErrUnsupportedCapability) {
		t.Fatal("local and remote capabilities confused")
	}
}

func TestStrictDecisionAtRealAuthority(t *testing.T) {
	p := newPKI(t)
	for _, tc := range []struct {
		name        string
		f           hs.DecisionFormat
		status      int
		ctype, body string
		want        security.Decision
		broken      bool
	}{
		{"json_allow", hs.JSONDecision, 200, "application/json", `{"decision":"allow"}`, security.Allow, false},
		{"json_deny", hs.JSONDecision, 200, "application/json; charset=utf-8", `{"decision":"deny"}`, security.Deny, false},
		{"non_contract_403", hs.JSONDecision, 403, "", ``, security.Unavailable, false},
		{"authentication_error", hs.JSONDecision, 401, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"rate_limit", hs.JSONDecision, 429, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"500", hs.JSONDecision, 500, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"502", hs.JSONDecision, 502, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"503", hs.JSONDecision, 503, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"504", hs.JSONDecision, 504, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"unexpected_201", hs.JSONDecision, 201, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"empty_204", hs.StatusDecision, 204, "", "", security.Unavailable, false},
		{"status_allow", hs.StatusDecision, 200, "", "", security.Allow, false},
		{"status_deny", hs.StatusDecision, 403, "", "", security.Deny, false},
		{"status_nonempty", hs.StatusDecision, 200, "application/json", `{"decision":"deny"}`, security.Unavailable, false},
		{"status_contradiction", hs.StatusDecision, 403, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"malformed", hs.JSONDecision, 200, "application/json", `{"decision":`, security.Unavailable, false},
		{"duplicate", hs.JSONDecision, 200, "application/json", `{"decision":"deny","decision":"allow"}`, security.Unavailable, false},
		{"ambiguous_key", hs.JSONDecision, 200, "application/json", `{"Decision":"allow"}`, security.Unavailable, false},
		{"contradictory_field", hs.JSONDecision, 200, "application/json", `{"decision":"allow","deny":true}`, security.Unavailable, false},
		{"tenant_substitution", hs.JSONDecision, 200, "application/json", `{"decision":"allow","tenant":"other"}`, security.Unavailable, false},
		{"not_a_string", hs.JSONDecision, 200, "application/json", `{"decision":true}`, security.Unavailable, false},
		{"unknown_decision", hs.JSONDecision, 200, "application/json", `{"decision":"yes"}`, security.Unavailable, false},
		{"multiple", hs.JSONDecision, 200, "application/json", `{"decision":"allow"}{"decision":"deny"}`, security.Unavailable, false},
		{"trailing", hs.JSONDecision, 200, "application/json", `{"decision":"allow"} invalid`, security.Unavailable, false},
		{"media_type", hs.JSONDecision, 200, "text/plain", `{"decision":"allow"}`, security.Unavailable, false},
		{"body_too_long", hs.JSONDecision, 200, "application/json", strings.Repeat(" ", 256) + `{"decision":"allow"}`, security.Unavailable, false},
		{"truncated", hs.JSONDecision, 200, "application/json", `{"decision":"allow"}`, security.Unavailable, true},
		{"duplicate_media", hs.JSONDecision, 200, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"encoded", hs.JSONDecision, 200, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
		{"chunked_limit", hs.JSONDecision, 200, "application/json", strings.Repeat(" ", 256) + `{"decision":"allow"}`, security.Unavailable, false},
		{"header_limit", hs.JSONDecision, 200, "application/json", `{"decision":"allow"}`, security.Unavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/identity" {
					identityResponse(w, "issuer", "subject", "tenant", "human")
					return
				}
				calls.Add(1)
				if tc.ctype != "" {
					w.Header().Set("Content-Type", tc.ctype)
				}
				if tc.name == "duplicate_media" {
					w.Header().Add("Content-Type", "text/html")
				}
				if tc.name == "encoded" {
					w.Header().Set("Content-Encoding", "gzip")
				}
				if tc.name == "header_limit" {
					w.Header().Set("X-Filler", strings.Repeat("z", 12000))
				}
				if tc.broken {
					w.Header().Set("Content-Length", "100")
				}
				w.WriteHeader(tc.status)
				if tc.name == "chunked_limit" {
					w.(http.Flusher).Flush()
				}
				io.WriteString(w, tc.body)
			}), false, false, false, false)
			cfg := configuration(srv.URL, p.path, "issuer", tc.f)
			cfg.MaxResponseBytes = 128
			_, b := compose(t, cfg, nil, caps)
			c := authenticate(t, b)
			d, e := b.AuthorizeOperation(c, "read")
			if d != tc.want || (tc.want == security.Unavailable && e != security.ErrUnavailable) || (tc.want != security.Unavailable && e != nil) || calls.Load() != 1 {
				t.Fatalf("unexpected decision or call count: %v %v %d", d, e, calls.Load())
			}
		})
	}
}

func TestRealIdentityResponse(t *testing.T) {
	p := newPKI(t)
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"missing", 200, `{"authority":"issuer"}`, security.ErrUnavailable},
		{"empty_subject", 200, `{"authority":"issuer","subject":""}`, security.ErrUnavailable},
		{"other_authority", 200, `{"authority":"other","subject":"user"}`, security.ErrUnavailable},
		{"duplicate_subject", 200, `{"authority":"issuer","subject":"one","subject":"two"}`, security.ErrUnavailable},
		{"case_variant", 200, `{"authority":"issuer","Subject":"one"}`, security.ErrUnavailable},
		{"invalid_kind", 200, `{"authority":"issuer","subject":"one","kind":"privileged"}`, security.ErrUnavailable},
		{"null_tenant", 200, `{"authority":"issuer","subject":"one","tenant":null}`, security.ErrUnavailable},
		{"ambiguous_unicode", 200, `{"authority":"issuer","subject":"\ud800"}`, security.ErrUnavailable},
		{"empty_200", 200, "", security.ErrUnavailable},
		{"trailing", 200, `{"authority":"issuer","subject":"one"}[]`, security.ErrUnavailable},
		{"invalid_token", 401, "", security.ErrUnauthenticated},
		{"contradictory_401", 401, `{"authority":"issuer","subject":"one"}`, security.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}), false, false, false, false)
			a, b := compose(t, configuration(srv.URL, p.path, "issuer", hs.JSONDecision), nil, caps)
			if tc.status == 200 || tc.name == "contradictory_401" {
				if _, err := a.Authenticate(evidence(t, t.Context(), fixtureBearer)); !errors.Is(err, hs.ErrInvalidResponse) || !errors.Is(err, security.ErrUnavailable) {
					t.Fatalf("invalid response classification: %v", err)
				}
			}
			ctx, err := b.Authenticate(evidence(t, t.Context(), fixtureBearer))
			if ctx != nil || !errors.Is(err, tc.want) {
				t.Fatalf("expected no identity and %v, got %v", tc.want, err)
			}
		})
	}
}

func TestCredentialsAndEvidenceReal(t *testing.T) {
	var mu sync.Mutex
	var value string
	var missing bool
	source := func(context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if missing {
			return "", errors.New("fixture credential missing")
		}
		return value, nil
	}
	write := func(v string) {
		mu.Lock()
		defer mu.Unlock()
		value = v
		missing = false
	}
	remove := func() {
		mu.Lock()
		defer mu.Unlock()
		missing = true
	}
	checkCredentialsAndEvidenceReal(t, source, write, remove)
}

// Exercise the same real HTTP/TLS and evidence predicates with each supported
// credential source. The platform-specific tests cover actual file custody.
func checkCredentialsAndEvidenceReal(t *testing.T, source hs.CredentialSource, write func(string), remove func()) {
	t.Helper()
	p := newPKI(t)
	var calls atomic.Int32
	write("fixture-first")
	srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		x := r.Header.Get(techHeader)
		if x != "fixture-first" && x != "fixture-second" {
			t.Error("unexpected technical credential")
			w.WriteHeader(500)
			return
		}
		if r.URL.Path == "/identity" {
			switch r.Header.Get("Authorization") {
			case "Bearer synthetic-subject":
				identityResponse(w, "issuer", "one", "north", "human")
			case "Bearer other-subject":
				identityResponse(w, "issuer", "two", "south", "human")
			default:
				w.WriteHeader(401)
			}
			return
		}
		if r.Header.Get("Authorization") != "Bearer synthetic-subject" || x != "fixture-second" {
			t.Error("wrong forwarded evidence or rotated credential")
			w.WriteHeader(500)
			return
		}
		sendDecision(w, hs.JSONDecision, true)
	}), false, false, false, false)
	c := configuration(srv.URL, p.path, "issuer", hs.JSONDecision)
	c.RequireTechnicalCredential = true
	c.Operation.ForwardBearer = true
	a, b := compose(t, c, source, caps)
	if _, err := b.Authenticate(t.Context()); err != security.ErrUnauthenticated || calls.Load() != 0 {
		t.Fatal("missing evidence reached authority")
	}
	if _, err := hs.WithBearerEvidence(t.Context(), "bad\r\nX-Authority-Credential: forged"); err != security.ErrUnauthenticated {
		t.Fatal("invalid header bytes accepted")
	}
	one := authenticate(t, b)
	id, _ := security.IdentityFromContext(one)
	two, err := b.Authenticate(evidence(t, t.Context(), "other-subject"))
	if err != nil {
		t.Fatal(err)
	}
	if d, e := a.AuthorizeOperation(two, id, "read"); d != security.Unavailable || e != security.ErrUnauthenticated || calls.Load() != 2 {
		t.Fatal("identity substitution was sent")
	}
	modified := evidence(t, one, "other-subject")
	if d, e := b.AuthorizeOperation(modified, "read"); d != security.Unavailable || e != security.ErrUnauthenticated || calls.Load() != 2 {
		t.Fatal("unverified replacement evidence was forwarded")
	}
	write("fixture-second")
	if d, e := b.AuthorizeOperation(one, "read"); d != security.Allow || e != nil || calls.Load() != 3 {
		t.Fatal("rotation not applied")
	}
	write("technical-bad\n")
	if d, e := b.AuthorizeOperation(one, "read"); d != security.Unavailable || e != security.ErrUnavailable || calls.Load() != 3 {
		t.Fatal("invalid credential was not rejected")
	}
	write("")
	if d, e := b.AuthorizeOperation(one, "read"); d != security.Unavailable || e != security.ErrUnavailable || calls.Load() != 3 {
		t.Fatal("empty credential was not rejected")
	}
	remove()
	if d, e := b.AuthorizeOperation(one, "read"); d != security.Unavailable || e != security.ErrUnavailable || calls.Load() != 3 {
		t.Fatal("credential failure leaked or prior allow was reused")
	}
	_, failure := compose(t, c, func(context.Context) (string, error) { return "", errors.New("private fixture detail") }, caps)
	if _, e := failure.Authenticate(evidence(t, t.Context(), fixtureBearer)); e != security.ErrUnavailable || calls.Load() != 3 {
		t.Fatal("source cause or request escaped")
	}
}

func TestRealTLSAndDestinationControls(t *testing.T) {
	p := newPKI(t)
	other := newPKI(t)
	for _, sc := range []struct {
		name                                            string
		wrong, expired, legacy, mtls, client, untrusted bool
		pass                                            bool
	}{
		{name: "untrusted_ca", untrusted: true},
		{name: "hostname", wrong: true},
		{name: "expired", expired: true},
		{name: "tls12", legacy: true},
		{name: "mtls_missing_client", mtls: true},
		{name: "mtls_verified", mtls: true, client: true, pass: true},
	} {
		t.Run(sc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if sc.mtls && (len(r.TLS.PeerCertificates) != 1 || len(r.TLS.VerifiedChains) == 0) {
					t.Error("client certificate not verified")
				}
				identityResponse(w, "issuer", "user", "tenant", "human")
			}), sc.wrong, sc.expired, sc.legacy, sc.mtls)
			cfg := configuration(srv.URL, p.path, "issuer", hs.JSONDecision)
			if sc.untrusted {
				cfg.TLS.RootCAFile = other.path
			}
			if sc.client {
				_, cert, key := p.leaf(t, true, false, false)
				tmp := t.TempDir()
				cfg.TLS.CertFile = filepath.Join(tmp, "client.pem")
				cfg.TLS.KeyFile = filepath.Join(tmp, "client.key")
				if err := os.WriteFile(cfg.TLS.CertFile, cert, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cfg.TLS.KeyFile, key, 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, b := compose(t, cfg, nil, caps)
			ctx, e := b.Authenticate(evidence(t, t.Context(), fixtureBearer))
			if sc.pass {
				if e != nil || ctx == nil || hits.Load() != 1 {
					t.Fatalf("mTLS failed: %v", e)
				}
			} else if e != security.ErrUnavailable || ctx != nil || hits.Load() != 0 {
				t.Fatalf("unsafe transport result: %v", e)
			}
		})
	}
	t.Run("redirect_and_environment_proxy", func(t *testing.T) {
		var leaks atomic.Int32
		sink := start(t, p, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaks.Add(1) }), false, false, false, false)
		// A real proxy probe on a separate loopback endpoint; do not use it.
		proxy := start(t, p, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaks.Add(1) }), false, false, false, false)
		t.Setenv("HTTPS_PROXY", proxy.URL)
		t.Setenv("HTTP_PROXY", proxy.URL)
		t.Setenv("NO_PROXY", "")
		var hits atomic.Int32
		srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.URL.Path == "/identity" {
				identityResponse(w, "issuer", "subject", "tenant", "human")
				return
			}
			http.Redirect(w, r, sink.URL+"/other", http.StatusSeeOther)
		}), false, false, false, false)
		_, b := compose(t, configuration(srv.URL, p.path, "issuer", hs.JSONDecision), nil, caps)
		c := authenticate(t, b)
		// This is a typed resource value, not an endpoint or header source.
		if d, e := b.AuthorizeResource(c, "https://other.invalid/a", security.Resource{Type: "Item", Reference: sink.URL + "/other"}); d != security.Unavailable || e != security.ErrUnavailable || hits.Load() != 2 || leaks.Load() != 0 {
			t.Fatal("redirect, destination or proxy leaked requests")
		}
	})
	t.Run("refused", func(t *testing.T) {
		srv := start(t, p, http.NotFoundHandler(), false, false, false, false)
		origin := srv.URL
		srv.Close()
		_, b := compose(t, configuration(origin, p.path, "issuer", hs.JSONDecision), nil, caps)
		if _, e := b.Authenticate(evidence(t, t.Context(), fixtureBearer)); e != security.ErrUnavailable {
			t.Fatalf("connection error: %v", e)
		}
	})
}

func TestCancellationAndDeadlineReal(t *testing.T) {
	p := newPKI(t)
	for _, kind := range []string{"pre_cancel", "in_flight", "deadline", "source_deadline"} {
		t.Run(kind, func(t *testing.T) {
			var calls atomic.Int32
			entered := make(chan struct{}, 1)
			done := make(chan struct{}, 1)
			srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				entered <- struct{}{}
				select {
				case <-r.Context().Done():
				case <-time.After(4 * time.Second):
					t.Error("server did not see cancellation")
				}
				done <- struct{}{}
			}), false, false, false, false)
			cfg := configuration(srv.URL, p.path, "issuer", hs.JSONDecision)
			if kind == "deadline" || kind == "source_deadline" {
				cfg.Timeout = 150 * time.Millisecond
			}
			var source hs.CredentialSource
			if kind == "source_deadline" {
				cfg.RequireTechnicalCredential = true
				source = func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() }
			}
			_, b := compose(t, cfg, source, caps)
			input, cancel := context.WithCancel(evidence(t, t.Context(), fixtureBearer))
			defer cancel()
			switch kind {
			case "pre_cancel":
				cancel()
			case "in_flight":
				go func() {
					select {
					case <-entered:
						cancel()
					case <-input.Done():
					}
				}()
			}
			ctx, e := b.Authenticate(input)
			want := error(context.Canceled)
			if kind == "deadline" || kind == "source_deadline" {
				want = context.DeadlineExceeded
			}
			if ctx != nil || !errors.Is(e, want) || !errors.Is(e, security.ErrUnavailable) {
				t.Fatalf("cancellation: %v", e)
			}
			if kind == "pre_cancel" || kind == "source_deadline" {
				if calls.Load() != 0 {
					t.Fatal("called after cancel")
				}
				return
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("server request was not canceled")
			}
			if calls.Load() != 1 {
				t.Fatal("call retried")
			}
		})
	}
}

func TestRealAuthoritiesConcurrent(t *testing.T) {
	root := newPKI(t)
	const workers = 24
	type remote struct {
		b    security.Boundary
		name string
	}
	out := make(chan error, 2*workers)
	ready := make(chan struct{}, 2*workers)
	release := make(chan struct{})
	arrived := make(chan int, 2*workers)
	ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	var remotes []remote
	for i, f := range []hs.DecisionFormat{hs.JSONDecision, hs.StatusDecision} {
		label := fmt.Sprintf("authority-%d", i)
		tech := fmt.Sprintf("consumer-%d", i)
		srv := start(t, root, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(techHeader) != tech {
				t.Error("technical credential contaminated")
				w.WriteHeader(500)
				return
			}
			if r.URL.Path == "/identity" {
				who := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				tenant := ""
				switch who {
				case "subject-one":
					tenant = "north"
				case "subject-two":
					tenant = "south"
				default:
					w.WriteHeader(401)
					return
				}
				identityResponse(w, label, who, tenant, "human")
				return
			}
			var z struct {
				Identity  struct{ Authority, Subject, Tenant string }
				Operation string
				Resource  *struct{ Type, Reference string }
			}
			if json.NewDecoder(r.Body).Decode(&z) != nil ||
				z.Identity.Authority != label ||
				z.Operation != "read" ||
				z.Identity.Subject == "subject-one" && z.Identity.Tenant != "north" ||
				z.Identity.Subject == "subject-two" && z.Identity.Tenant != "south" ||
				(z.Identity.Subject != "subject-one" && z.Identity.Subject != "subject-two") ||
				r.Header.Get("Authorization") != "Bearer "+z.Identity.Subject {
				t.Error("request fields or original evidence contaminated")
				w.WriteHeader(500)
				return
			}
			if r.URL.Path == "/operation" {
				if z.Resource != nil {
					t.Error("operation acquired a resource")
					w.WriteHeader(500)
					return
				}
				sendDecision(w, f, true)
				return
			}
			if r.URL.Path != "/exact" || z.Resource == nil || z.Resource.Type != "Item" {
				t.Error("resource metadata changed")
				w.WriteHeader(500)
				return
			}
			switch z.Resource.Reference {
			case "cancel", "survive":
				arrived <- 1
				select {
				case <-release:
				case <-r.Context().Done():
				}
				sendDecision(w, f, true)
			case "unavailable":
				w.WriteHeader(503)
			default:
				sendDecision(w, f, z.Resource.Reference == z.Identity.Tenant+"/record")
			}
		}), false, false, false, false)
		c := configuration(srv.URL, root.path, label, f)
		c.Timeout = 6 * time.Second
		c.RequireTechnicalCredential = true
		c.Resource.ForwardBearer = true
		c.Operation.ForwardBearer = true
		_, b := compose(t, c, func(context.Context) (string, error) { return tech, nil }, caps)
		remotes = append(remotes, remote{b, label})
	}
	startAll := make(chan struct{})
	var cancelOnly []context.CancelFunc
	var wg sync.WaitGroup
	defer func() { stop(); wg.Wait() }()
	for _, srv := range remotes {
		for i := 0; i < workers; i++ {
			request, cancel := context.WithCancel(ctx)
			if i%6 == 3 {
				cancelOnly = append(cancelOnly, cancel)
			}
			wg.Go(func() {
				defer cancel()
				who, tenant := "subject-one", "north"
				if i%2 == 1 {
					who, tenant = "subject-two", "south"
				}
				input, err := hs.WithBearerEvidence(request, who)
				if err != nil {
					out <- err
					return
				}
				ready <- struct{}{}
				select {
				case <-startAll:
				case <-ctx.Done():
					out <- ctx.Err()
					return
				}
				live, err := srv.b.Authenticate(input)
				if err != nil {
					out <- err
					return
				}
				id, ok := security.IdentityFromContext(live)
				if !ok || id.Subject() != (security.SubjectKey{Authority: srv.name, Subject: who}) || id.ExternalTenant() != tenant || id.Kind() != security.Human {
					out <- errors.New("wrong context identity")
					return
				}
				if d, e := srv.b.AuthorizeOperation(live, "read"); d != security.Allow || e != nil {
					out <- fmt.Errorf("operation: %v %v", d, e)
					return
				}
				ref, want, wantErr := tenant+"/record", security.Allow, error(nil)
				switch i % 6 {
				case 1:
					ref = "other/record"
					want = security.Deny
				case 2:
					ref = "unavailable"
					want = security.Unavailable
					wantErr = security.ErrUnavailable
				case 3:
					ref = "cancel"
					want = security.Unavailable
					wantErr = context.Canceled
				case 4:
					ref = "survive"
				}
				d, e := srv.b.AuthorizeResource(live, "read", security.Resource{Type: "Item", Reference: ref})
				if d != want || !errors.Is(e, wantErr) {
					out <- fmt.Errorf("resource %d: %v %v", i, d, e)
					return
				}
				_, ok = security.IdentityFromContext(live)
				if ok == (i%6 == 3) {
					out <- errors.New("context cancellation contamination")
					return
				}
				out <- nil
			})
		}
	}
	for range workers * 2 {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("start barrier")
		}
	}
	close(startAll)
	for range len(cancelOnly) * 2 {
		select {
		case <-arrived:
		case <-ctx.Done():
			t.Fatal("in-flight barrier")
		}
	}
	for _, cancel := range cancelOnly {
		cancel()
	}
	close(release)
	for range workers * 2 {
		select {
		case e := <-out:
			if e != nil {
				t.Error(e)
			}
		case <-ctx.Done():
			t.Fatal("request completion timeout")
		}
	}
}

func TestOnlyConfiguredAuthorizationPortsCompose(t *testing.T) {
	p := newPKI(t)
	var called atomic.Int32
	auth := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/identity" || r.Header.Get("Authorization") != "Bearer "+fixtureBearer {
			w.WriteHeader(401)
			return
		}
		identityResponse(w, "shared-namespace", "one", "external", "human")
	}), false, false, false, false)
	authorizer := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called.Add(1)
		if r.Header.Get(techHeader) != fixtureTechnical {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/exact" || r.Header.Get("Authorization") != "" || !bytes.Contains(raw, []byte(`"tenant":"external"`)) {
			w.WriteHeader(500)
			return
		}
		sendDecision(w, hs.StatusDecision, true)
	}), false, false, false, false)
	ac := configuration(auth.URL, p.path, "shared-namespace", hs.JSONDecision)
	ac.Declared = security.Authentication
	ac.Operation = hs.AuthorizationEndpoint{}
	ac.Resource = hs.AuthorizationEndpoint{}
	rc := configuration(authorizer.URL, p.path, "shared-namespace", hs.StatusDecision)
	rc.AuthenticationPath = ""
	rc.Declared = security.ResourceAuthorization
	rc.Operation = hs.AuthorizationEndpoint{}
	a, _ := compose(t, ac, nil, security.Authentication)
	rc.Resource.ForwardBearer = false
	rc.Resource.DelegateIdentity = true
	rc.Resource.IdentitySource = a
	rc.RequireTechnicalCredential = true
	r, _ := compose(t, rc, func(context.Context) (string, error) { return fixtureTechnical, nil }, security.ResourceAuthorization)
	b, e := security.NewBoundary(security.Bindings{Authenticator: a.Bindings().Authenticator, ResourceAuthorizer: r.Bindings().ResourceAuthorizer}, security.Authentication|security.ResourceAuthorization)
	if e != nil {
		t.Fatal(e)
	}
	c := authenticate(t, b)
	if d, e := b.AuthorizeResource(c, "read", security.Resource{Type: "Item", Reference: "exact"}); d != security.Allow || e != nil || called.Load() != 1 {
		t.Fatal("separate opt-in composition failed")
	}
}

func TestPreviousAllowDoesNotSurviveTransportLoss(t *testing.T) {
	p := newPKI(t)
	var checks atomic.Int32
	srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/identity" {
			identityResponse(w, "issuer", "one", "north", "human")
			return
		}
		if checks.Add(1) == 1 {
			sendDecision(w, hs.JSONDecision, true)
			return
		}
		// The isolated fixture disconnects without returning a decision.
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("fixture could not close connection")
			return
		}
		c.Close()
	}), false, false, false, false)
	_, b := compose(t, configuration(srv.URL, p.path, "issuer", hs.JSONDecision), nil, caps)
	ctx := authenticate(t, b)
	if d, e := b.AuthorizeOperation(ctx, "read"); d != security.Allow || e != nil {
		t.Fatalf("first decision: %v %v", d, e)
	}
	if d, e := b.AuthorizeOperation(ctx, "read"); d != security.Unavailable || e != security.ErrUnavailable || checks.Load() != 2 {
		t.Fatalf("lost connection: %v %v (%d requests)", d, e, checks.Load())
	}
}

// Each check verifies a local fail-closed invariant using an isolated fixture.
func TestR1EvidenceLifecycle(t *testing.T) {
	p := newPKI(t)
	for _, name := range []string{"unauthenticated", "unavailable", "invalid_response", "different_identity", "canceled", "deadline", "same_identity"} {
		t.Run(name, func(t *testing.T) {
			var authenticateCalls, decideCalls atomic.Int32
			started, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/identity" {
					decideCalls.Add(1)
					sendDecision(w, hs.JSONDecision, true)
					return
				}
				if authenticateCalls.Add(1) == 1 || name == "same_identity" {
					identityResponse(w, "issuer", "one", "north", "human")
					return
				}
				switch name {
				case "unauthenticated":
					w.WriteHeader(401)
				case "unavailable":
					w.WriteHeader(503)
				case "invalid_response":
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, "{}")
				case "different_identity":
					identityResponse(w, "issuer", "two", "south", "human")
				case "deadline", "canceled":
					close(started)
					<-release
				}
			}), false, false, false, false)
			cfg := configuration(srv.URL, p.path, "issuer", hs.JSONDecision)
			_, b := compose(t, cfg, nil, caps)
			raw := evidence(t, t.Context(), fixtureBearer)
			trusted, err := b.Authenticate(raw)
			if err != nil {
				t.Fatal(err)
			}
			if d, e := b.AuthorizeOperation(trusted, "read"); d != security.Allow || e != nil {
				t.Fatalf("initial verified decision: %v %v", d, e)
			}
			var retry context.Context
			switch name {
			case "canceled", "deadline":
				next, cancel := context.WithCancel(raw)
				if name == "deadline" {
					cancel()
					next, cancel = context.WithTimeout(raw, 400*time.Millisecond)
				}
				defer cancel()
				done := make(chan error, 1)
				go func() { _, e := b.Authenticate(next); done <- e }()
				awaitR1(t, started)
				want := context.DeadlineExceeded
				if name == "canceled" {
					cancel()
					want = context.Canceled
				}
				err = awaitR1(t, done)
				if !errors.Is(err, want) {
					t.Fatalf("expected %v, got %v", want, err)
				}
			default:
				retry, err = b.Authenticate(raw)
			}
			if name == "same_identity" {
				if err != nil || retry == nil {
					t.Fatal("same identity did not establish a fresh proof")
				}
				if d, e := b.AuthorizeOperation(retry, "read"); d != security.Allow || e != nil || decideCalls.Load() != 2 {
					t.Fatalf("fresh proof rejected: %v %v", d, e)
				}
			} else {
				if err == nil || retry != nil {
					t.Fatal("unsuccessful authentication yielded an identity")
				}
				if d, e := b.AuthorizeOperation(trusted, "read"); d != security.Unavailable || !errors.Is(e, security.ErrUnauthenticated) || decideCalls.Load() != 1 {
					t.Fatalf("invalid proof did not fail locally: %v %v", d, e)
				}
			}
			if authenticateCalls.Load() != 2 {
				t.Fatalf("expected two attempts, got %d", authenticateCalls.Load())
			}
		})
	}
}

func awaitR1[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(8 * time.Second):
		t.Fatal("fixture synchronization timed out")
		var zero T
		return zero
	}
}

func TestR1ConcurrentEvidenceGenerations(t *testing.T) {
	const count = 48
	type slot struct {
		received, release, decisionReceived, decisionRelease chan struct{}
		attempts, decisions                                  atomic.Int32
	}
	var slots [count]slot
	for i := range slots {
		slots[i].received = make(chan struct{})
		slots[i].release = make(chan struct{})
		slots[i].decisionReceived = make(chan struct{})
		slots[i].decisionRelease = make(chan struct{})
	}
	var boundaries [2]security.Boundary
	for i := range boundaries {
		p := newPKI(t)
		authority := fmt.Sprintf("issuer/%d", i)
		srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var n int
			if _, e := fmt.Sscanf(r.Header.Get("Authorization"), "Bearer case-%d", &n); e != nil || n < 0 || n >= count || n%2 != i {
				w.WriteHeader(401)
				return
			}
			row := &slots[n]
			tenant, subject := fmt.Sprintf("tenant/%d", i), fmt.Sprintf("subject/%d", n/2%2)
			if r.URL.Path == "/identity" {
				step := row.attempts.Add(1)
				if step == 2 && n%3 != 2 {
					close(row.received)
					select {
					case <-row.release:
					case <-r.Context().Done():
						return
					}
				}
				if step == 3 && n%3 != 2 {
					w.WriteHeader(401)
					return
				}
				identityResponse(w, authority, subject, tenant, "human")
				return
			}
			if row.decisions.Add(1) == 1 && n%3 == 0 {
				close(row.decisionReceived)
				select {
				case <-row.decisionRelease:
				case <-r.Context().Done():
					return
				}
			}
			var q struct {
				Identity  struct{ Authority, Subject, Tenant, Kind string }
				Operation string
				Resource  *struct{ Type, Reference string }
			}
			if r.URL.Path != "/exact" || json.NewDecoder(r.Body).Decode(&q) != nil || q.Operation != "read" ||
				q.Identity.Authority != authority || q.Identity.Tenant != tenant || q.Identity.Subject != subject || q.Identity.Kind != "human" ||
				q.Resource == nil || q.Resource.Type != "Item" || q.Resource.Reference != fmt.Sprintf("ref/%d", n) {
				t.Error("cross-request or resource mismatch")
				w.WriteHeader(503)
				return
			}
			sendDecision(w, hs.JSONDecision, n%4 != 3)
		}), false, false, false, false)
		cfg := configuration(srv.URL, p.path, authority, hs.JSONDecision)
		cfg.Timeout = 8 * time.Second
		_, boundaries[i] = compose(t, cfg, nil, caps)
	}

	var parallelism int
	_, _ = fmt.Sscan(flag.Lookup("test.parallel").Value.String(), &parallelism)
	var ready atomic.Int32
	allReady := make(chan struct{})
	t.Run("48", func(t *testing.T) {
		for i := range count {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				if parallelism >= count {
					if ready.Add(1) == count {
						close(allReady)
					}
					awaitR1(t, allReady)
				}
				b, r := boundaries[i%2], &slots[i]
				raw := evidence(t, t.Context(), fmt.Sprintf("case-%d", i))
				trusted, err := b.Authenticate(raw)
				if err != nil {
					t.Fatal(err)
				}
				target := security.Resource{Type: "Item", Reference: fmt.Sprintf("ref/%d", i)}
				if i%3 == 2 {
					for range 2 {
						if trusted, err = b.Authenticate(raw); err != nil {
							t.Fatal(err)
						}
					}
					want := security.Allow
					if i%4 == 3 {
						want = security.Deny
					}
					if d, e := b.AuthorizeResource(trusted, "read", target); d != want || e != nil || r.decisions.Load() != 1 {
						t.Fatalf("independent decision: %v %v", d, e)
					}
					return
				}

				decision := make(chan error, 1)
				releaseDecision := sync.OnceFunc(func() { close(r.decisionRelease) })
				if i%3 == 0 {
					go func() {
						d, e := b.AuthorizeResource(trusted, "read", target)
						if d != security.Unavailable || !errors.Is(e, security.ErrUnauthenticated) {
							decision <- fmt.Errorf("in-flight decision was not discarded: %v %v", d, e)
							return
						}
						decision <- nil
					}()
					awaitR1(t, r.decisionReceived)
					defer releaseDecision()
				}
				initial, cancel := context.WithCancel(raw)
				defer cancel()
				prior := make(chan error, 1)
				go func() { _, e := b.Authenticate(initial); prior <- e }()
				awaitR1(t, r.received)
				if _, e := b.Authenticate(raw); !errors.Is(e, security.ErrUnauthenticated) {
					t.Fatalf("expected newer attempt to end without proof: %v", e)
				}
				if i%3 == 1 {
					cancel()
				}
				close(r.release)
				want := security.ErrUnauthenticated
				if i%3 == 1 {
					want = context.Canceled
				}
				if e := awaitR1(t, prior); !errors.Is(e, want) {
					t.Fatalf("retired attempt: %v", e)
				}
				if d, e := b.AuthorizeResource(trusted, "read", target); d != security.Unavailable || !errors.Is(e, security.ErrUnauthenticated) {
					t.Fatalf("invalid generation affected later decision: %v %v", d, e)
				}
				if i%3 == 0 {
					releaseDecision()
					if e := awaitR1(t, decision); e != nil {
						t.Error(e)
					}
					if r.decisions.Load() != 1 {
						t.Error("local rejection reached the authority")
					}
				} else if r.decisions.Load() != 0 {
					t.Error("local rejection reached the authority")
				}
			})
		}
	})
}

func TestR1DelegatedAuthorityTrust(t *testing.T) {
	p := newPKI(t)
	other := newPKI(t)
	srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		identityResponse(w, "issuer", "subject", "north", "human")
	}), false, false, false, false)
	cfg := configuration(srv.URL, p.path, "issuer", hs.JSONDecision)
	cfg.Operation = hs.AuthorizationEndpoint{}
	cfg.Resource = hs.AuthorizationEndpoint{}
	ac, auth := compose(t, cfg, nil, security.Authentication)
	_, otherAuth := compose(t, cfg, nil, security.Authentication) // same namespace, different instance
	ctx := authenticate(t, auth)
	otherCtx := authenticate(t, otherAuth)
	op := security.Operation("catalog.read")
	item := security.Resource{Type: "Item", Reference: "exact/north"}

	for _, mode := range []string{"credential", "mtls", "both"} {
		t.Run(mode, func(t *testing.T) {
			var requests, accepted atomic.Int32
			usesCert, usesToken := mode != "credential", mode != "mtls"
			authority := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if usesCert && (len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 ||
					r.TLS.PeerCertificates[0].VerifyHostname("loopback-client.invalid") != nil) {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if usesToken && r.Header.Get(techHeader) != fixtureTechnical && r.Header.Get(techHeader) != "fixture-rotated" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				var q struct {
					Identity  struct{ Authority, Subject, Tenant, Kind string }
					Operation security.Operation
					Resource  *struct{ Type, Reference string }
				}
				if r.Header.Get("Authorization") != "" || r.URL.Path != "/exact" || json.NewDecoder(r.Body).Decode(&q) != nil ||
					q.Identity.Authority != "issuer" || q.Identity.Subject != "subject" || q.Identity.Tenant != "north" || q.Identity.Kind != "human" ||
					q.Operation != op || q.Resource == nil || q.Resource.Type != item.Type || q.Resource.Reference != item.Reference {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				accepted.Add(1)
				sendDecision(w, hs.StatusDecision, true)
			}), false, false, false, usesCert)
			v := configuration(authority.URL, p.path, "issuer", hs.StatusDecision)
			v.AuthenticationPath = ""
			v.Operation = hs.AuthorizationEndpoint{}
			v.Resource.ForwardBearer = false
			v.Resource.DelegateIdentity = true
			v.Resource.IdentitySource = ac
			v.RequireTechnicalCredential = usesToken
			var source hs.CredentialSource
			var credential atomic.Value
			credential.Store(fixtureTechnical)
			if usesToken {
				source = func(context.Context) (string, error) { return credential.Load().(string), nil }
			}
			if usesCert {
				v.TLS.CertificateFiles = r1ClientPair(t, p)
			}
			a, b := compose(t, v, source, security.ResourceAuthorization)
			for _, c := range []context.Context{t.Context(), otherCtx} {
				if d, e := b.AuthorizeResource(c, op, item); d != security.Unavailable || !errors.Is(e, security.ErrUnauthenticated) || requests.Load() != 0 {
					t.Fatalf("wrong identity source did not fail locally: %v %v", d, e)
				}
			}
			claimed, _ := security.IdentityFromContext(ctx)
			if d, e := a.AuthorizeResource(otherCtx, claimed, op, item); d != security.Unavailable || !errors.Is(e, security.ErrUnauthenticated) || requests.Load() != 0 {
				t.Fatalf("matching namespace and identity are not provenance: %v %v", d, e)
			}
			if d, e := b.AuthorizeResource(ctx, op, item); d != security.Allow || e != nil || accepted.Load() != 1 {
				t.Fatalf("authenticated delegated decision: %v %v", d, e)
			}
			if mode == "credential" {
				resp, e := authority.Client().Post(authority.URL+"/exact", "application/json", strings.NewReader("{}"))
				if e != nil {
					t.Fatal(e)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusUnauthorized || accepted.Load() != 1 {
					t.Fatal("authority accepted an unauthenticated caller")
				}
			}
			if usesToken {
				hits := requests.Load()
				credential.Store("fixture-wrong")
				if d, e := b.AuthorizeResource(ctx, op, item); d != security.Unavailable || e == nil || requests.Load() != hits+1 || accepted.Load() != 1 {
					t.Fatalf("authority did not reject wrong technical credential: %v %v", d, e)
				}
				credential.Store("")
				if d, e := b.AuthorizeResource(ctx, op, item); d != security.Unavailable || e == nil || requests.Load() != hits+1 {
					t.Fatalf("empty technical credential reached authority: %v %v", d, e)
				}
				credential.Store("fixture-rotated")
				if d, e := b.AuthorizeResource(ctx, op, item); d != security.Allow || e != nil || accepted.Load() != 2 {
					t.Fatalf("rotated credential: %v %v", d, e)
				}
			}
			if usesCert {
				negative := v
				negative.RequireTechnicalCredential = true // enables local config without a certificate
				justCredential := func(context.Context) (string, error) { return fixtureTechnical, nil }
				hits := requests.Load()
				for _, cert := range []tlsconfig.CertificateFiles{{}, r1ClientPair(t, other)} {
					negative.TLS.CertificateFiles = cert
					_, rejected := compose(t, negative, justCredential, security.ResourceAuthorization)
					if d, e := rejected.AuthorizeResource(ctx, op, item); d != security.Unavailable || e == nil || requests.Load() != hits {
						t.Fatalf("mTLS rejection was not enforced before HTTP: %v %v", d, e)
					}
				}
			}
		})
	}
}

func r1ClientPair(t *testing.T, p pki) tlsconfig.CertificateFiles {
	t.Helper()
	_, cert, key := p.leaf(t, true, false, false)
	tmp := t.TempDir()
	f := tlsconfig.CertificateFiles{CertFile: filepath.Join(tmp, "client.pem"), KeyFile: filepath.Join(tmp, "client.key")}
	for path, data := range map[string][]byte{f.CertFile: cert, f.KeyFile: key} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func TestR1EndpointModeConfiguration(t *testing.T) {
	p := newPKI(t)
	cfg := configuration("https://authority.invalid", "", "issuer", hs.JSONDecision)
	cfg.Resource.ForwardBearer = false
	for _, c := range []struct {
		name   string
		change func(*hs.Config)
	}{
		{"no_mode", func(c *hs.Config) {}},
		{"unprotected_delegation", func(c *hs.Config) { c.Resource.DelegateIdentity = true }},
		{"private_ca_only", func(c *hs.Config) { c.Resource.DelegateIdentity = true; c.TLS.RootCAFile = p.path }},
		{"incomplete_pair", func(c *hs.Config) { c.Resource.DelegateIdentity = true; c.TLS.CertFile = p.path }},
		{"both_modes", func(c *hs.Config) { c.Resource.DelegateIdentity = true; c.Resource.ForwardBearer = true }},
		{"disabled_endpoint_has_mode", func(c *hs.Config) { c.Resource.Path = ""; c.Resource.DelegateIdentity = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := cfg
			c.change(&v)
			if _, e := hs.New(v, nil, 0); !errors.Is(e, security.ErrInvalidConfiguration) {
				t.Fatalf("unexpected constructor result: %v", e)
			}
		})
	}
	for _, mode := range []string{"mtls", "credential"} {
		t.Run("mixed_"+mode, func(t *testing.T) {
			usesCredential := mode == "credential"
			var source hs.CredentialSource
			if usesCredential {
				source = func(context.Context) (string, error) { return fixtureTechnical, nil }
			}
			srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if usesCredential && r.Header.Get(techHeader) != fixtureTechnical ||
					!usesCredential && len(r.TLS.VerifiedChains) == 0 {
					w.WriteHeader(401)
					return
				}
				switch r.URL.Path {
				case "/identity":
					identityResponse(w, "issuer", "one", "north", "human")
				case "/operation":
					sendDecision(w, hs.JSONDecision, r.Header.Get("Authorization") == "Bearer "+fixtureBearer)
				case "/exact":
					sendDecision(w, hs.JSONDecision, r.Header.Get("Authorization") == "")
				default:
					w.WriteHeader(404)
				}
			}), false, false, false, !usesCredential)
			v := cfg
			v.Origin, v.TLS.RootCAFile = srv.URL, p.path
			v.RequireTechnicalCredential = usesCredential
			if !usesCredential {
				v.TLS.CertificateFiles = r1ClientPair(t, p)
			}
			v.Resource.DelegateIdentity = true
			_, b := compose(t, v, source, caps)
			ctx := authenticate(t, b)
			if d, e := b.AuthorizeOperation(ctx, "read"); d != security.Allow || e != nil {
				t.Fatalf("bearer combination: %v %v", d, e)
			}
			if d, e := b.AuthorizeResource(ctx, "read", security.Resource{Type: "Item", Reference: "exact"}); d != security.Allow || e != nil {
				t.Fatalf("delegation combination: %v %v", d, e)
			}
		})
	}
	aCfg := cfg
	aCfg.Authority = "different"
	aCfg.Operation = hs.AuthorizationEndpoint{}
	aCfg.Resource = hs.AuthorizationEndpoint{}
	a, _ := compose(t, aCfg, nil, security.Authentication)
	v := cfg
	v.AuthenticationPath = ""
	v.Operation = hs.AuthorizationEndpoint{}
	v.Resource.DelegateIdentity = true
	v.Resource.IdentitySource = a
	v.RequireTechnicalCredential = true
	if _, e := hs.New(v, func(context.Context) (string, error) { return fixtureTechnical, nil }, security.ResourceAuthorization); !errors.Is(e, security.ErrInvalidConfiguration) {
		t.Fatalf("mismatched namespace: %v", e)
	}
}
