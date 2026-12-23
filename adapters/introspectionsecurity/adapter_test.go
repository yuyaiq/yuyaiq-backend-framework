package introspectionsecurity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

const issuer = "https://issuer.example.invalid/realm"

func localConfig(t *testing.T) Config {
	t.Helper()
	file := filepath.Join(t.TempDir(), "consumer")
	if err := os.WriteFile(file, []byte("fixture value +:% "), 0600); err != nil {
		t.Fatal(err)
	}
	return Config{Issuer: issuer, Endpoint: issuer + "/introspect", Audience: "orders", ClientID: "client +:%", SecretFile: file, Profile: BearerClaim}
}

func TestConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"invalid-issuer", func(c *Config) { c.Issuer = "noscheme" }}, {"http-endpoint", func(c *Config) { c.Endpoint = "http://example.invalid/introspect" }},
		{"userinfo", func(c *Config) { c.Endpoint = "https://user@example.invalid/i" }}, {"fragment", func(c *Config) { c.Endpoint += " #" }},
		{"query", func(c *Config) { c.Endpoint += "?tenant=x" }}, {"empty-query", func(c *Config) { c.Endpoint += "?" }},
		{"escaped-path", func(c *Config) { c.Endpoint += "%2Fother" }}, {"dot-path", func(c *Config) { c.Endpoint += "/../other" }},
		{"empty-port", func(c *Config) { c.Endpoint = "https://localhost:/i" }}, {"invalid-port", func(c *Config) { c.Endpoint = "https://localhost:65536/i" }},
		{"bad-dns", func(c *Config) { c.Endpoint = "https://a..b/i" }}, {"empty-audience", func(c *Config) { c.Audience = "" }}, {"empty-client-id", func(c *Config) { c.ClientID = "" }},
		{"relative-secret", func(c *Config) { c.SecretFile = "relative" }}, {"empty-secret-path", func(c *Config) { c.SecretFile = "" }},
		{"invalid-profile", func(c *Config) { c.Profile = 0 }}, {"reserved-claim", func(c *Config) { c.KindClaim = "sub" }}, {"same-mapping", func(c *Config) { c.KindClaim = "custom"; c.TenantClaim = "custom" }},
		{"too-long-timeout", func(c *Config) { c.Timeout = time.Minute }}, {"negative-timeout", func(c *Config) { c.Timeout = -1 }},
		{"excessive-skew", func(c *Config) { c.ClockSkew = time.Minute }}, {"token-limit", func(c *Config) { c.MaxTokenBytes = 16385 }},
		{"body-limit", func(c *Config) { c.MaxResponseBytes = 63 }}, {"bad-ca", func(c *Config) { c.RootCAFile = c.SecretFile }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := localConfig(t)
			tc.change(&c)
			if a, e := New(c); a != nil || !errors.Is(e, security.ErrInvalidConfiguration) {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	t.Run("immutable-config-and-safe-transport", func(t *testing.T) {
		c := localConfig(t)
		a, e := New(c)
		if e != nil {
			t.Fatal(e)
		}
		defer a.Close()
		c.Issuer = "https://other.example.invalid"
		c.Endpoint = "https://other.example.invalid/i"
		tr := a.client.Transport.(*http.Transport)
		if a.cfg.Issuer != issuer || a.cfg.Endpoint == c.Endpoint || tr.Proxy != nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 || tr.MaxResponseHeaderBytes != responseHeaderLimit {
			t.Fatal("configuration aliased or transport unsafe")
		}
	})
}

func claims(extra string) string {
	return `{"active":true,"iss":"` + issuer + `","sub":"same-subject","aud":["orders","other"],"typ":"Bearer"` + extra + `}`
}
func TestResponseContract(t *testing.T) {
	c := localConfig(t)
	c.TenantClaim = "tenant"
	c.KindClaim = "kind"
	a, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	now := time.Now().Unix()
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"valid-array", claims(""), nil}, {"valid-string", strings.Replace(claims(""), `["orders","other"]`, `"orders"`, 1), nil},
		{"inactive", `{"active":false,"sub":{"ignored":true}}`, security.ErrUnauthenticated},
		{"missing-active", `{}`, security.ErrUnavailable}, {"string-active", `{"active":"true"}`, security.ErrUnavailable},
		{"null-active", `{"active":null}`, security.ErrUnavailable},
		{"id-profile", strings.Replace(claims(""), `"typ":"Bearer"`, `"typ":"ID"`, 1), security.ErrUnauthenticated},
		{"refresh-profile", strings.Replace(claims(""), `"typ":"Bearer"`, `"typ":"Refresh"`, 1), security.ErrUnauthenticated},
		{"bearer-label-not-profile", strings.Replace(claims(""), `"typ":"Bearer"`, `"token_type":"Bearer"`, 1), security.ErrUnavailable},
		{"invalid-token-type", claims(`,"token_type":false`), security.ErrUnavailable},
		{"nonbearer", claims(`,"token_type":"DPoP"`), security.ErrUnauthenticated},
		{"sender-constrained", claims(`,"cnf":{"jkt":"test"}`), security.ErrUnauthenticated},
		{"wrong-issuer", strings.Replace(claims(""), issuer, issuer+"/other", 1), security.ErrUnauthenticated},
		{"wrong-audience", strings.Replace(claims(""), `"orders"`, `"wrong"`, 1), security.ErrUnauthenticated},
		{"duplicate-audience", strings.Replace(claims(""), `"other"`, `"orders"`, 1), security.ErrUnavailable},
		{"bad-audience", strings.Replace(claims(""), `["orders","other"]`, `["orders",false]`, 1), security.ErrUnavailable},
		{"missing-subject", strings.Replace(claims(""), `"sub":"same-subject",`, "", 1), security.ErrUnavailable},
		{"invalid-subject", strings.Replace(claims(""), "same-subject", `bad\nsubject`, 1), security.ErrUnavailable},
		{"future-exp", claims(fmt.Sprintf(`,"exp":%d,"iat":%d,"nbf":%d`, now+600, now-60, now-30)), nil},
		{"expired", claims(fmt.Sprintf(`,"exp":%d`, now-60)), security.ErrUnauthenticated},
		{"premature", claims(fmt.Sprintf(`,"nbf":%d`, now+60)), security.ErrUnauthenticated},
		{"future-iat", claims(fmt.Sprintf(`,"iat":%d`, now+60)), security.ErrUnauthenticated},
		{"numeric-string", claims(`,"exp":"1770000"`), security.ErrUnavailable},
		{"fractional", claims(`,"nbf":0.5`), security.ErrUnavailable},
		{"timestamp-null", claims(`,"iat":null`), security.ErrUnavailable},
		{"timestamp-range", claims(`,"exp":99999999999999999999999`), security.ErrUnavailable},
		{"duplicate-escaped", claims(`,"\u0061ctive":false`), security.ErrUnavailable},
		{"nested-duplicate", claims(`,"extra":{"a":1,"a":2}`), security.ErrUnavailable},
		{"multiple-documents", claims("") + `{}`, security.ErrUnavailable},
		{"not-json", `broken`, security.ErrUnavailable},
		{"too-deep", claims(`,"x":` + strings.Repeat("[", 30) + "0" + strings.Repeat("]", 30)), security.ErrUnavailable},
		{"invalid-kind", claims(`,"kind":"admin"`), security.ErrUnauthenticated},
		{"invalid-tenant", claims(`,"tenant":42`), security.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, err := a.validate([]byte(tc.body))
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if (err == nil) != (id.Subject().Subject == "same-subject") {
				t.Fatal("identity returned on reject or absent on success")
			}
		})
	}
	t.Run("identity", func(t *testing.T) {
		id, e := a.validate([]byte(claims(`,"kind":"workload","tenant":"external-9","scope":"admin","groups":["owners"]`)))
		if e != nil || id.Subject().Authority != issuer || id.Kind() != security.Workload || id.ExternalTenant() != "external-9" {
			t.Fatal("incorrect canonical identity")
		}
	})
}

func unitTLS(t *testing.T, h http.Handler) (string, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Temporary Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.URL + "/introspect", root
}

func TestHTTPSProtocol(t *testing.T) {
	var calls atomic.Int32
	var behavior atomic.Int32
	var encodingOK atomic.Bool
	c := localConfig(t)
	expectedClient := url.QueryEscape(c.ClientID)
	expectedSecret := url.QueryEscape("fixture value +:% ")
	c.Endpoint, c.RootCAFile = unitTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		u, s, ok := r.BasicAuth()
		if r.ParseForm() != nil {
			w.WriteHeader(400)
			return
		}
		encodingOK.Store(ok && u == expectedClient && s == expectedSecret && r.Method == "POST" && r.URL.RawQuery == "" && r.TLS.Version == tls.VersionTLS13 &&
			r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" && r.PostForm.Get("token") == "genuine-opaque-fixture" &&
			r.PostForm.Get("token_type_hint") == "access_token" && len(r.PostForm) == 2)
		w.Header().Set("Content-Type", "application/json")
		switch behavior.Load() {
		case 1:
			w.Header().Set("Location", "/alternate")
			w.WriteHeader(307)
			return
		case 2:
			w.WriteHeader(401)
			fmt.Fprint(w, "SENSITIVE_RESPONSE_SENTINEL")
			return
		case 3:
			fmt.Fprint(w, strings.Repeat("x", 20000))
			return
		case 4:
			w.Header().Set("X-Large", strings.Repeat("x", 40000))
		case 5:
			<-r.Context().Done()
			return
		case 6:
			w.Header().Add("Content-Type", "text/plain")
		case 7:
			json.NewEncoder(w).Encode(map[string]bool{"active": false})
			return
		}
		fmt.Fprint(w, claims(""))
	}))
	c.MaxTokenBytes = 256
	c.MaxResponseBytes = 4096
	c.Timeout = time.Second
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	a, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	ctx, e := WithBearerEvidence(context.Background(), "genuine-opaque-fixture")
	if e != nil {
		t.Fatal(e)
	}
	t.Run("form-auth-encoding-and-tls", func(t *testing.T) {
		if _, e := a.Authenticate(ctx); e != nil || !encodingOK.Load() {
			t.Fatal("protocol mismatch", e)
		}
	})
	for _, tc := range []struct {
		name string
		n    int32
		err  error
	}{
		{"no-redirect", 1, security.ErrUnavailable}, {"technical-401", 2, security.ErrUnavailable},
		{"body-bound", 3, security.ErrUnavailable}, {"header-bound", 4, security.ErrUnavailable},
		{"ambiguous-media-type", 6, security.ErrUnavailable}, {"uncached-inactive", 7, security.ErrUnauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			behavior.Store(tc.n)
			prior := calls.Load()
			id, e := a.Authenticate(ctx)
			if !errors.Is(e, tc.err) || id.Subject().Subject != "" || strings.Contains(e.Error(), "SENSITIVE") || calls.Load() != prior+1 {
				t.Fatal("error classification, leak, or unexpected number of calls", e)
			}
		})
	}
	t.Run("untrusted-cert", func(t *testing.T) {
		x := c
		x.RootCAFile = ""
		b, e := New(x)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		if _, e := b.Authenticate(ctx); !errors.Is(e, security.ErrUnavailable) {
			t.Fatal(e)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		behavior.Store(5)
		x := c
		x.Timeout = 75 * time.Millisecond
		b, e := New(x)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		if _, e := b.Authenticate(ctx); !errors.Is(e, security.ErrUnavailable) || !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal(e)
		}
	})
	t.Run("bad-credential-files", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			create bool
			mode   os.FileMode
			val    string
		}{
			{"missing", false, 0, ""}, {"empty", true, 0600, ""}, {"insecure-mode", true, 0644, "fixture"}, {"only-whitespace", true, 0600, "   "},
		} {
			t.Run(tc.name, func(t *testing.T) {
				x := c
				x.SecretFile = filepath.Join(t.TempDir(), "consumer")
				if tc.create {
					if e := os.WriteFile(x.SecretFile, []byte(tc.val), tc.mode); e != nil {
						t.Fatal(e)
					}
				}
				b, e := New(x)
				if e != nil {
					t.Fatal(e)
				}
				defer b.Close()
				before := calls.Load()
				if _, e := b.Authenticate(ctx); !errors.Is(e, security.ErrUnavailable) || calls.Load() != before {
					t.Fatal("credential failure or outbound call", e)
				}
			})
		}
	})
	t.Run("token-bound", func(t *testing.T) {
		long, _ := WithBearerEvidence(context.Background(), strings.Repeat("a", 257))
		before := calls.Load()
		if _, e := a.Authenticate(long); !errors.Is(e, security.ErrUnauthenticated) || calls.Load() != before {
			t.Fatal("oversize escaped local validation", e)
		}
	})
}

type testRoundTrip func(*http.Request) (*http.Response, error)

func (f testRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCloseDiscardsSuccessfulLateResponse(t *testing.T) {
	a, e := New(localConfig(t))
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var calls atomic.Int32
	a.client.Transport = testRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		close(entered)
		<-release // Model a peer/transport that already had a successful response in flight.
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(claims("")))}, nil
	})
	ctx, _ := WithBearerEvidence(t.Context(), "fixture-opaque")
	type result struct {
		id  security.Identity
		err error
	}
	out := make(chan result, 1)
	go func() { id, err := a.Authenticate(ctx); out <- result{id, err} }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("request never reached transport")
	}
	a.Close()
	close(release)
	select {
	case ans := <-out:
		if !errors.Is(ans.err, security.ErrUnavailable) || ans.id.Subject().Subject != "" {
			t.Fatal("closed adapter returned late success")
		}
	case <-time.After(time.Second):
		t.Fatal("closed adapter did not finish")
	}
	if _, err := a.Authenticate(ctx); !errors.Is(err, security.ErrUnavailable) || calls.Load() != 1 {
		t.Fatal("post-close transport call")
	}
}
