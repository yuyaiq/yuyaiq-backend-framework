package introspectionsecurity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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

type testRoundTrip func(*http.Request) (*http.Response, error)

func (f testRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLocalEvidenceBeforeCredentialRead(t *testing.T) {
	c := localConfig(t)
	c.MaxTokenBytes = 256
	a, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	var calls atomic.Int32
	a.client.Transport = testRoundTrip(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("unexpected transport")
	})
	long, err := WithBearerEvidence(context.Background(), strings.Repeat("a", 257))
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{context.Background(), long} {
		if id, e := a.Authenticate(ctx); !errors.Is(e, security.ErrUnauthenticated) || id.Subject().Subject != "" || calls.Load() != 0 {
			t.Fatal("invalid evidence escaped local validation")
		}
	}
}
