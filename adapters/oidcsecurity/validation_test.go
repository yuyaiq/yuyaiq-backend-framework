package oidcsecurity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

func defaultConfig() Config {
	return Config{Issuer: "https://issuer.example/realms/test", JWKSPath: "/realms/test/keys", Audience: "api", Algorithms: []string{"RS256"}, Profile: RFC9068}
}
func TestConfiguration(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*Config)
	}{
		{"empty issuer", func(c *Config) { c.Issuer = "" }}, {"HTTP", func(c *Config) { c.Issuer = "http://issuer.example" }},
		{"user info", func(c *Config) { c.Issuer = "https://user@issuer.example" }}, {"query", func(c *Config) { c.Issuer += "?a=x" }},
		{"escaped path", func(c *Config) { c.Issuer += "%2felse" }}, {"invalid authority", func(c *Config) { c.Issuer = "https://issuer.example:abc" }},
		{"no audience", func(c *Config) { c.Audience = "" }}, {"no algorithm", func(c *Config) { c.Algorithms = nil }},
		{"none", func(c *Config) { c.Algorithms = []string{"none"} }}, {"symmetric", func(c *Config) { c.Algorithms = []string{"HS256"} }},
		{"duplicated", func(c *Config) { c.Algorithms = []string{"RS256", "RS256"} }}, {"unknown profile", func(c *Config) { c.Profile = 99 }},
		{"negative timeout", func(c *Config) { c.Timeout = -time.Second }}, {"large timeout", func(c *Config) { c.Timeout = time.Minute }},
		{"skew", func(c *Config) { c.ClockSkew = time.Minute }}, {"invalid lifetime", func(c *Config) { c.MaxTokenLifetime = 48 * time.Hour }},
		{"remote JWKS", func(c *Config) { c.JWKSPath = "https://other.example/keys" }}, {"ambiguous JWKS", func(c *Config) { c.JWKSPath = "/keys/../../new" }},
		{"trust file", func(c *Config) { c.RootCAFile = t.TempDir() + "/absent.pem" }}, {"repeated claim", func(c *Config) { c.KindClaim = "label"; c.TenantClaim = "label" }},
		{"reserved claim", func(c *Config) { c.TenantClaim = "aud" }}, {"short token", func(c *Config) { c.MaxTokenBytes = 4 }},
		{"tiny response", func(c *Config) { c.MaxResponseBytes = 8 }}, {"refresh exceeds TTL", func(c *Config) { c.KeyTTL = time.Second; c.RefreshMinInterval = 2 * time.Second }},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := defaultConfig()
			c.change(&x)
			if a, e := New(x); a != nil || !errors.Is(e, security.ErrInvalidConfiguration) {
				t.Fatalf("bad config accepted: %v", e)
			}
		})
	}
	c := defaultConfig()
	a, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	c.Algorithms[0] = "HS256"
	if !a.allows("RS256") || a.allows("HS256") {
		t.Fatal("caller mutated active algorithm policy")
	}
}

func signJWT(t *testing.T, key any, alg jose.SignatureAlgorithm, typ string, raw []byte) string {
	t.Helper()
	s, e := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "exact-key"))
	if e != nil {
		t.Fatal(e)
	}
	j, e := s.Sign(raw)
	if e != nil {
		t.Fatal(e)
	}
	compact, e := j.CompactSerialize()
	if e != nil {
		t.Fatal(e)
	}
	return compact
}

func tokenClaims(issuer string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": issuer, "sub": "stable-subject", "aud": "api", "iat": now - 10, "exp": now + 60, "nbf": now - 5, "jti": "fixture-token", "client_id": "client", "external_tenant": "external-only", "principal_kind": "workload"}
}

func seedKey(t *testing.T, c Config, public any, algorithm string) *Adapter {
	t.Helper()
	a, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	a.snapshot = &keySet{keys: map[string]verificationKey{"exact-key": {algorithm: algorithm, public: public}}, until: time.Now().Add(time.Minute)}
	t.Cleanup(a.Close)
	return a
}

func TestAccessTokenPolicy(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	other, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	config := defaultConfig()
	config.KindClaim = "principal_kind"
	config.TenantClaim = "external_tenant"
	a := seedKey(t, config, &key.PublicKey, "RS256")
	for _, c := range []struct {
		name, key string
		value     any
		remove    bool
	}{
		{"issuer", "iss", "https://another.example", false}, {"audience prefix", "aud", "apis", false},
		{"audience array types", "aud", []any{"api", 7}, false}, {"audience duplicate", "aud", []string{"api", "api"}, false}, {"missing audience", "aud", nil, true},
		{"expiration missing", "exp", nil, true}, {"expiration expired", "exp", time.Now().Unix() - 1, false}, {"expiration type", "exp", "1799999999", false},
		{"expiration null", "exp", nil, false}, {"nbf future", "nbf", time.Now().Unix() + 15, false}, {"nbf type", "nbf", true, false},
		{"missing issued at", "iat", nil, true}, {"future issued at", "iat", time.Now().Unix() + 15, false}, {"lifetime too long", "exp", time.Now().Unix() + 86400, false},
		{"subject missing", "sub", nil, true}, {"subject type", "sub", []string{"s"}, false}, {"subject whitespace", "sub", " trailing ", false},
		{"ID claim", "typ", "ID", false}, {"missing client", "client_id", nil, true}, {"missing token identifier", "jti", nil, true},
		{"tenant type", "external_tenant", 5, false}, {"kind invalid", "principal_kind", "user", false},
		{"proof of possession", "cnf", map[string]string{"jkt": "fixture"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			claims := tokenClaims(config.Issuer)
			if c.remove {
				delete(claims, c.key)
			} else {
				claims[c.key] = c.value
			}
			payload, _ := json.Marshal(claims)
			s := signJWT(t, key, jose.RS256, "at+jwt", payload)
			ctx, _ := WithBearerEvidence(context.Background(), s)
			if id, e := a.Authenticate(ctx); !errors.Is(e, security.ErrUnauthenticated) || id != (security.Identity{}) {
				t.Fatalf("expected sanitized invalid credential; %v", e)
			}
		})
	}
	raw, _ := json.Marshal(tokenClaims(config.Issuer))
	for _, c := range []struct {
		name, typ string
		key       *rsa.PrivateKey
		data      []byte
		allow     bool
	}{
		{"valid", "at+jwt", key, raw, true}, {"media type", "application/at+jwt", key, raw, true},
		{"ID header", "JWT", key, raw, false}, {"wrong signature", "at+jwt", other, raw, false},
		{"ambiguous same claim", "at+jwt", key, append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"s\u0075b":"ambiguous"}`)...), false},
		{"ambiguous nested", "at+jwt", key, append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"x":{"v":1,"v":2}}`)...), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			token := signJWT(t, c.key, jose.RS256, c.typ, c.data)
			ctx, _ := WithBearerEvidence(context.Background(), token)
			i, e := a.Authenticate(ctx)
			if c.allow {
				if e != nil || i.Subject().Subject != "stable-subject" || i.Subject().Authority != config.Issuer || i.ExternalTenant() != "external-only" || i.Kind() != security.Workload {
					t.Fatalf("expected canonical identity: %v", e)
				}
			} else if !errors.Is(e, security.ErrUnauthenticated) {
				t.Fatalf("unexpected error %v", e)
			}
		})
	}
}

func TestCompactRejections(t *testing.T) {
	a, e := New(defaultConfig())
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	enc := base64.RawURLEncoding.EncodeToString
	for _, c := range []struct{ name, header string }{
		{"unsecured", `{"alg":"none","typ":"at+jwt","kid":"fixture"}`},
		{"wrong alg family", `{"alg":"HS256","typ":"at+jwt","kid":"fixture"}`},
		{"crit unsupported", `{"alg":"RS256","typ":"at+jwt","kid":"fixture","crit":["other"],"other":true}`},
		{"URL header not consumed", `{"alg":"RS256","typ":"at+jwt","kid":"fixture","jku":"https://elsewhere.example/keys"}`},
		{"certificate URL not consumed", `{"alg":"RS256","typ":"at+jwt","kid":"fixture","x5u":"https://elsewhere.example/key"}`},
		{"duplicate header", `{"alg":"RS256","typ":"at+jwt","kid":"fixture","kid":"other"}`},
		{"empty kid", `{"alg":"RS256","typ":"at+jwt","kid":""}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, _ := json.Marshal(tokenClaims(defaultConfig().Issuer))
			input := fmt.Sprintf("%s.%s.%s", enc([]byte(c.header)), enc(raw), enc([]byte("fixture")))
			ctx, _ := WithBearerEvidence(context.Background(), input)
			_, e := a.Authenticate(ctx)
			if !errors.Is(e, security.ErrUnauthenticated) {
				t.Fatalf("got %v", e)
			}
			if a.job != nil || !a.nextRefresh.IsZero() {
				t.Fatal("rejected token initiated discovery")
			}
		})
	}
	for _, s := range []string{"one.segment", "a.b.c.d", "!!.b.c", "a.b.", "a.b.c=", strings.Repeat("x", 4097)} {
		ctx, _ := WithBearerEvidence(context.Background(), s)
		if _, e := a.Authenticate(ctx); !errors.Is(e, security.ErrUnauthenticated) {
			t.Fatalf("bad serialization: %v", e)
		}
	}
}

func TestSupportedAlgorithmsAndProfiles(t *testing.T) {
	rsaKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	ecKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		name, header    string
		profile         Profile
		algorithm       jose.SignatureAlgorithm
		private, public any
		typ             string
		allow           bool
	}{
		{"RFC PS256", "at+jwt", RFC9068, jose.PS256, rsaKey, &rsaKey.PublicKey, "Bearer", true},
		{"RFC ES256", "at+jwt", RFC9068, jose.ES256, ecKey, &ecKey.PublicKey, "", true},
		{"signed bearer profile", "JWT", BearerClaim, jose.RS256, rsaKey, &rsaKey.PublicKey, "Bearer", true},
		{"ID token rejected", "JWT", BearerClaim, jose.RS256, rsaKey, &rsaKey.PublicKey, "ID", false},
		{"missing type rejected", "JWT", BearerClaim, jose.RS256, rsaKey, &rsaKey.PublicKey, "", false},
		{"profile separation", "at+jwt", BearerClaim, jose.RS256, rsaKey, &rsaKey.PublicKey, "Bearer", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			config := defaultConfig()
			config.Profile = c.profile
			config.Algorithms = []string{string(c.algorithm)}
			a := seedKey(t, config, c.public, string(c.algorithm))
			claims := tokenClaims(config.Issuer)
			if c.typ != "" {
				claims["typ"] = c.typ
			}
			raw, _ := json.Marshal(claims)
			ctx, _ := WithBearerEvidence(context.Background(), signJWT(t, c.private, c.algorithm, c.header, raw))
			id, e := a.Authenticate(ctx)
			if c.allow {
				if e != nil || id.Kind() != security.Unspecified || id.ExternalTenant() != "" {
					t.Fatalf("unexpected identity: %v", e)
				}
			} else if !errors.Is(e, security.ErrUnauthenticated) {
				t.Fatalf("bad credential outcome: %v", e)
			}
		})
	}
}
