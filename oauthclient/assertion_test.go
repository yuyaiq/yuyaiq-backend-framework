package oauthclient

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type assertSignerFunc func(context.Context, CredentialRef, []byte) ([]byte, error)

func (f assertSignerFunc) SignRS256(ctx context.Context, r CredentialRef, b []byte) ([]byte, error) {
	return f(ctx, r, b)
}

func jwtSpec04B(origin string) ProfileSpec {
	return ProfileSpec{ID: "jwt-policy", Protocol: OAuth2, Issuer: origin + "/issuer", AuthorizationURL: origin + "/auth", TokenURL: origin + "/token",
		AllowedOrigins: []string{origin}, Grants: []Grant{AuthorizationCode, RefreshToken}, ClientAuthentication: []AuthMethod{PrivateKeyJWT}, PKCES256: true}
}

func TestClientAssertionPolicy04B(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ProfileSpec)
	}{
		{"issuer_required", func(p *ProfileSpec) { p.Issuer = "" }},
		{"issuer_origin_bound", func(p *ProfileSpec) { p.Issuer = "https://other.invalid" }},
		{"no_mixed_methods", func(p *ProfileSpec) { p.ClientAuthentication = append(p.ClientAuthentication, ClientSecretBasic) }},
		{"no_oidc_rp_expansion", func(p *ProfileSpec) { p.Protocol = OIDC; p.Scopes = []string{"openid"} }},
		{"no_revocation_expansion", func(p *ProfileSpec) { p.RevocationURL = p.Issuer + "/revoke" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := jwtSpec04B("https://authority.invalid")
			tc.mutate(&p)
			if _, err := NewProfile(p); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
}

func TestClientAssertionWire04B(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal("could not generate volatile fixture key")
	}
	var requests atomic.Int32
	ids := make(chan string, 2)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if e := r.ParseForm(); e != nil || r.URL.Path != "/token" || r.Header.Get("Authorization") != "" || r.PostForm.Has("client_secret") ||
			len(r.PostForm["client_assertion"]) != 1 || r.PostForm.Get("client_id") != "wire-jwt" || r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			t.Error("unexpected authentication form")
			w.WriteHeader(400)
			return
		}
		token := strings.Split(r.PostForm.Get("client_assertion"), ".")
		if len(token) != 3 {
			t.Error("invalid assertion shape")
			w.WriteHeader(400)
			return
		}
		dec := base64.RawURLEncoding.DecodeString
		h, he := dec(token[0])
		b, be := dec(token[1])
		sig, se := dec(token[2])
		var head map[string]string
		var c struct {
			Issuer   string `json:"iss"`
			Subject  string `json:"sub"`
			Audience string `json:"aud"`
			ID       string `json:"jti"`
			Issued   int64  `json:"iat"`
			Expires  int64  `json:"exp"`
		}
		d := sha256.Sum256([]byte(token[0] + "." + token[1]))
		if he != nil || be != nil || se != nil || json.Unmarshal(h, &head) != nil || json.Unmarshal(b, &c) != nil ||
			head["typ"] != "client-authentication+jwt" || head["alg"] != "RS256" || head["kid"] != "lab-signing-key" ||
			c.Issuer != "wire-jwt" || c.Subject != "wire-jwt" || c.Audience != "https://"+r.Host+"/issuer" || c.ID == "" || c.Expires-c.Issued != 30 ||
			rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, d[:], sig) != nil {
			t.Error("assertion did not meet the configured claims and signing contract")
			w.WriteHeader(400)
			return
		}
		select {
		case ids <- c.ID:
		default:
			t.Error("unexpected repeated dispatch")
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"response-canary"}`))
	}))
	t.Cleanup(ts.Close)
	spec := jwtSpec04B(ts.URL)
	profile, e := NewProfile(spec)
	if e != nil {
		t.Fatal(e)
	}
	ref, _ := NewCredentialRef("logical")
	cfg, e := NewConfig(profile, ClientIdentity{ID: "wire-jwt", RedirectURIs: []string{callback}}, ClientAuth{Method: PrivateKeyJWT, Credential: ref}, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if e = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	opts := OperationOptions{RootCAFile: ca, AssertionKeyID: "lab-signing-key"}
	t.Run("missing_signer_fails_closed", func(t *testing.T) {
		_, e := NewOperations(cfg, nil, opts)
		checkFailure(t, e, InvalidConfiguration, NotDispatched)
	})
	opts.AssertionSigner = assertSignerFunc(func(_ context.Context, _ CredentialRef, _ []byte) ([]byte, error) {
		return nil, errors.New("signer-canary")
	})
	t.Run("signer_failure_redacted_and_not_dispatched", func(t *testing.T) {
		op, e := NewOperations(cfg, nil, opts)
		if e != nil {
			t.Fatal(e)
		}
		_, _, e = op.post(t.Context(), TokenEndpoint, make(map[string][]string))
		checkFailure(t, e, ProviderUnavailable, NotDispatched)
		if strings.Contains(e.Error(), "signer-canary") || requests.Load() != 0 {
			t.Fatal("signer failure not contained")
		}
	})
	opts.AssertionSigner = assertSignerFunc(func(_ context.Context, r CredentialRef, b []byte) ([]byte, error) {
		if r.ReferenceID() != "logical" {
			return nil, errors.New("wrong reference")
		}
		d := sha256.Sum256(b)
		return rsa.SignPKCS1v15(nil, key, crypto.SHA256, d[:])
	})
	t.Run("fresh_assertion_no_basic_fallback_sanitized_rejection", func(t *testing.T) {
		op, e := NewOperations(cfg, nil, opts)
		if e != nil {
			t.Fatal(e)
		}
		for range 2 {
			resp, _, err := op.post(t.Context(), TokenEndpoint, make(map[string][]string))
			if err != nil {
				t.Fatal(err)
			}
			body, err := readOAuthBody(resp, maxResponseBytes)
			if err != nil {
				t.Fatal(err)
			}
			f := providerFailure(resp, body, false, PrivateKeyJWT)
			checkFailure(t, f, InvalidCredentials, ProviderRejected)
			if strings.Contains(f.Error(), "response-canary") {
				t.Fatal("provider body escaped")
			}
		}
		if len(ids) != 2 || requests.Load() != 2 || <-ids == <-ids {
			t.Fatal("expected one dispatch per call and fresh IDs")
		}
	})
}
