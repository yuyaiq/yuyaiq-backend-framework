package oidcsecurity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

func TestDiscoveryAndKeySetPolicy(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	goodKey, e := json.Marshal(jose.JSONWebKey{Key: &key.PublicKey, KeyID: "exact-key", Algorithm: "RS256", Use: "sig"})
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"valid", "no-kid", "issuer-mismatch", "cross-origin", "unapproved-path", "HTTP-JWKS", "redirect", "duplicate-metadata", "invalid-json", "oversize-metadata", "oversize-keys", "transport-timeout", "untrusted-CA", "cache-no-key", "duplicate-key", "invalid-key-use", "bad-key-operations", "algorithm-key-mismatch", "malformed-jwks", "duplicate-jwks-members"} {
		t.Run(name, func(t *testing.T) {
			var disc, sets atomic.Int32
			issuer := make(chan string, 1)
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				base := <-issuer
				issuer <- base
				if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
					t.Error("unexpected provider connection")
					w.WriteHeader(500)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/id/.well-known/openid-configuration":
					disc.Add(1)
					if name == "transport-timeout" {
						<-r.Context().Done()
						return
					}
					authority, uri := base+"/id", base+"/jwks"
					switch name {
					case "issuer-mismatch":
						authority += "/wrong"
					case "cross-origin":
						uri = "https://example.invalid/jwks"
					case "unapproved-path":
						uri = base + "/other"
					case "HTTP-JWKS":
						uri = "http" + strings.TrimPrefix(uri, "https")
					case "redirect":
						http.Redirect(w, r, base+"/jwks", 302)
						return
					case "duplicate-metadata":
						fmt.Fprintf(w, `{"issuer":%q,"issuer":%q,"jwks_uri":%q}`, authority, authority, uri)
						return
					case "invalid-json":
						io.WriteString(w, `{"issuer":`)
						return
					case "oversize-metadata":
						io.WriteString(w, strings.Repeat(" ", 16384))
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"issuer": authority, "jwks_uri": uri})
				case "/jwks":
					sets.Add(1)
					entry := string(goodKey)
					add := func(extra string) string { return entry[:len(entry)-1] + "," + extra + "}" }
					switch name {
					case "oversize-keys":
						io.WriteString(w, strings.Repeat(" ", 16384))
						return
					case "no-kid":
						entry = strings.ReplaceAll(entry, `"kid":"exact-key",`, "")
					case "cache-no-key":
						entry = ""
					case "duplicate-key":
						entry += "," + entry
					case "invalid-key-use":
						entry = strings.ReplaceAll(entry, `"use":"sig"`, `"use":"unknown"`)
					case "bad-key-operations":
						entry = add(`"key_ops":["encrypt"]`)
					case "algorithm-key-mismatch":
						entry = strings.ReplaceAll(entry, `"alg":"RS256"`, `"alg":"ES256"`)
					case "malformed-jwks":
						io.WriteString(w, `{"keys":true}`)
						return
					case "duplicate-jwks-members":
						fmt.Fprintf(w, `{"keys":[%s],"keys":[]}`, entry)
						return
					}
					fmt.Fprintf(w, `{"keys":[%s]}`, entry)
				default:
					t.Error("pinned paths not enforced")
					w.WriteHeader(500)
				}
			}))
			s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			s.StartTLS()
			defer s.Close()
			issuer <- s.URL
			path := filepath.Join(t.TempDir(), "fixture.pem")
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			if name == "untrusted-CA" {
				path = ""
			}
			cfg := defaultConfig()
			cfg.Issuer = s.URL + "/id"
			cfg.JWKSPath = "/jwks"
			cfg.RootCAFile = path
			cfg.Algorithms = []string{"RS256", "ES256"}
			cfg.MaxResponseBytes = 1024
			if name == "transport-timeout" {
				cfg.Timeout = 150 * time.Millisecond
			}
			a, e := New(cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer a.Close()
			bytes, _ := json.Marshal(tokenClaims(cfg.Issuer))
			ctx, _ := WithBearerEvidence(context.Background(), signJWT(t, key, jose.RS256, "at+jwt", bytes))
			_, e = a.Authenticate(ctx)
			switch name {
			case "valid":
				if e != nil {
					t.Fatal(e)
				}
				// The second request uses the current immutable cache.
				if _, e = a.Authenticate(ctx); e != nil || sets.Load() != 1 || disc.Load() != 1 {
					t.Fatalf("valid key not cached, %v", e)
				}
			case "cache-no-key":
				if !errors.Is(e, security.ErrUnauthenticated) || sets.Load() != 1 {
					t.Fatalf("empty set: %v", e)
				}
			default:
				if e != security.ErrUnavailable {
					t.Fatalf("expected sanitized failure, got %v", e)
				}
			}
			switch name {
			case "issuer-mismatch", "cross-origin", "unapproved-path", "HTTP-JWKS", "redirect", "duplicate-metadata", "invalid-json", "oversize-metadata", "transport-timeout", "untrusted-CA":
				if sets.Load() != 0 {
					t.Error("network fetched keys before discovery succeeded")
				}
			}
		})
	}
}
