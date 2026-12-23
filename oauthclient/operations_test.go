package oauthclient

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	callback    = "https://app.example/cb?region=pe"
	targetA     = "https://resource.example/a"
	targetB     = "https://resource.example/b"
	clientID    = "fixture:id+%&"
	wireSecret  = "synthetic: +%/&="
	oldRT       = "fixture-previous-rt"
	nextRT      = "fixture-successor-rt"
	okAT        = `{"access_token":"synthetic.opaque+token==","token_type":"Bearer"}`
	providerBad = `{"error":"invalid_grant","error_description":"fixture-canary-error","error_uri":"https://fixture.example/private-canary"}`
)

type fixtureSpec struct {
	public, oidc, noRevoke, noTrust bool
	clientSecret                    string
	timeout                         time.Duration
	opts                            OperationOptions
	host                            func(string) string
}
type fixture struct {
	o                           *Operations
	cfg                         Config
	seen, resolved, connections atomic.Int32
}

func setupOperation(t *testing.T, s fixtureSpec, handler http.HandlerFunc) *fixture {
	t.Helper()
	f := new(fixture)
	if s.clientSecret == "" {
		s.clientSecret = wireSecret
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.seen.Add(1)
		if r.Method != "POST" || r.ProtoMajor != 1 || !r.Close || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
			r.Header.Get("Cookie") != "" || r.URL.RawQuery != "" || r.Header.Get("Idempotency-Key") != "" {
			t.Error("unexpected wire request")
		}
		if err := r.ParseForm(); err != nil {
			t.Error("form not parseable")
			w.WriteHeader(400)
			return
		}
		if s.public {
			if r.Header.Get("Authorization") != "" || r.PostForm.Get("client_id") != clientID {
				t.Error("unexpected public authentication")
			}
		} else {
			a, b, ok := r.BasicAuth()
			if !ok || a != url.QueryEscape(clientID) || b != url.QueryEscape(s.clientSecret) || r.PostForm.Has("client_id") || r.PostForm.Has("client_secret") {
				t.Error("unexpected Basic encoding or duplication")
			}
		}
		w.Header().Set("Content-Type", "application/json")
		handler(w, r)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			f.connections.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	endpoint := server.URL
	if s.host != nil {
		endpoint = s.host(endpoint)
	}
	p := ProfileSpec{ID: "fixture", Protocol: OAuth2, AllowedOrigins: []string{endpoint}, TokenURL: endpoint + "/token",
		AuthorizationURL: endpoint + "/auth", Grants: []Grant{ClientCredentials, AuthorizationCode, RefreshToken}, ClientAuthentication: []AuthMethod{ClientSecretBasic, PublicClient},
		Scopes: []string{"read", "write"}, Resources: []string{targetA, targetB}, PKCES256: true}
	if !s.noRevoke {
		p.RevocationURL = endpoint + "/revoke"
	}
	if s.oidc {
		p.Protocol = OIDC
		p.Issuer = endpoint
		p.Scopes = append(p.Scopes, "openid")
	}
	profile, err := NewProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	a := ClientAuth{Method: PublicClient}
	if !s.public {
		a.Method = ClientSecretBasic
		a.Credential, _ = NewCredentialRef("fixture-ref")
	}
	if s.timeout == 0 {
		s.timeout = 2 * time.Second
	}
	f.cfg, err = NewConfig(profile, ClientIdentity{ID: clientID, RedirectURIs: []string{callback, "https://app.example/other"}}, a, s.timeout)
	if err != nil {
		t.Fatal(err)
	}
	if !s.noTrust {
		s.opts.RootCAFile = filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(s.opts.RootCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.o, err = NewOperations(f.cfg, func(_ context.Context, r CredentialRef) (Secret, error) {
		f.resolved.Add(1)
		if r.ReferenceID() != "fixture-ref" {
			return Secret{}, errors.New("fixture incorrect reference")
		}
		return NewSecret(s.clientSecret), nil
	}, s.opts)
	if s.oidc {
		checkFailure(t, err, UnsupportedCapability, NotDispatched)
	} else if err != nil {
		t.Fatal(err)
	}
	return f
}
func response(status int, payload string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, payload)
	}
}
func lostResponse(w http.ResponseWriter, _ *http.Request) {
	c, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = c.Close()
	}
}
func truncatedResponse(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Length", "120")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"access_token":"canary-partial"`)
	w.(http.Flusher).Flush()
}
func stalled(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()
	<-r.Context().Done()
	// Do not race EOF against the caller observing the timeout.
	time.Sleep(30 * time.Millisecond)
}
func cc() AcquisitionRequest {
	return AcquisitionRequest{Grant: ClientCredentials, Scopes: []string{"read"}}
}
func operationalCodeRequest(t *testing.T, c Config, scopes []string, resource string) AcquisitionRequest {
	t.Helper()
	v := strings.Repeat("a", 43)
	h := sha256.Sum256([]byte(v))
	a, err := c.BindAuthorizationS256(callback, scopes, resource, base64.RawURLEncoding.EncodeToString(h[:]))
	if err != nil {
		t.Fatal(err)
	}
	return AcquisitionRequest{Grant: AuthorizationCode, Code: NewSecret("fixture+auth:code"), PKCEVerifier: NewSecret(v), RedirectURI: callback, Scopes: scopes, Resource: resource, Authorization: a}
}
func refreshRequest(t *testing.T, c Config, scopes []string, resource string) RefreshRequest {
	t.Helper()
	a := operationalCodeRequest(t, c, scopes, resource)
	resp, err := c.AcquisitionResponseContext(a)
	if err != nil {
		t.Fatal(err)
	}
	g, err := c.ValidateResponse(resp, TokenResponse{AccessToken: NewSecret("fixture-initial-at"), RefreshToken: NewSecret(oldRT), Type: Bearer, ProviderID: c.profile.ID(), ClientID: c.identity.ID})
	if err != nil {
		t.Fatal(err)
	}
	return RefreshRequest{RefreshToken: NewSecret(oldRT), OriginalGrant: g}
}
func checkFailure(t *testing.T, err error, kind ErrorKind, out Outcome) {
	t.Helper()
	var f Failure
	if !errors.As(err, &f) || (kind != 0 && f.Kind() != kind) || f.Outcome() != out {
		t.Fatalf("failure kind/outcome mismatch: %v, outcome=%d", err, f.Outcome())
	}
}
func checkEmpty(t *testing.T, v TokenResponse) {
	t.Helper()
	if !reflect.DeepEqual(v, TokenResponse{}) {
		t.Fatal("partial token result")
	}
}
func counts(t *testing.T, f *fixture, posts, resolves int32) {
	t.Helper()
	if f.seen.Load() != posts || f.resolved.Load() != resolves {
		t.Fatalf("posts=%d want %d; resolutions=%d want %d", f.seen.Load(), posts, f.resolved.Load(), resolves)
	}
	t.Logf("POSTs received=%d credential lookups=%d TLS connections=%d", f.seen.Load(), f.resolved.Load(), f.connections.Load())
}
func secretFree(t *testing.T, v any, canaries ...string) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	slog.New(slog.NewJSONHandler(&out, nil)).Info("fixture", "result", v)
	joined := fmt.Sprintf("%v %+v %#v %s %s", v, v, v, b, out.String())
	for _, c := range canaries {
		if strings.Contains(joined, c) {
			t.Error("secret or remote details exposed")
		}
	}
}

func TestAssessmentClientCredentials(t *testing.T) {
	tests := []struct {
		id     string
		body   string
		status int
		kind   ErrorKind
		scope  string
	}{
		{"CC-001", okAT, 200, 0, "read"},
		{"CC-002", strings.TrimSuffix(okAT, "}") + `,"scope":"read"}`, 200, 0, "read"},
		{"CC-003", okAT, 200, 0, "read"},
		{"CC-004", okAT, 200, InvalidProviderResponse, ""},
		{"CC-005", strings.TrimSuffix(okAT, "}") + `,"scope":"read write"}`, 200, InvalidProviderResponse, ""},
		{"CC-006", okAT, 200, 0, "read"},
		{"CC-007", `{"error":"invalid_client"}`, 401, InvalidCredentials, ""},
		{"CC-010", `{"access_token":"fixture","token_type":"DPoP"}`, 200, InvalidProviderResponse, ""},
		{"CC-011", `{"token_type":"Bearer"}`, 200, InvalidProviderResponse, ""},
		{"CC-014", okAT + `{}`, 200, InvalidProviderResponse, ""},
		{"CC-015", `{"error":"unsupported_grant_type"}`, 400, InvalidGrant, ""},
		{"CC-019", `{"error":"invalid_grant","error_description":"fixture-canary-error","error_uri":"https://fixture.example/private-canary"}`, 400, InvalidGrant, ""},
		{"CC-020", okAT, 200, 0, "read"},
	}
	for _, a := range tests {
		t.Run(a.id, func(t *testing.T) {
			f := setupOperation(t, fixtureSpec{}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/token" || r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Has("refresh_token") || r.PostForm.Has("code") || r.PostForm.Get("resource") != targetA {
					t.Error("wrong acquisition request")
				}
				if a.id == "CC-006" {
					id, secret, ok := r.BasicAuth()
					if !ok || id != "fixture%3Aid%2B%25%26" || secret != "synthetic%3A+%2B%25%2F%26%3D" {
						t.Error("reserved characters not encoded exactly once")
					}
				}
				expected := "read"
				if a.id == "CC-004" {
					expected = ""
				}
				if r.PostForm.Get("scope") != expected {
					t.Error("wrong scope parameter")
				}
				response(a.status, a.body)(w, r)
			})
			q := cc()
			q.Resource = targetA
			if a.id == "CC-004" {
				q.Scopes = nil
			}
			got, err := f.o.Acquire(context.Background(), q)
			counts(t, f, 1, 1)
			if a.kind != 0 {
				out := AmbiguousOutcome
				if a.status >= 400 {
					out = ProviderRejected
				}
				checkFailure(t, err, a.kind, out)
				checkEmpty(t, got)
				secretFree(t, err, wireSecret, "fixture-canary-error", "private-canary")
				return
			}
			if err != nil || got.AccessToken.Reveal() != "synthetic.opaque+token==" || !got.RefreshToken.Empty() || got.ProviderID != "fixture" || got.ClientID != clientID || !got.ExpiresAt.IsZero() {
				t.Fatalf("invalid normalized result: %v", err)
			}
			ctx, _ := f.cfg.AcquisitionResponseContext(q)
			g, err := f.cfg.ValidateResponse(ctx, got)
			if err != nil || !reflect.DeepEqual(g.Effective(), []string{a.scope}) {
				t.Fatal("scope mismatch")
			}
		})
	}
	t.Run("CC-008", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{public: true}, response(200, okAT))
		got, err := f.o.Acquire(context.Background(), cc())
		checkFailure(t, err, UnsupportedCapability, NotDispatched)
		checkEmpty(t, got)
		counts(t, f, 0, 0)
		_, err = NewConfig(f.cfg.profile, f.cfg.identity, ClientAuth{Method: 255}, time.Second)
		checkFailure(t, err, InvalidConfiguration, NotDispatched)
	})
	t.Run("CC-009", func(t *testing.T) {
		_, err := NewProfile(ProfileSpec{ID: "fixture", Protocol: OAuth2, AllowedOrigins: []string{"https://fixture.example"}, TokenURL: "http://fixture.example/token", Grants: []Grant{ClientCredentials}, ClientAuthentication: []AuthMethod{ClientSecretBasic}})
		checkFailure(t, err, InvalidConfiguration, NotDispatched)
		f := setupOperation(t, fixtureSpec{}, response(200, okAT))
		u := f.cfg.profile
		u.endpoints[TokenEndpoint] = ""
		bad := *f.o
		bad.cfg.profile = u
		got, err := bad.Acquire(context.Background(), cc())
		checkFailure(t, err, UnsupportedCapability, NotDispatched)
		checkEmpty(t, got)
		counts(t, f, 0, 0)
	})
	t.Run("CC-012", func(t *testing.T) {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprint(late), func(t *testing.T) {
				start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
				var seconds atomic.Int64
				f := setupOperation(t, fixtureSpec{}, func(w http.ResponseWriter, r *http.Request) {
					delay := int64(1)
					if late {
						delay = 2
					}
					seconds.Store(delay)
					response(200, strings.TrimSuffix(okAT, "}")+`,"expires_in":2}`)(w, r)
				})
				f.o.now = func() time.Time { return start.Add(time.Duration(seconds.Load()) * time.Second) }
				got, err := f.o.Acquire(context.Background(), cc())
				counts(t, f, 1, 1)
				if late {
					checkFailure(t, err, InvalidProviderResponse, AmbiguousOutcome)
					checkEmpty(t, got)
					return
				}
				if err != nil || !got.ExpiresAt.Equal(start.Add(2*time.Second)) {
					t.Fatal("TTL must use reference before dispatch")
				}
			})
		}
	})
	t.Run("CC-013", func(t *testing.T) {
		for _, lex := range []string{"0", "-1", "1.5", "1e2", "null", `"1"`, "18446744073709551616", "604801"} {
			t.Run(lex, func(t *testing.T) {
				f := setupOperation(t, fixtureSpec{}, response(200, strings.TrimSuffix(okAT, "}")+`,"expires_in":`+lex+`}`))
				got, err := f.o.Acquire(context.Background(), cc())
				checkFailure(t, err, InvalidProviderResponse, AmbiguousOutcome)
				checkEmpty(t, got)
				counts(t, f, 1, 1)
			})
		}
	})
	t.Run("CC-016", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{timeout: 150 * time.Millisecond}, stalled)
		got, err := f.o.Acquire(context.Background(), cc())
		checkFailure(t, err, Timeout, AmbiguousOutcome)
		checkEmpty(t, got)
		counts(t, f, 1, 1)
	})
	t.Run("CC-017", func(t *testing.T) {
		for _, sent := range []bool{false, true} {
			t.Run(fmt.Sprint(sent), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				f := setupOperation(t, fixtureSpec{}, func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					cancel()
				})
				if !sent {
					cancel()
				}
				got, err := f.o.Acquire(ctx, cc())
				out := NotDispatched
				n := int32(0)
				if sent {
					out = AmbiguousOutcome
					n = 1
				}
				checkFailure(t, err, Canceled, out)
				checkEmpty(t, got)
				counts(t, f, n, n)
			})
		}
	})
	t.Run("CC-018", func(t *testing.T) {
		for _, cap := range []int64{256, maxResponseBytes} {
			for _, extra := range []int64{-1, 0, 1} {
				t.Run(fmt.Sprintf("%d/%d", cap, extra), func(t *testing.T) {
					text := okAT + strings.Repeat(" ", int(cap+extra)-len(okAT))
					f := setupOperation(t, fixtureSpec{opts: OperationOptions{MaxResponseBytes: cap}}, func(w http.ResponseWriter, r *http.Request) {
						w.WriteHeader(200)
						w.(http.Flusher).Flush()
						for len(text) > 0 {
							n := min(997, len(text))
							if _, err := io.WriteString(w, text[:n]); err != nil {
								return
							}
							text = text[n:]
						}
					})
					v, err := f.o.Acquire(context.Background(), cc())
					if extra > 0 {
						checkFailure(t, err, InvalidProviderResponse, AmbiguousOutcome)
						checkEmpty(t, v)
					} else if err != nil {
						t.Fatal(err)
					}
					counts(t, f, 1, 1)
				})
			}
		}
	})
	t.Run("CC-021", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{}, func(w http.ResponseWriter, r *http.Request) {
			if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Has("refresh_token") {
				t.Error("not fresh CC")
			}
			response(200, okAT)(w, r)
		})
		for range 2 {
			if _, err := f.o.Acquire(context.Background(), cc()); err != nil {
				t.Fatal(err)
			}
		}
		counts(t, f, 2, 2)
	})
	t.Run("UnexpectedTokens", func(t *testing.T) {
		for _, key := range []string{"refresh_token", "id_token"} {
			t.Run(key, func(t *testing.T) {
				f := setupOperation(t, fixtureSpec{}, response(200, strings.TrimSuffix(okAT, "}")+`,"`+key+`":"synthetic-extra"}`))
				v, err := f.o.Acquire(context.Background(), cc())
				checkFailure(t, err, InvalidProviderResponse, AmbiguousOutcome)
				checkEmpty(t, v)
				counts(t, f, 1, 1)
			})
		}
	})
}

func TestAssessmentAuthorizationCode(t *testing.T) {
	for i := 1; i <= 16; i++ {
		t.Run(fmt.Sprintf("CODE-%03d", i), func(t *testing.T) {
			var consumption atomic.Int32
			f := setupOperation(t, fixtureSpec{public: i == 16}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/token" || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("code") != "fixture+auth:code" ||
					r.PostForm.Get("code_verifier") != strings.Repeat("a", 43) || r.PostForm.Get("redirect_uri") != callback || r.PostForm.Has("scope") || r.PostForm.Get("resource") != targetA || r.PostForm.Has("code_challenge_method") {
					t.Error("wrong authorization-code form")
				}
				switch i {
				case 7:
					if consumption.Add(1) == 1 {
						response(200, okAT)(w, r)
					} else {
						response(400, providerBad)(w, r)
					}
				case 6, 14, 15:
					response(400, `{"error":"invalid_grant","error_description":"fixture+auth:code `+strings.Repeat("a", 43)+`"}`)(w, r)
				case 8:
					response(401, `{"error":"invalid_client"}`)(w, r)
				case 9:
					response(200, strings.TrimSuffix(okAT, "}")+`,"refresh_token":"fixture-previous-rt"}`)(w, r)
				case 11:
					response(200, strings.TrimSuffix(okAT, "}")+`,"id_token":"unverified"}`)(w, r)
				case 12, 13:
					lostResponse(w, r)
				default:
					response(200, okAT)(w, r)
				}
			})
			q := operationalCodeRequest(t, f.cfg, []string{"read"}, targetA)
			switch i {
			case 3:
				q.PKCEVerifier = Secret{}
			case 4:
				q.PKCEVerifier = NewSecret("bad")
			case 5:
				q.RedirectURI = "https://app.example/other"
			}
			if i == 7 {
				v, e := f.o.Acquire(context.Background(), q)
				if e != nil || v.AccessToken.Empty() {
					t.Fatal("fixture did not consume code on first exchange")
				}
			}
			v, e := f.o.Acquire(context.Background(), q)
			switch i {
			case 3, 4:
				checkFailure(t, e, InvalidGrant, NotDispatched)
				checkEmpty(t, v)
				counts(t, f, 0, 0)
			case 5:
				checkFailure(t, e, TrustPolicyViolation, NotDispatched)
				checkEmpty(t, v)
				counts(t, f, 0, 0)
			case 6, 7, 14, 15:
				checkFailure(t, e, InvalidGrant, ProviderRejected)
				checkEmpty(t, v)
				n := int32(1)
				if i == 7 {
					n = 2
				}
				counts(t, f, n, n)
				secretFree(t, e, "fixture+auth:code", strings.Repeat("a", 43))
			case 8:
				checkFailure(t, e, InvalidCredentials, ProviderRejected)
				checkEmpty(t, v)
				counts(t, f, 1, 1)
			case 11:
				checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
				checkEmpty(t, v)
				counts(t, f, 1, 1)
			case 12, 13:
				checkFailure(t, e, ProviderUnavailable, AmbiguousOutcome)
				checkEmpty(t, v)
				counts(t, f, 1, 1)
			default:
				if e != nil || v.AccessToken.Empty() || (i == 9) != (v.RefreshToken.Reveal() == oldRT) || !v.IDToken.Empty() {
					t.Fatalf("wrong code result: %v", e)
				}
				if i == 16 {
					counts(t, f, 1, 0)
				} else {
					counts(t, f, 1, 1)
				}
			}
		})
	}
	t.Run("ChallengeMismatch", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{}, response(200, okAT))
		q := operationalCodeRequest(t, f.cfg, []string{"read"}, "")
		q.PKCEVerifier = NewSecret(strings.Repeat("b", 43))
		r, e := f.o.Acquire(context.Background(), q)
		checkFailure(t, e, TrustPolicyViolation, NotDispatched)
		checkEmpty(t, r)
		counts(t, f, 0, 0)
	})
	t.Run("OIDCGate", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{oidc: true}, response(200, okAT))
		if f.o != nil {
			t.Fatal("OIDC available")
		}
		counts(t, f, 0, 0)
	})
}

func TestAssessmentRefresh(t *testing.T) {
	for i := 1; i <= 30; i++ {
		t.Run(fmt.Sprintf("REF-%03d", i), func(t *testing.T) {
			variants := []string{""}
			switch i {
			case 8:
				variants = []string{`""`, "null", "42"}
			case 17:
				variants = []string{"lost", "truncated"}
			case 18:
				variants = []string{"before", "after"}
			case 23:
				variants = []string{"lost", "timeout", "429"}
			case 26:
				variants = []string{"limit", "deadline", "tls"}
			}
			for _, variant := range variants {
				t.Run(variant, func(t *testing.T) {
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					spec := fixtureSpec{}
					if i == 16 || variant == "timeout" || variant == "deadline" {
						spec.timeout = 150 * time.Millisecond
					}
					if variant == "tls" {
						spec.noTrust = true
					}
					if variant == "limit" {
						spec.opts.MaxResponseBytes = 16
					}
					requestToken := oldRT
					switch i {
					case 2:
						requestToken = "fixture-rt-unrecognized"
					case 3:
						requestToken = "fixture-rt-expired"
					case 4:
						requestToken = "fixture-rt-revoked"
					}
					f := setupOperation(t, spec, func(w http.ResponseWriter, r *http.Request) {
						wantScope := ""
						if i == 10 || i == 30 {
							wantScope = "read"
						}
						if r.URL.Path != "/token" || r.PostForm.Get("grant_type") != "refresh_token" || r.PostForm.Get("refresh_token") != requestToken ||
							r.PostForm.Get("resource") != targetA || r.PostForm.Get("scope") != wantScope || r.PostForm.Has("code") {
							t.Error("wrong refresh form")
						}
						switch {
						case i == 2 || i == 3 || i == 4 || i == 13 || i == 28:
							response(400, providerBad)(w, r)
						case i == 6 || i == 30:
							response(200, strings.TrimSuffix(okAT, "}")+`,"refresh_token":"fixture-successor-rt"}`)(w, r)
						case i == 8:
							response(200, strings.TrimSuffix(okAT, "}")+`,"refresh_token":`+variant+`}`)(w, r)
						case i == 12:
							response(401, `{"error":"invalid_client"}`)(w, r)
						case i == 14 || variant == "429":
							response(429, `{"error":"invalid_grant"}`)(w, r)
						case i == 15:
							response(503, providerBad)(w, r)
						case i == 16 || variant == "timeout" || variant == "deadline":
							stalled(w, r)
						case variant == "lost":
							lostResponse(w, r)
						case variant == "truncated":
							truncatedResponse(w, r)
						case i == 18:
							w.WriteHeader(200)
							w.(http.Flusher).Flush()
							cancel()
						case i == 19 || i == 27:
							response(200, `{"access_token":`)(w, r)
						case i == 20:
							response(200, `{"token_type":"Bearer"}`)(w, r)
						case i == 21:
							response(200, `{"access_token":"valid","token_type":"unknown"}`)(w, r)
						case i == 22:
							response(200, strings.TrimSuffix(okAT, "}")+`,"expires_in":604801}`)(w, r)
						default:
							response(200, okAT)(w, r)
						}
					})
					original := []string{"read", "write"}
					if i == 11 {
						original = []string{"read"}
					}
					q := refreshRequest(t, f.cfg, original, targetA)
					q.RefreshToken = NewSecret(requestToken)
					if i == 10 || i == 30 {
						q.Scopes = []string{"read"}
					}
					if i == 11 {
						q.Scopes = []string{"write"}
					}
					if variant == "before" {
						cancel()
					}
					v, e := f.o.Refresh(ctx, q)
					kind := ErrorKind(0)
					outcome := AmbiguousOutcome
					sent, resolved := int32(1), int32(1)
					switch i {
					case 2, 3, 4, 13, 28:
						kind = InvalidGrant
						outcome = ProviderRejected
					case 8, 19, 20, 21, 22, 27:
						kind = InvalidProviderResponse
					case 11:
						kind = TrustPolicyViolation
						outcome = NotDispatched
						sent, resolved = 0, 0
					case 12:
						kind = InvalidCredentials
						outcome = ProviderRejected
					case 14, 15, 17, 23:
						kind = ProviderUnavailable
						if variant == "timeout" {
							kind = Timeout
						}
					case 16:
						kind = Timeout
					case 18:
						kind = Canceled
						if variant == "before" {
							outcome = NotDispatched
							sent, resolved = 0, 0
						}
					case 26:
						switch variant {
						case "limit":
							kind = InvalidProviderResponse
						case "deadline":
							kind = Timeout
						case "tls":
							kind = ProviderUnavailable
							sent = 0
						}
					}
					counts(t, f, sent, resolved)
					if kind != 0 {
						checkFailure(t, e, kind, outcome)
						checkEmpty(t, v)
						secretFree(t, e, oldRT, nextRT, wireSecret, "fixture-canary-error", "private-canary")
						return
					}
					if e != nil || v.AccessToken.Reveal() != "synthetic.opaque+token==" || !v.IDToken.Empty() {
						t.Fatalf("invalid refresh: %v", e)
					}
					if i == 6 || i == 30 {
						if v.RefreshToken.Reveal() != nextRT {
							t.Fatal("missing successor")
						}
					} else if !v.RefreshToken.Empty() {
						t.Fatal("omission is not a replacement")
					}
					sub, e := f.cfg.RefreshResponseContext(q)
					if e != nil {
						t.Fatal(e)
					}
					g, e := f.cfg.ValidateResponse(sub, v)
					if e != nil {
						t.Fatal(e)
					}
					want := original
					if i == 10 || i == 30 {
						want = []string{"read"}
					}
					if !reflect.DeepEqual(g.Effective(), want) || !reflect.DeepEqual(g.refreshCeiling, original) || g.resource != targetA {
						t.Fatal("scope/resource provenance lost")
					}
					if i == 24 || i == 25 {
						secretFree(t, v, oldRT, nextRT, v.AccessToken.Reveal(), wireSecret)
					}
				})
			}
		})
	}
	t.Run("ContextAndResource", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{}, response(200, okAT))
		q := refreshRequest(t, f.cfg, []string{"read"}, targetA)
		q.Resource = targetB
		v, e := f.o.Refresh(context.Background(), q)
		checkFailure(t, e, TrustPolicyViolation, NotDispatched)
		checkEmpty(t, v)
		q.Resource = ""
		q.OriginalGrant.binding = new(clientBinding)
		v, e = f.o.Refresh(context.Background(), q)
		checkFailure(t, e, TrustPolicyViolation, NotDispatched)
		checkEmpty(t, v)
		counts(t, f, 0, 0)
	})
	t.Run("PublicRefreshDeferred", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{public: true}, response(200, okAT))
		q := refreshRequest(t, f.cfg, []string{"read"}, targetA)
		v, e := f.o.Refresh(context.Background(), q)
		checkFailure(t, e, UnsupportedCapability, NotDispatched)
		checkEmpty(t, v)
		counts(t, f, 0, 0)
	})
}

func TestAssessmentRevocation(t *testing.T) {
	for i := 1; i <= 15; i++ {
		t.Run(fmt.Sprintf("REV-%03d", i), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			revokeReturned := make(chan struct{})
			spec := fixtureSpec{noRevoke: i == 7, public: i == 4}
			if i == 11 {
				spec.timeout = 150 * time.Millisecond
			}
			token := NewSecret("synthetic-revoke-token")
			hint := HintRefresh
			if i == 2 || i == 15 {
				hint = HintAccess
			}
			if i == 4 {
				hint = HintUnspecified
			}
			if i == 5 {
				hint = "unknown"
			}
			f := setupOperation(t, spec, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/revoke" || r.PostForm.Get("token") != token.Reveal() || r.PostForm.Get("token_type_hint") != string(hint) ||
					(hint == HintUnspecified && r.PostForm.Has("token_type_hint")) || r.PostForm.Has("grant_type") {
					t.Error("wrong revocation form")
				}
				switch i {
				case 6:
					response(401, `{"error":"invalid_client"}`)(w, r)
				case 8:
					response(404, "missing")(w, r)
				case 10:
					response(503, providerBad)(w, r)
				case 11:
					stalled(w, r)
				case 12:
					w.Header().Set("Content-Length", "32")
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					cancel()
					// Keep the incomplete body open until the caller observes
					// cancellation; returning sooner races a server EOF.
					<-revokeReturned
				case 13:
					lostResponse(w, r)
				case 14:
					response(400, `{"error":"invalid_request","error_description":"synthetic-revoke-token"}`)(w, r)
				case 15:
					response(200, "not evidence of downstream propagation")(w, r)
				default:
					response(200, "")(w, r)
				}
			})
			e := f.o.Revoke(ctx, RevocationRequest{Token: token, Hint: hint})
			close(revokeReturned)
			switch i {
			case 5:
				checkFailure(t, e, InvalidGrant, NotDispatched)
				counts(t, f, 0, 0)
			case 6:
				checkFailure(t, e, InvalidCredentials, ProviderRejected)
				counts(t, f, 1, 1)
			case 7:
				checkFailure(t, e, UnsupportedCapability, NotDispatched)
				counts(t, f, 0, 0)
			case 8:
				checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
				counts(t, f, 1, 1)
			case 10, 13:
				checkFailure(t, e, ProviderUnavailable, AmbiguousOutcome)
				counts(t, f, 1, 1)
			case 11:
				checkFailure(t, e, Timeout, AmbiguousOutcome)
				counts(t, f, 1, 1)
			case 12:
				checkFailure(t, e, Canceled, AmbiguousOutcome)
				counts(t, f, 1, 1)
			case 14:
				checkFailure(t, e, InvalidGrant, ProviderRejected)
				secretFree(t, e, token.Reveal(), wireSecret)
				counts(t, f, 1, 1)
			default:
				if e != nil {
					t.Fatal(e)
				}
				if spec.public {
					counts(t, f, 1, 0)
				} else {
					counts(t, f, 1, 1)
				}
			}
		})
	}
}

func TestAssessmentSecurity(t *testing.T) {
	t.Run("SEC-001", func(t *testing.T) {
		var followed atomic.Int32
		other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { followed.Add(1) }))
		defer other.Close()
		f := setupOperation(t, fixtureSpec{}, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		})
		r, e := f.o.Acquire(context.Background(), cc())
		checkFailure(t, e, TrustPolicyViolation, AmbiguousOutcome)
		checkEmpty(t, r)
		counts(t, f, 1, 1)
		if followed.Load() != 0 {
			t.Fatal("redirect dispatched")
		}
	})
	t.Run("SEC-002", func(t *testing.T) {
		for _, s := range []fixtureSpec{{noTrust: true}, {host: func(ep string) string { return strings.Replace(ep, "127.0.0.1", "localhost", 1) }}} {
			f := setupOperation(t, s, response(200, okAT))
			// The standard fixture's certificate is not for localhost.
			v, e := f.o.Acquire(context.Background(), cc())
			checkFailure(t, e, ProviderUnavailable, AmbiguousOutcome)
			checkEmpty(t, v)
			counts(t, f, 0, 1)
		}
	})
	t.Run("SEC-003", func(t *testing.T) {
		var intercepted atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { intercepted.Add(1) }))
		defer s.Close()
		t.Setenv("HTTPS_PROXY", s.URL)
		f := setupOperation(t, fixtureSpec{}, response(200, okAT))
		tr := f.o.wire.client.Transport.(*http.Transport)
		if tr.Proxy != nil || f.o.wire.client.Jar != nil || !tr.DisableKeepAlives || tr.ForceAttemptHTTP2 || tr.Protocols.HTTP2() {
			t.Fatal("unexpected transport capability")
		}
		q := cc()
		q.Resource = targetB
		if _, e := f.o.Acquire(context.Background(), q); e != nil {
			t.Fatal(e)
		}
		q.Resource = "https://untrusted.example/"
		v, e := f.o.Acquire(context.Background(), q)
		checkFailure(t, e, TrustPolicyViolation, NotDispatched)
		checkEmpty(t, v)
		counts(t, f, 1, 1)
		if intercepted.Load() != 0 {
			t.Fatal("proxy used")
		}
	})
	t.Run("SEC-004", func(t *testing.T) {
		for _, suffix := range []string{`,"access\u005ftoken":"dup"}`, `,"scope":"read","scope":"read"}`, `,"refresh_token":null}`, `,"weird":{"nested":[1,null]},"weird":3}`} {
			f := setupOperation(t, fixtureSpec{}, response(200, strings.TrimSuffix(okAT, "}")+suffix))
			v, e := f.o.Acquire(context.Background(), cc())
			if strings.Contains(suffix, "weird") {
				if e != nil {
					t.Fatal(e)
				}
			} else {
				checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
				checkEmpty(t, v)
			}
			counts(t, f, 1, 1)
		}
	})
	t.Run("SEC-005", func(t *testing.T) {
		for _, contentType := range []string{"text/plain", "application/json; charset=iso-8859-1", "application/json; charset=UTF-8"} {
			f := setupOperation(t, fixtureSpec{}, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", contentType)
				response(200, okAT)(w, r)
			})
			v, e := f.o.Acquire(context.Background(), cc())
			if contentType == "application/json; charset=UTF-8" {
				if e != nil {
					t.Fatal(e)
				}
			} else {
				checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
				checkEmpty(t, v)
			}
		}
	})
	t.Run("SEC-006", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{}, response(400, providerBad))
		q := operationalCodeRequest(t, f.cfg, []string{"read"}, "")
		o := *f.o
		o.resolve = func(context.Context, CredentialRef) (Secret, error) {
			return Secret{}, fmt.Errorf("private %s", wireSecret)
		}
		v, e := o.Acquire(context.Background(), q)
		checkFailure(t, e, InvalidCredentials, NotDispatched)
		checkEmpty(t, v)
		counts(t, f, 0, 0)
		secretFree(t, e, wireSecret, "private", "fixture+auth:code")
		v, e = f.o.Acquire(context.Background(), q)
		checkFailure(t, e, InvalidGrant, ProviderRejected)
		checkEmpty(t, v)
		counts(t, f, 1, 1)
		secretFree(t, e, wireSecret, "fixture-canary-error", "private-canary")
	})
	t.Run("SEC-007", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{}, truncatedResponse)
		q := refreshRequest(t, f.cfg, []string{"read"}, targetA)
		v, e := f.o.Refresh(context.Background(), q)
		checkFailure(t, e, 0, AmbiguousOutcome)
		checkEmpty(t, v)
		counts(t, f, 1, 1)
		if f.connections.Load() != 1 {
			t.Fatal("transport replay")
		}
	})
	t.Run("SEC-008", func(t *testing.T) {
		for _, s := range []struct {
			ttl    time.Duration
			server int
			fail   bool
		}{{0, 604800, false}, {time.Second, 1, false}, {time.Second, 2, true}} {
			f := setupOperation(t, fixtureSpec{opts: OperationOptions{MaxAccessTokenTTL: s.ttl}}, response(200, fmt.Sprintf(`{"access_token":"valid","token_type":"Bearer","expires_in":%d}`, s.server)))
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			f.o.now = func() time.Time { return now }
			v, e := f.o.Acquire(context.Background(), cc())
			if s.fail {
				checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
				checkEmpty(t, v)
			} else if e != nil || !v.ExpiresAt.Equal(now.Add(time.Duration(s.server)*time.Second)) {
				t.Fatal("unexpected expiry")
			}
			for _, opts := range []OperationOptions{{MaxAccessTokenTTL: maxAccessTTL + 1}, {MaxResponseBytes: maxResponseBytes + 1}, {MaxResponseBytes: -1}} {
				_, e := NewOperations(f.cfg, f.o.resolve, opts)
				checkFailure(t, e, InvalidConfiguration, NotDispatched)
			}
		}
	})
	t.Run("SEC-009", func(t *testing.T) {
		fs := make([]*fixture, 2)
		for j := range fs {
			fs[j] = setupOperation(t, fixtureSpec{clientSecret: fmt.Sprintf("synthetic-per-client-%d: +%%", j)}, func(w http.ResponseWriter, r *http.Request) {
				want := fmt.Sprintf("fixture-token-%d", j)
				scope := []string{"read", "write"}[j]
				if r.PostForm.Get("refresh_token") != want || r.PostForm.Get("scope") != scope {
					t.Error("request crossed contexts")
				}
				response(200, fmt.Sprintf(`{"access_token":"fixture-at-%d","token_type":"Bearer","scope":"%s"}`, j, scope))(w, r)
			})
		}
		var wg sync.WaitGroup
		for j, f := range fs {
			q := refreshRequest(t, f.cfg, []string{"read", "write"}, targetA)
			q.Scopes = []string{[]string{"read", "write"}[j]}
			q.RefreshToken = NewSecret(fmt.Sprintf("fixture-token-%d", j))
			for range 12 {
				wg.Go(func() {
					v, e := f.o.Refresh(context.Background(), q)
					if e != nil || v.AccessToken.Reveal() != fmt.Sprintf("fixture-at-%d", j) || !reflect.DeepEqual(v.Scopes.Values, q.Scopes) {
						t.Error("response crossed contexts")
					}
				})
			}
		}
		wg.Wait()
		for _, f := range fs {
			counts(t, f, 12, 12)
			if f.connections.Load() != 12 {
				t.Fatal("connection reuse or replay")
			}
		}
	})
	t.Run("SEC-010", func(t *testing.T) { TestR1OutcomeMatrix(t); TestR1CancellationAfterDispatch(t) })
	t.Run("SEC-011", func(t *testing.T) {
		for _, scope := range []string{"read write", "read read", "", "outside"} {
			f := setupOperation(t, fixtureSpec{}, response(200, strings.TrimSuffix(okAT, "}")+`,"scope":"`+scope+`"}`))
			q := refreshRequest(t, f.cfg, []string{"read", "write"}, targetA)
			q.Scopes = []string{"read"}
			v, e := f.o.Refresh(context.Background(), q)
			checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
			checkEmpty(t, v)
			counts(t, f, 1, 1)
		}
	})
	t.Run("SEC-012", func(t *testing.T) {
		for _, wire := range []string{string([]byte{0xff}), "[]", okAT + "false", strings.TrimSuffix(okAT, "}") + `,"error":"invalid_grant"}`, strings.Repeat(" ", 80) + okAT} {
			f := setupOperation(t, fixtureSpec{opts: OperationOptions{MaxResponseBytes: 128}}, response(200, wire))
			v, e := f.o.Acquire(context.Background(), cc())
			checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
			checkEmpty(t, v)
			counts(t, f, 1, 1)
		}
	})
}

func FuzzOperationResponse(f *testing.F) {
	f.Add([]byte(okAT))
	f.Add([]byte(providerBad))
	f.Add([]byte(`{"access_token":"f","token_type":"bearer","expires_in":604800}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxResponseBytes {
			t.Skip()
		}
		start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		v, e := parseToken(b, start, maxAccessTTL)
		if e != nil {
			checkEmpty(t, v)
			checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
			return
		}
		if !bearerValue(v.AccessToken.Reveal()) || v.Type != Bearer || !v.IDToken.Empty() || (!v.ExpiresAt.IsZero() && (!v.ExpiresAt.After(start) || v.ExpiresAt.After(start.Add(maxAccessTTL)))) {
			t.Fatal("invalid decoder success")
		}
	})
}

func TestOperationBudgetAfterDecompression(t *testing.T) {
	f := setupOperation(t, fixtureSpec{opts: OperationOptions{MaxResponseBytes: 256}}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		_, _ = io.WriteString(z, okAT+strings.Repeat(" ", 512))
		_ = z.Close()
	})
	v, e := f.o.Acquire(context.Background(), cc())
	checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
	checkEmpty(t, v)
	counts(t, f, 1, 1)
}

func TestOperationConnectionFailure(t *testing.T) {
	f := setupOperation(t, fixtureSpec{}, response(200, okAT))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	v, e := f.o.Acquire(ctx, cc())
	checkFailure(t, e, Canceled, NotDispatched)
	checkEmpty(t, v)
	counts(t, f, 0, 0)
	// No connection pooling after the next successful POST.
	if _, e = f.o.Acquire(context.Background(), cc()); e != nil {
		t.Fatal(e)
	}
	if _, e = f.o.Acquire(context.Background(), cc()); e != nil {
		t.Fatal(e)
	}
	counts(t, f, 2, 2)
	if f.connections.Load() != 2 {
		t.Fatal("expected distinct connections")
	}
}

func TestOperationRefusedDialNoReplay(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	refused := "https://" + l.Addr().String()
	_ = l.Close()
	f := setupOperation(t, fixtureSpec{host: func(string) string { return refused }}, response(200, okAT))
	tr := f.o.wire.client.Transport.(*http.Transport)
	original := tr.DialContext
	var dials atomic.Int32
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return original(ctx, network, address)
	}
	v, e := f.o.Acquire(context.Background(), cc())
	checkFailure(t, e, ProviderUnavailable, AmbiguousOutcome)
	checkEmpty(t, v)
	counts(t, f, 0, 1)
	if dials.Load() != 1 {
		t.Fatalf("dials=%d, want 1", dials.Load())
	}
}

func TestOperationInconsistentOAuthError(t *testing.T) {
	cases := []struct {
		status  int
		handler http.HandlerFunc
	}{
		{400, response(400, `{"error":"invalid_client"}`)},
		{401, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":"invalid_client"}`)
		}},
	}
	for _, a := range cases {
		t.Run(fmt.Sprint(a.status), func(t *testing.T) {
			f := setupOperation(t, fixtureSpec{}, a.handler)
			v, e := f.o.Acquire(context.Background(), cc())
			checkFailure(t, e, InvalidProviderResponse, AmbiguousOutcome)
			checkEmpty(t, v)
			counts(t, f, 1, 1)
		})
	}
}
