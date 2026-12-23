package bff

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/adapters/oidcsecurity"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/audit"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/cryptoprotection"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/observe"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/svchttp"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/custody"
)

type testCA struct {
	cert      tls.Certificate
	pool      *x509.CertPool
	file, pin string
}

func makeCA(t *testing.T) testCA {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "BFF loopback fixture"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, e := x509.CreateCertificate(rand.Reader, &tpl, &tpl, key.Public(), key)
	if e != nil {
		t.Fatal(e)
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	path := filepath.Join(t.TempDir(), "fixture.pem")
	if os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("fixture certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	d := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return testCA{tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool, path, base64.StdEncoding.EncodeToString(d[:])}
}

func start(t *testing.T, ca testCA, f http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(f)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{ca.cert}, MinVersion: tls.VersionTLS13}
	s.Config.ErrorLog = slog.NewLogLogger(slog.NewTextHandler(io.Discard, nil), slog.LevelError)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

type authTxn struct{ challenge, nonce, redirect string }
type issuerFixture struct {
	origin, secret, access, subject string
	codes                           map[string]authTxn
	mu                              sync.Mutex
	sign                            *ecdsa.PrivateKey
	mode                            atomic.Int32
	tokenCalls                      atomic.Int32
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func newIssuer(t *testing.T, ca testCA, returnURL, subject string) *issuerFixture {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	f := &issuerFixture{secret: random(), access: "at." + random(), subject: subject, codes: map[string]authTxn{}, sign: k}
	s := start(t, ca, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/authorize" {
			q := r.URL.Query()
			if q.Get("client_id") != "bff-lab" || q.Get("response_type") != "code" || q.Get("redirect_uri") != returnURL ||
				q.Get("code_challenge_method") != "S256" || q.Get("scope") != "openid read" || q.Get("state") == "" || q.Get("nonce") == "" {
				w.WriteHeader(400)
				return
			}
			c := random()
			f.mu.Lock()
			f.codes[c] = authTxn{q.Get("code_challenge"), q.Get("nonce"), q.Get("redirect_uri")}
			f.mu.Unlock()
			iss := f.origin
			if f.mode.Load() == 4 {
				iss = "https://different.fixture.invalid"
			}
			reply := url.Values{"code": {c}, "state": {q.Get("state")}, "iss": {iss}}
			if f.mode.Load() == 8 {
				reply.Del("iss")
			}
			dest := returnURL + "?" + reply.Encode()
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": f.origin, "jwks_uri": f.origin + "/keys"})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "EC", "crv": "P-256", "use": "sig", "kid": "fixture", "alg": "ES256",
				"x": b64(f.sign.X.FillBytes(make([]byte, 32))), "y": b64(f.sign.Y.FillBytes(make([]byte, 32)))}}})
		case "/token":
			f.tokenCalls.Add(1)
			a, b, ok := r.BasicAuth()
			if e := r.ParseForm(); e != nil || !ok || a != "bff-lab" || b != f.secret || r.Method != "POST" || r.PostForm.Get("grant_type") != "authorization_code" {
				w.WriteHeader(400)
				return
			}
			code := r.PostForm.Get("code")
			f.mu.Lock()
			tx, ok := f.codes[code]
			delete(f.codes, code)
			f.mu.Unlock()
			d := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if !ok || tx.challenge != b64(d[:]) || r.PostForm.Get("redirect_uri") != tx.redirect {
				w.WriteHeader(400)
				return
			}
			n := time.Now()
			ath := sha256.Sum256([]byte(f.access))
			claims := map[string]any{"iss": f.origin, "sub": f.subject, "aud": "bff-lab", "iat": n.Unix(), "exp": n.Add(time.Minute).Unix(), "nonce": tx.nonce, "at_hash": b64(ath[:16])}
			reply := map[string]any{"access_token": f.access, "token_type": "Bearer", "expires_in": 60, "scope": "openid read"}
			switch f.mode.Load() {
			case 1:
				claims["nonce"] = "before"
			case 2:
				claims["aud"] = "other"
			case 3:
				claims["azp"] = "other"
			case 5:
				claims["at_hash"] = "other"
			case 6:
				reply["refresh_token"] = random()
			}
			raw, _ := json.Marshal(claims)
			j := b64([]byte(`{"alg":"ES256","kid":"fixture","typ":"JWT"}`)) + "." + b64(raw)
			hash := sha256.Sum256([]byte(j))
			r1, s1, e := ecdsa.Sign(rand.Reader, f.sign, hash[:])
			if e != nil {
				w.WriteHeader(500)
				return
			}
			rs := append(r1.FillBytes(make([]byte, 32)), s1.FillBytes(make([]byte, 32))...)
			if f.mode.Load() == 7 {
				rs[12] ^= 1
			}
			reply["id_token"] = j + "." + b64(rs)
			_ = json.NewEncoder(w).Encode(reply)
		default:
			w.WriteHeader(404)
		}
	})
	f.origin = strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	return f
}

// The test provider is a real AEAD behind the existing engine and protector.
type labCipher struct{ cipher.AEAD }

func (p labCipher) Seal(_ context.Context, _ string, b, a []byte) (uint32, []byte, error) {
	return 1, p.AEAD.Seal(nil, nil, b, a), nil
}
func (p labCipher) Open(_ context.Context, _ string, v uint32, b, a []byte) ([]byte, error) {
	if v != 1 {
		return nil, errors.New("fixture key")
	}
	return p.AEAD.Open(nil, nil, b, a)
}
func (p labCipher) Rewrap(context.Context, string, uint32, []byte, []byte) (uint32, []byte, error) {
	return 0, nil, errors.New("not selected")
}

type auditRecorder struct{ n atomic.Int32 }

func (a *auditRecorder) Append(_ context.Context, e audit.Event) (audit.Receipt, error) {
	raw, err := e.Canonical()
	if err != nil || bytes.Contains(raw, []byte("Bearer ")) {
		return audit.Receipt{}, errors.New("invalid audit")
	}
	a.n.Add(1)
	return audit.Receipt{Disposition: audit.Confirmed, RecordedAt: time.Now()}, nil
}

type synchronizedLogs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *synchronizedLogs) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *synchronizedLogs) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type lab struct {
	ca            testCA
	app           *httptest.Server
	first, second *issuerFixture
	h             *Handler
	clock         atomic.Int64
	seen          atomic.Int32
	logs          synchronizedLogs
	audit         auditRecorder
	deny          atomic.Bool
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{ca: makeCA(t)}
	l.app = start(t, l.ca, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, browserApp)
			return
		}
		l.h.ServeHTTP(w, r)
	})
	cb := l.app.URL + "/callback"
	l.first, l.second = newIssuer(t, l.ca, cb, "first-user"), newIssuer(t, l.ca, cb, "second-user")
	providers := map[string]Provider{}
	for name, f := range map[string]*issuerFixture{"first": l.first, "second": l.second} {
		profile, e := oauthclient.NewProfile(oauthclient.ProfileSpec{ID: name, Protocol: oauthclient.OIDC, Issuer: f.origin, TokenURL: f.origin + "/token",
			AuthorizationURL: f.origin + "/authorize", AllowedOrigins: []string{f.origin}, Grants: []oauthclient.Grant{oauthclient.AuthorizationCode},
			ClientAuthentication: []oauthclient.AuthMethod{oauthclient.ClientSecretBasic}, Scopes: []string{"openid", "read"}, PKCES256: true})
		if e != nil {
			t.Fatal(e)
		}
		ref, e := oauthclient.NewCredentialRef("bff-fixture")
		if e != nil {
			t.Fatal(e)
		}
		cfg, e := oauthclient.NewConfig(profile, oauthclient.ClientIdentity{ID: "bff-lab", RedirectURIs: []string{cb}}, oauthclient.ClientAuth{Method: oauthclient.ClientSecretBasic, Credential: ref}, 2*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		v, e := oidcsecurity.NewIDTokenVerifier(oidcsecurity.Config{Issuer: f.origin, Audience: "bff-lab", JWKSPath: "/keys", Algorithms: []string{"ES256"}, RootCAFile: l.ca.file})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(v.Close)
		rp, e := oauthclient.NewOIDCRelyingParty(cfg, func(context.Context, oauthclient.CredentialRef) (oauthclient.Secret, error) {
			return oauthclient.NewSecret(f.secret), nil
		},
			oauthclient.OperationOptions{RootCAFile: l.ca.file}, v)
		if e != nil {
			t.Fatal(e)
		}
		providers[name] = Provider{RP: rp, Scopes: []string{"openid", "read"}}
	}
	api := start(t, l.ca, func(w http.ResponseWriter, r *http.Request) {
		l.seen.Add(1)
		if r.Method != "GET" || r.URL.Path != "/protected" || r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Tenant") != "" {
			w.WriteHeader(403)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+l.first.access && r.Header.Get("Authorization") != "Bearer "+l.second.access {
			w.WriteHeader(401)
			return
		}
		// The upstream owns its resource decision and may decline a known token.
		if l.deny.Load() {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("X-Upstream-Private", l.first.access)
		_, _ = io.WriteString(w, l.first.access)
	})
	sc := svchttp.DefaultConfig(api.URL)
	sc.TLS.RootCAFile = l.ca.file
	client, e := svchttp.New(sc)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(client.Close)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	a, _ := aes.NewCipher(key)
	clear(key)
	ae, _ := cipher.NewGCMWithRandomNonce(a)
	engine, e := cryptoprotection.New(labCipher{ae})
	if e != nil {
		t.Fatal(e)
	}
	protector, e := custody.NewProtector(engine, "bff-lab", "bff-fixture")
	if e != nil {
		t.Fatal(e)
	}
	mem, e := NewLabMemory(100)
	if e != nil {
		t.Fatal(e)
	}
	ar, e := audit.NewRecorder("bff-lab", audit.Scoped, nil)
	if e != nil {
		t.Fatal(e)
	}
	l.h, e = New(Config{PublicOrigin: l.app.URL, DefaultReturn: "/app", Returns: []string{"/app"},
		UpstreamURL: api.URL + "/protected", Providers: providers, TransactionTTL: time.Minute, Absolute: time.Minute, Idle: 15 * time.Second, RotateAfter: 5 * time.Second,
		Store: mem, Protector: protector, Upstream: client,
		Resolve: func(_ context.Context, iss, sub string) (tenant.Scope, error) {
			if iss == l.first.origin && sub == l.first.subject {
				return tenant.Scope{TenantID: 1, CallerID: sub}, nil
			}
			if iss == l.second.origin && sub == l.second.subject {
				return tenant.Scope{TenantID: 2, CallerID: sub}, nil
			}
			return tenant.Scope{}, ErrConfig
		},
		AuthorizeAPI: func(ctx context.Context, iss, sub string) bool {
			s, ok := tenant.FromContext(ctx)
			return ok && s.CallerID == sub && ((s.TenantID == 1 && iss == l.first.origin) || (s.TenantID == 2 && iss == l.second.origin))
		},
		Audit: ar, AuditStore: &l.audit, AuditFailure: func(error) {}, Observe: &observe.HTTPConfig{Logger: slog.New(slog.NewTextHandler(&l.logs, nil)),
			Routes: []string{"/login", "/callback", "/session", "/api", "/logout"}, Route: func(r *http.Request) string { return r.URL.Path }},
	})
	if e != nil {
		t.Fatal(e)
	}
	l.h.now = func() time.Time { return time.Now().Add(time.Duration(l.clock.Load())) }
	return l
}

func (l *lab) client(t *testing.T) *http.Client {
	j, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: l.ca.pool, MinVersion: tls.VersionTLS13}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Jar: j, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func step(t *testing.T, c *http.Client, method, link string, hdr map[string]string, want int) (http.Header, []byte) {
	t.Helper()
	r, e := http.NewRequestWithContext(t.Context(), method, link, nil)
	if e != nil {
		t.Fatal("lab request invalid")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	res, e := c.Do(r)
	if e != nil {
		t.Fatal("lab request failed")
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 16384))
	if e != nil || res.StatusCode != want {
		t.Fatalf("status=%d want=%d", res.StatusCode, want)
	}
	return res.Header, b
}
func (l *lab) transit(t *testing.T, c *http.Client, name string) string {
	t.Helper()
	h, _ := step(t, c, "GET", l.app.URL+"/login?provider="+name, nil, 303)
	h, _ = step(t, c, "GET", h.Get("Location"), nil, 303)
	return h.Get("Location")
}
func (l *lab) establish(t *testing.T, c *http.Client, name string) http.Header {
	t.Helper()
	h, _ := step(t, c, "GET", l.transit(t, c, name), nil, 303)
	return h
}
func getCSRF(t *testing.T, l *lab, c *http.Client) string {
	t.Helper()
	_, raw := step(t, c, "GET", l.app.URL+"/session", nil, 200)
	var d struct{ CSRF string }
	if json.Unmarshal(raw, &d) != nil || len(d.CSRF) != 43 {
		t.Fatal("no session projection")
	}
	if bytes.Contains(raw, []byte(l.first.access)) || bytes.Contains(raw, []byte(l.second.access)) {
		t.Fatal("OAuth evidence in projection")
	}
	return d.CSRF
}

func TestFederatedContract(t *testing.T) {
	l := newLab(t)
	t.Run("BF01_BF02_BF14_BF18_two_pinned_issuers_and_transactions", func(t *testing.T) {
		a, b := l.client(t), l.client(t)
		aCallback := l.transit(t, a, "first")
		bCallback := l.transit(t, b, "second")
		before := l.first.tokenCalls.Load()
		step(t, b, "GET", aCallback, nil, 401)
		if l.first.tokenCalls.Load() != before {
			t.Fatal("cross-browser transaction reached OP")
		}
		step(t, a, "GET", aCallback, nil, 303)
		step(t, b, "GET", bCallback, nil, 303)
		step(t, a, "GET", aCallback, nil, 401)
		if l.first.tokenCalls.Load() != before+1 {
			t.Fatal("callback was reused")
		}
		if getCSRF(t, l, a) == getCSRF(t, l, b) {
			t.Fatal("sessions shared CSRF")
		}
		for _, c := range []*http.Client{a, b} {
			step(t, c, "GET", l.app.URL+"/api", map[string]string{"X-Tenant": "untrusted"}, 204)
		}
	})
	t.Run("BF02_ID_token_claims_and_signature", func(t *testing.T) {
		for _, mode := range []int32{1, 2, 3, 5, 6, 7} {
			l.first.mode.Store(mode)
			c := l.client(t)
			step(t, c, "GET", l.transit(t, c, "first"), nil, 401)
			step(t, c, "GET", l.app.URL+"/session", nil, 401)
		}
		l.first.mode.Store(0)
	})
	t.Run("BF18_callback_issuer_before_token_endpoint", func(t *testing.T) {
		defer l.first.mode.Store(0)
		for _, mode := range []int32{4, 8} {
			l.first.mode.Store(mode)
			c := l.client(t)
			n := l.first.tokenCalls.Load()
			step(t, c, "GET", l.transit(t, c, "first"), nil, 401)
			if l.first.tokenCalls.Load() != n {
				t.Fatal("wrong or missing issuer reached token endpoint")
			}
		}
	})
	t.Run("BF03_BF04_BF05_session_replaced_and_rotated", func(t *testing.T) {
		c := l.client(t)
		app, _ := url.Parse(l.app.URL)
		fixed := random()
		c.Jar.SetCookies(app, []*http.Cookie{{Name: sessionCookie, Value: fixed, Secure: true, Path: "/"}})
		first := l.establish(t, c, "first")
		var firstID string
		for _, line := range first.Values("Set-Cookie") {
			if strings.HasPrefix(line, sessionCookie+"=") {
				firstID = strings.SplitN(strings.TrimPrefix(line, sessionCookie+"="), ";", 2)[0]
				if strings.Contains(line, "Domain=") || !strings.Contains(line, "Path=/") || !strings.Contains(line, "HttpOnly") || !strings.Contains(line, "Secure") || !strings.Contains(line, "SameSite=Strict") {
					t.Fatal("unsafe cookie flags")
				}
			}
		}
		if firstID == "" || firstID == fixed {
			t.Fatal("fixed SID survived")
		}
		l.establish(t, c, "first")
		_, b := step(t, c, "GET", l.app.URL+"/session", nil, 200)
		if bytes.Contains(b, []byte(firstID)) {
			t.Fatal("SID leaked")
		}
		stale := l.client(t)
		stale.Jar.SetCookies(app, []*http.Cookie{{Name: sessionCookie, Value: firstID, Secure: true, Path: "/"}})
		step(t, stale, "GET", l.app.URL+"/session", nil, 401)
		current := c.Jar.Cookies(app)[0].Value
		l.clock.Store(int64(6 * time.Second))
		defer l.clock.Store(0)
		step(t, c, "GET", l.app.URL+"/session", nil, 200)
		if c.Jar.Cookies(app)[0].Value == current {
			t.Fatal("rotation missing")
		}
		stale.Jar.SetCookies(app, []*http.Cookie{{Name: sessionCookie, Value: current, Secure: true, Path: "/"}})
		step(t, stale, "GET", l.app.URL+"/session", nil, 401)
	})
	t.Run("BF06_BF10_BF16_explicit_logout_and_no_token_projection", func(t *testing.T) {
		c := l.client(t)
		l.establish(t, c, "first")
		token := getCSRF(t, l, c)
		for _, headers := range []map[string]string{nil, {"Origin": "https://foreign.invalid", "X-CSRF-Token": token}, {"Origin": l.app.URL, "X-CSRF-Token": random()}} {
			step(t, c, "POST", l.app.URL+"/logout", headers, 403)
		}
		headers, b := step(t, c, "GET", l.app.URL+"/api", nil, 204)
		if len(b) != 0 || headers.Get("X-Upstream-Private") != "" {
			t.Fatal("upstream response escaped")
		}
		before := l.first.tokenCalls.Load()
		step(t, c, "POST", l.app.URL+"/logout", map[string]string{"Origin": l.app.URL, "X-CSRF-Token": token}, 204)
		step(t, c, "GET", l.app.URL+"/api", nil, 401)
		if l.first.tokenCalls.Load() != before {
			t.Fatal("local logout dispatched OAuth operation")
		}
		if l.audit.n.Load() == 0 || strings.Contains(l.logs.String(), l.first.access) || strings.Contains(l.logs.String(), token) {
			t.Fatal("audit or observability boundary")
		}
	})
	t.Run("BF09_BF19_expiry_then_new_login_no_refresh", func(t *testing.T) {
		c := l.client(t)
		l.establish(t, c, "first")
		before := l.first.tokenCalls.Load()
		l.clock.Store(int64(17 * time.Second))
		step(t, c, "GET", l.app.URL+"/api", nil, 401)
		if l.first.tokenCalls.Load() != before {
			t.Fatal("implicit refresh")
		}
		l.clock.Store(0)
		l.establish(t, c, "first")
		step(t, c, "GET", l.app.URL+"/api", nil, 204)
		l.clock.Store(int64(70 * time.Second))
		defer l.clock.Store(0)
		step(t, c, "GET", l.app.URL+"/api", nil, 401)
	})
	t.Run("BF15_session_is_not_upstream_authority", func(t *testing.T) {
		c := l.client(t)
		l.establish(t, c, "first")
		l.deny.Store(true)
		defer l.deny.Store(false)
		step(t, c, "GET", l.app.URL+"/api", nil, 403)
	})
	t.Run("BF17_allowlisted_return_only", func(t *testing.T) {
		c := l.client(t)
		for _, v := range []string{"https://outside.invalid", "//outside.invalid", "/app/../alt", "/not-registered"} {
			step(t, c, "GET", l.app.URL+"/login?provider=first&return_to="+url.QueryEscape(v), nil, 400)
		}
	})
}

const browserApp = `<!doctype html><html><head><title>BFF lab</title></head><body><div id="out">PENDING</div><script>
(async () => {
 const target=document.querySelector('#out');
 try {
  const login=await fetch('/session');
  if(login.status!==200 || document.cookie!=='' || new URL(location.href).search!=='')throw Error('session');
  const p=await login.json();
  if(!p.authenticated || Object.keys(p).sort().join()!=='authenticated,csrf')throw Error('projection');
  const a=await fetch('/api');
  if(a.status!==204 || a.headers.has('X-Upstream-Private'))throw Error('api');
  if((await fetch('/logout',{method:'POST'})).status!==403)throw Error('csrf');
  if((await fetch('/logout',{method:'POST',headers:{'X-CSRF-Token':p.csrf}})).status!==204)throw Error('logout');
  if((await fetch('/api')).status!==401)throw Error('invalidate');
  target.textContent='BROWSER-FLOW-PASS';
 }catch(e){target.textContent='BROWSER-FLOW-FAIL-'+e.message;}
})();
</script></body></html>`

func TestBrowserFederatedFlow(t *testing.T) {
	browser := os.Getenv("YBF_BFF_CHROMIUM")
	if browser == "" {
		t.Skip("set YBF_BFF_CHROMIUM to an authorized local Chromium binary")
	}
	l := newLab(t)
	for _, provider := range []string{"first", "second"} {
		t.Run(provider, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			args := []string{"--headless", "--disable-gpu", "--disable-background-networking", "--disable-sync", "--no-first-run",
				"--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
				"--user-data-dir=" + t.TempDir(), "--ignore-certificate-errors-spki-list=" + l.ca.pin,
				"--virtual-time-budget=10000", "--dump-dom", l.app.URL + "/login?provider=" + provider}
			if os.Getenv("YBF_BFF_BROWSER_NO_SANDBOX") == "1" {
				args = append([]string{"--no-sandbox"}, args...)
			}
			raw, e := exec.CommandContext(ctx, browser, args...).Output()
			if e != nil || !bytes.Contains(raw, []byte(`<div id="out">BROWSER-FLOW-PASS</div>`)) {
				match := "DOM proof absent"
				for _, s := range []string{"session", "projection", "api", "csrf", "logout", "invalidate"} {
					if bytes.Contains(raw, []byte(`<div id="out">BROWSER-FLOW-FAIL-`+s+`</div>`)) {
						match = s
					}
				}
				t.Fatalf("Chromium did not verify the flow: %s (%v)", match, e)
			}
		})
	}
}

// Keep the fixture's signing algorithm and hash bound to ES256.
var _ crypto.Signer = (*ecdsa.PrivateKey)(nil)
