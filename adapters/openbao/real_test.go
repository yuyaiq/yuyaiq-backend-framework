package baox

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type baoLab struct {
	dir, endpoint, caFile, marker, root string
	httpClient                          *http.Client
	server                              *exec.Cmd
	done                                chan error
}

func fixtureMarker(t testing.TB) string {
	t.Helper()
	var bytes [24]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		t.Fatal("fixture random source failed")
	}
	return hex.EncodeToString(bytes[:])
}

// Only a loopback, in-memory, single-use OpenBao is bootstrapped here.
func newBaoLab(t testing.TB, extra map[string]string) *baoLab {
	t.Helper()
	binary := os.Getenv("YBF_TEST_BAO_BIN")
	if binary == "" {
		t.Skip("set YBF_TEST_BAO_BIN to the verified disposable lab binary")
	}
	dir := t.TempDir()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("could not reserve loopback")
	}
	addr := l.Addr().String()
	l.Close()
	caFile, client := labTLS(t, dir)
	conf := fmt.Sprintf(`disable_mlock = true
api_addr = "https://%s"
storage "inmem" {}
listener "tcp" {
  address = "%s"
  tls_cert_file = "%s"
  tls_key_file = "%s"
  tls_min_version = "tls13"
}
`, addr, addr, filepath.Join(dir, "srv.pem"), filepath.Join(dir, "srv.key"))
	file := filepath.Join(dir, "lab.hcl")
	if err := os.WriteFile(file, []byte(conf), 0600); err != nil {
		t.Fatal("could not write lab config")
	}
	cmd := exec.Command(binary, "server", "-config="+file)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal("could not start lab server binary")
	}
	d := &baoLab{dir: dir, caFile: caFile, httpClient: client, server: cmd, done: make(chan error, 1), endpoint: "https://" + addr, marker: fixtureMarker(t)}
	go func() { d.done <- cmd.Wait(); close(d.done) }()
	t.Cleanup(func() { d.stop(); client.CloseIdleConnections() })
	until := time.Now().Add(8 * time.Second)
	var ready bool
	for time.Now().Before(until) {
		status, err := d.call(t.Context(), http.MethodGet, "sys/health", "", nil, nil)
		if err == nil && status == http.StatusNotImplemented {
			ready = true
			break
		}
		select {
		case <-d.done:
			t.Fatal("lab OpenBao terminated during startup")
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatal("lab OpenBao did not become reachable via verified TLS")
	}

	var init struct {
		Keys []string `json:"keys"`
		Root string   `json:"root_token"`
	}
	d.admin(t, "sys/init", "", map[string]any{"secret_shares": 1, "secret_threshold": 1}, &init)
	if len(init.Keys) != 1 || init.Root == "" {
		t.Fatal("lab init response lacked ephemeral credentials")
	}
	d.root = init.Root
	d.admin(t, "sys/unseal", "", map[string]string{"key": init.Keys[0]}, nil)
	init.Keys[0] = ""
	d.admin(t, "sys/mounts/lab", d.root, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
	d.admin(t, "sys/auth/approle", d.root, map[string]string{"type": "approle"}, nil)
	d.admin(t, "sys/policies/acl/lab-read", d.root, map[string]string{"policy": `
path "lab/data/orders" { capabilities = ["read"] }
path "lab/data/missing" { capabilities = ["read"] }
path "lab/data/slow" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
path "auth/token/revoke-self" { capabilities = ["update"] }
`}, nil)
	data := map[string]string{"value": d.marker}
	for k, v := range extra {
		data[k] = v
	}
	d.admin(t, "lab/data/orders", d.root, map[string]any{"data": data}, nil)
	d.admin(t, "lab/data/restricted", d.root, map[string]any{"data": map[string]string{"value": fixtureMarker(t)}}, nil)
	return d
}

func (d *baoLab) stop() {
	if d.server.Process == nil {
		return
	}
	_ = d.server.Process.Signal(os.Interrupt)
	select {
	case <-d.done:
	case <-time.After(4 * time.Second):
		_ = d.server.Process.Kill()
		<-d.done
	}
}

func (d *baoLab) call(ctx context.Context, method, path, token string, input, out any) (int, error) {
	var body io.Reader
	if input != nil {
		enc, err := json.Marshal(input)
		if err != nil {
			return 0, errors.New("fixture input invalid")
		}
		body = bytes.NewReader(enc)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.endpoint+"/v1/"+path, body)
	if err != nil {
		return 0, errors.New("fixture request invalid")
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return 0, errors.New("fixture HTTP unavailable")
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
			return resp.StatusCode, errors.New("fixture response invalid")
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	}
	return resp.StatusCode, nil
}

func (d *baoLab) admin(t testing.TB, path, token string, input, out any) {
	t.Helper()
	method := http.MethodPost
	if input == nil {
		method = http.MethodGet
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	status, err := d.call(ctx, method, path, token, input, out)
	if err != nil || (status < 200 || status >= 300) {
		t.Fatalf("fixture provisioning failed at %s: HTTP %d", path, status)
	}
}

func (d *baoLab) role(t testing.TB, name, ttl, kind string) Credentials {
	t.Helper()
	path := "auth/approle/role/" + name
	role := map[string]any{"token_type": kind, "token_ttl": ttl, "token_policies": []string{"lab-read"},
		"token_no_default_policy": true, "secret_id_ttl": "2m"}
	if kind == "service" {
		role["token_max_ttl"] = "1m"
	}
	d.admin(t, path, d.root, role, nil)
	var roleID struct {
		Data struct {
			ID string `json:"role_id"`
		} `json:"data"`
	}
	var secretID struct {
		Data struct {
			ID string `json:"secret_id"`
		} `json:"data"`
	}
	d.admin(t, path+"/role-id", d.root, nil, &roleID)
	d.admin(t, path+"/secret-id", d.root, map[string]any{}, &secretID)
	if roleID.Data.ID == "" || secretID.Data.ID == "" {
		t.Fatal("lab credential generation failed")
	}
	return Credentials{RoleID: roleID.Data.ID, SecretID: secretID.Data.ID}
}

func (d *baoLab) config() Config {
	return Config{Endpoint: d.endpoint, AuthMount: "approle", Mount: "lab", HTTPClient: d.httpClient, Timeout: 2 * time.Second}
}

func labTLS(t testing.TB, dir string) (string, *http.Client) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("lab CA key generation failed")
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable test CA"}, IsCA: true, BasicConstraintsValid: true, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	rawCA, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal("lab CA generation failed")
	}
	srv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("lab server key generation failed")
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, cert, ca, &srv.PublicKey, key)
	if err != nil {
		t.Fatal("lab server certificate generation failed")
	}
	priv, err := x509.MarshalPKCS8PrivateKey(srv)
	if err != nil {
		t.Fatal("lab key encoding failed")
	}
	for _, f := range []struct {
		name, typ string
		raw       []byte
	}{{"ca.pem", "CERTIFICATE", rawCA}, {"srv.pem", "CERTIFICATE", raw}, {"srv.key", "PRIVATE KEY", priv}} {
		if err := os.WriteFile(filepath.Join(dir, f.name), pem.EncodeToMemory(&pem.Block{Type: f.typ, Bytes: f.raw}), 0600); err != nil {
			t.Fatal("lab TLS fixture write failed")
		}
	}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(rawCA)
	if err != nil {
		t.Fatal("lab CA parse failed")
	}
	pool.AddCert(parsed)
	return filepath.Join(dir, "ca.pem"), &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
}

func (d *baoLab) proxy(t testing.TB, hooks ...func(*http.Request) bool) (Config, *atomic.Uint64, func() string, <-chan struct{}) {
	t.Helper()
	target, err := url.Parse(d.endpoint)
	if err != nil {
		t.Fatal("lab endpoint parse failed")
	}
	rp := &httputil.ReverseProxy{
		Rewrite:      func(r *httputil.ProxyRequest) { r.SetURL(target) },
		Transport:    d.httpClient.Transport,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
	}
	renew := new(atomic.Uint64)
	entered := make(chan struct{}, 1)
	var mu sync.Mutex
	var observed string
	p := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/token/renew-self":
			renew.Add(1)
		case "/v1/lab/data/orders":
			mu.Lock()
			observed = r.Header.Get("X-Vault-Token")
			mu.Unlock()
		case "/v1/lab/data/slow":
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		for _, hook := range hooks {
			if !hook(r) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	cfg := d.config()
	cfg.Endpoint = p.URL
	cfg.HTTPClient = &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: p.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS12},
	}}
	get := func() string { mu.Lock(); defer mu.Unlock(); return observed }
	return cfg, renew, get, entered
}

func newLabClient(t testing.TB, cfg Config, cred Credentials) *Client {
	t.Helper()
	c, err := New(t.Context(), cfg, cred)
	if err != nil {
		t.Fatalf("AppRole lab initialization: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func assertLabRead(t testing.TB, c *Client, marker string) {
	t.Helper()
	value, err := c.Read(t.Context(), "orders")
	if err != nil || value["value"] != marker {
		t.Fatal("authorized KV v2 value did not match in memory")
	}
}

func TestOpenBaoRealAppRoleKV(t *testing.T) {
	lab := newBaoLab(t, nil)
	creds := lab.role(t, "single", "35s", "service")
	unverified := lab.config()
	unverified.HTTPClient = nil
	untrusted, err := New(t.Context(), unverified, creds)
	if untrusted != nil {
		untrusted.Close()
	}
	if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), creds.SecretID) {
		t.Fatal("authentication must reject an untrusted TLS server without leaking credentials")
	}
	cfg, _, token, _ := lab.proxy(t)
	c := newLabClient(t, cfg, creds)
	assertLabRead(t, c, lab.marker)
	for _, x := range []struct {
		path string
		want error
	}{{"restricted", ErrPermission}, {"missing", ErrNotFound}} {
		_, err := c.Read(t.Context(), x.path)
		if !errors.Is(err, x.want) {
			t.Fatalf("unexpected read category for %s: %v", x.path, err)
		}
		for _, v := range []string{creds.SecretID, creds.RoleID, lab.marker, token()} {
			if v != "" && strings.Contains(err.Error(), v) {
				t.Fatal("read diagnostic included sensitive material")
			}
		}
	}
	broken := Credentials{RoleID: creds.RoleID, SecretID: fixtureMarker(t)}
	other, err := New(t.Context(), cfg, broken)
	if other != nil {
		other.Close()
	}
	if !errors.Is(err, ErrAuthentication) || strings.Contains(err.Error(), broken.SecretID) {
		t.Fatal("invalid Secret ID was not safely rejected")
	}
	for _, path := range []string{"sys/mounts", "auth/approle/role/single/role-id"} {
		status, err := lab.call(t.Context(), http.MethodGet, path, token(), nil, nil)
		if err != nil || status != http.StatusForbidden {
			t.Fatalf("limited token gained admin access: status %d", status)
		}
	}
	issued := token()
	if issued == "" {
		t.Fatal("lab expected one observed client credential")
	}
	lab.admin(t, "auth/token/revoke", lab.root, map[string]string{"token": issued}, nil)
	if _, err := c.Read(t.Context(), "orders"); err == nil || strings.Contains(err.Error(), issued) {
		t.Fatal("revoked token was not safely rejected")
	}
	c.Close()
	if _, err := c.Read(t.Context(), "orders"); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed client category: %v", err)
	}
	t.Log("PASS real TLS AppRole, KV v2, permission and not-found distinctions, revoked token, administrative denial, sanitized diagnostics, close")
}

func TestOpenBaoRealRenewalConcurrencyAndExpiry(t *testing.T) {
	lab := newBaoLab(t, nil)
	cfg, renew, _, _ := lab.proxy(t)
	r := newLabClient(t, cfg, lab.role(t, "renew", "6s", "service"))
	n := newLabClient(t, cfg, lab.role(t, "batch", "3s", "batch"))
	assertLabRead(t, r, lab.marker)
	assertLabRead(t, n, lab.marker)
	select {
	case <-t.Context().Done():
		t.Fatal("test context canceled")
	case <-time.After(4300 * time.Millisecond):
	}
	if _, err := n.Read(t.Context(), "orders"); !errors.Is(err, ErrExpired) {
		t.Fatalf("batch token did not expire safely: %v", err)
	}
	const callers = 20
	errs := make(chan error, callers)
	start := make(chan struct{})
	for range callers {
		go func() {
			<-start
			out, err := r.Read(t.Context(), "orders")
			if err == nil && out["value"] != lab.marker {
				err = errors.New("incorrect fixture value")
			}
			errs <- err
		}()
	}
	close(start)
	for range callers {
		if err := <-errs; err != nil {
			t.Fatal("concurrent authorized read failed")
		}
	}
	if renew.Load() != 1 {
		t.Fatalf("expected exactly one renew-self request under concurrency, got %d", renew.Load())
	}
	select {
	case <-t.Context().Done():
		t.Fatal("test context canceled")
	case <-time.After(2 * time.Second):
	}
	assertLabRead(t, r, lab.marker)
	if renew.Load() != 1 {
		t.Fatal("unexpected duplicate renew-self")
	}
	t.Log("PASS real renewable token survives original TTL, one renewal for 20 readers, nonrenewable token expires")
}

// enteredContext establishes each test caller reached the Read context path
// while the renewal request was still held at the verified local transport.
type enteredContext struct {
	context.Context
	entered chan<- struct{}
	once    sync.Once
}

func (ctx *enteredContext) Done() <-chan struct{} {
	ctx.once.Do(func() { ctx.entered <- struct{}{} })
	return ctx.Context.Done()
}

func waitForLabTime(t *testing.T, target time.Time) {
	t.Helper()
	timer := time.NewTimer(time.Until(target))
	defer timer.Stop()
	select {
	case <-t.Context().Done():
		t.Fatal("test context canceled before fixture checkpoint")
	case <-timer.C:
	}
}

func labSessionTimes(c *Client) (renewAt, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session.renewAt, c.session.expires
}

func checkLabReadError(t *testing.T, got <-chan error, want error) {
	t.Helper()
	select {
	case err := <-got:
		if !errors.Is(err, want) {
			t.Fatal("read did not return the expected cancellation category")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a canceled waiter remained blocked by shared renewal")
	}
}

func TestOpenBaoRealRenewalCallerIsolation(t *testing.T) {
	lab := newBaoLab(t, nil)
	var login atomic.Uint64
	renewStarted := make(chan struct{})
	release := make(chan struct{})
	renewInterrupted := make(chan struct{}, 1)
	var renewOnce, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	cfg, renew, _, _ := lab.proxy(t, func(req *http.Request) bool {
		switch req.URL.Path {
		case "/v1/auth/approle/login":
			login.Add(1)
		case "/v1/auth/token/renew-self":
			renewOnce.Do(func() { close(renewStarted) })
			select {
			case <-release:
				return true
			case <-req.Context().Done():
				select {
				case renewInterrupted <- struct{}{}:
				default:
				}
				return false
			}
		}
		return true
	})
	cfg.Timeout = 3 * time.Second
	c := newLabClient(t, cfg, lab.role(t, "isolated-renew", "6s", "service"))
	assertLabRead(t, c, lab.marker)
	renewAt, oldExpiry := labSessionTimes(c)
	waitForLabTime(t, renewAt.Add(20*time.Millisecond))
	initiator, cancelInitiator := context.WithCancel(t.Context())
	defer cancelInitiator()
	initiatorDone := make(chan error, 1)
	go func() { _, err := c.Read(initiator, "orders"); initiatorDone <- err }()
	select {
	case <-renewStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("expected renewal to reach the genuine lab path")
	}

	const activeReaders = 20
	entered := make(chan struct{}, activeReaders+2)
	active := make(chan error, activeReaders)
	for range activeReaders {
		go func() {
			out, err := c.Read(&enteredContext{Context: t.Context(), entered: entered}, "orders")
			if err == nil && out["value"] != lab.marker {
				err = errors.New("unexpected fixture value")
			}
			active <- err
		}()
	}
	cancelWaiter, stopCancelWaiter := context.WithCancel(t.Context())
	defer stopCancelWaiter()
	expireWaiter, stopExpireWaiter := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer stopExpireWaiter()
	canceledDone, timedDone := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := c.Read(&enteredContext{Context: cancelWaiter, entered: entered}, "orders")
		canceledDone <- err
	}()
	go func() {
		_, err := c.Read(&enteredContext{Context: expireWaiter, entered: entered}, "orders")
		timedDone <- err
	}()
	for range activeReaders + 2 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("a reader did not enter while renewal was held")
		}
	}
	stopCancelWaiter()
	checkLabReadError(t, canceledDone, context.Canceled)
	checkLabReadError(t, timedDone, context.DeadlineExceeded)
	cancelInitiator()
	checkLabReadError(t, initiatorDone, context.Canceled)
	select {
	case <-renewInterrupted:
		t.Fatal("request cancellation interrupted the shared renew-self transport")
	case <-active:
		t.Fatal("active reader returned before shared renewal")
	default:
	}
	unblock()
	allDone := time.NewTimer(3 * time.Second)
	defer allDone.Stop()
	for range activeReaders {
		select {
		case err := <-active:
			if err != nil {
				t.Fatal("independent authorized reader failed after caller cancellation")
			}
		case <-allDone.C:
			t.Fatal("an independent reader remained blocked after shared renewal")
		}
	}
	waitForLabTime(t, oldExpiry.Add(50*time.Millisecond))
	assertLabRead(t, c, lab.marker)
	if login.Load() != 1 || renew.Load() != 1 {
		t.Fatalf("expected one AppRole login and one renew-self, got login=%d renew=%d", login.Load(), renew.Load())
	}
	t.Log("PASS one real AppRole login, one renew-self, 20 continued readers, canceled initiator and waiter, deadline waiter, KV after original expiry")
}

func TestOpenBaoRealRevokedRenewalFailsClosed(t *testing.T) {
	lab := newBaoLab(t, nil)
	var login, reads atomic.Uint64
	cfg, renew, token, _ := lab.proxy(t, func(req *http.Request) bool {
		switch req.URL.Path {
		case "/v1/auth/approle/login":
			login.Add(1)
		case "/v1/lab/data/orders":
			reads.Add(1)
		}
		return true
	})
	creds := lab.role(t, "revoked-renew", "6s", "service")
	c := newLabClient(t, cfg, creds)
	assertLabRead(t, c, lab.marker)
	issued := token()
	if issued == "" {
		t.Fatal("lab did not observe the client session")
	}
	lab.admin(t, "auth/token/revoke", lab.root, map[string]string{"token": issued}, nil)
	renewAt, _ := labSessionTimes(c)
	waitForLabTime(t, renewAt.Add(20*time.Millisecond))
	for range 2 {
		value, err := c.Read(t.Context(), "orders")
		if !errors.Is(err, ErrAuthentication) || value != nil {
			t.Fatal("revoked renew-self must fail closed")
		}
		for _, marker := range []string{issued, creds.RoleID, creds.SecretID, lab.marker, lab.root, lab.endpoint} {
			if marker != "" && strings.Contains(err.Error(), marker) {
				t.Fatal("renewal diagnostic included fixture material")
			}
		}
	}
	if login.Load() != 1 || renew.Load() != 1 || reads.Load() != 1 {
		t.Fatalf("revoked renewal requested fallback work: login=%d renew=%d KV=%d", login.Load(), renew.Load(), reads.Load())
	}
	t.Log("PASS real revoked token rejected by renew-self; sanitized terminal failure, no repeated renewal, login or KV fallback")
}

func TestOpenBaoRealConnectionReuse(t *testing.T) {
	lab := newBaoLab(t, nil)
	client := newLabClient(t, lab.config(), lab.role(t, "reuse", "35s", "service"))
	assertLabRead(t, client, lab.marker)
	reused := new(atomic.Bool)
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }}
	ctx := httptrace.WithClientTrace(t.Context(), trace)
	for _, cold := range []bool{false, true} {
		if cold {
			client.transport.CloseIdleConnections()
		}
		data, err := client.Read(ctx, "orders")
		if err != nil || data["value"] != lab.marker || reused.Load() == cold {
			t.Fatal("unexpected HTTPS connection reuse behavior")
		}
	}
	t.Log("PASS verified TLS connection reused for sequential reads; closing idle pool creates a new TLS connection")
}

func TestOpenBaoRealTimeoutCancellationAndOutage(t *testing.T) {
	lab := newBaoLab(t, nil)
	cfg, _, _, entered := lab.proxy(t)
	cfg.Timeout = 500 * time.Millisecond
	c := newLabClient(t, cfg, lab.role(t, "deadline", "35s", "service"))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := c.Read(ctx, "slow"); done <- err }()
	select {
	case <-entered:
		cancel()
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("cancel fixture did not see request")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel category: %v", err)
	}
	start := time.Now()
	if _, err := c.Read(t.Context(), "slow"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout category: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("deadline failed to bound client")
	}
	// Remove the timeout request's signal and check that Close interrupts
	// active I/O before the regular operation timeout.
	select {
	case <-entered:
	default:
	}
	cfg.Timeout = 2 * time.Second
	active := newLabClient(t, cfg, lab.role(t, "active", "35s", "service"))
	go func() { _, err := active.Read(t.Context(), "slow"); done <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("close fixture did not see an in-flight request")
	}
	active.Close()
	select {
	case err := <-done:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("in-flight close category: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing client did not cancel its active read")
	}
	lab.stop()
	if _, err := c.Read(t.Context(), "orders"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("outage category: %v", err)
	}
	c.Close()
	t.Log("PASS verified TLS/HTTP cancellation, timeout, in-flight close, and stopped upstream fail closed")
}

// Runs a separately compiled consumer on this exact fixture without printing
// its environment or any cred file. Used by the versioned module smoke gate.
func TestOpenBaoFixtureCommand(t *testing.T) {
	runner := os.Getenv("YBF_TEST_BAO_CONSUMER")
	if runner == "" {
		t.Skip("no external consumer selected")
	}
	extra := map[string]string{}
	if dsn := os.Getenv("YBF_TEST_BAO_DSN"); dsn != "" {
		u, err := url.Parse(dsn)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || !net.ParseIP(u.Hostname()).IsLoopback() {
			t.Fatal("fixture DSN must target literal loopback")
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			t.Fatal("invalid fixture DSN options")
		}
		for k := range q {
			if k != "sslmode" {
				t.Fatal("unexpected fixture DSN option")
			}
		}
		extra["dsn"] = dsn
	}
	lab := newBaoLab(t, extra)
	creds := lab.role(t, "runner", "50s", "service")
	roleFile, secretFile := filepath.Join(lab.dir, "role.id"), filepath.Join(lab.dir, "secret.id")
	if os.WriteFile(roleFile, []byte(creds.RoleID), 0600) != nil || os.WriteFile(secretFile, []byte(creds.SecretID), 0600) != nil {
		t.Fatal("could not write controlled credential fixtures")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, runner)
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "YBF_BAO_") && !strings.HasPrefix(e, "YBF_TEST_BAO_DSN=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	// The runner receives filesystem pointers, never credentials in the environment.
	for _, entry := range [][2]string{
		{"YBF_BAO_ENDPOINT", lab.endpoint}, {"YBF_BAO_CA_FILE", lab.caFile},
		{"YBF_BAO_ROLE_FILE", roleFile}, {"YBF_BAO_SECRET_FILE", secretFile},
		{"YBF_BAO_MOUNT", "lab"}, {"YBF_BAO_PATH", "orders"},
	} {
		cmd.Env = append(cmd.Env, entry[0]+"="+entry[1])
	}
	out, err := cmd.CombinedOutput()
	needles := []string{creds.RoleID, creds.SecretID, lab.marker, lab.root, "PRIVATE KEY"}
	if extra["dsn"] != "" {
		needles = append(needles, extra["dsn"])
	}
	for _, needle := range needles {
		if needle != "" && bytes.Contains(out, []byte(needle)) {
			t.Fatal("external consumer disclosed a fixture value; output suppressed")
		}
	}
	if err != nil {
		t.Fatalf("external lab consumer failed (%v); output suppressed", err)
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.HasPrefix(line, "PASS ") || strings.HasPrefix(line, "PROFILE=") || strings.HasPrefix(line, "MODULE_") {
			if !strings.ContainsAny(line, "\r\t") && len(line) <= 400 {
				t.Log(line)
			}
		}
	}
	t.Log("PASS isolated fixture runner completed; captured stdout/stderr contained no known fixture material")
}

func BenchmarkOpenBaoReal(b *testing.B) {
	lab := newBaoLab(b, nil)
	cfg := lab.config()
	creds := lab.role(b, "benchmark", "50s", "service")
	b.Run("approle_auth", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			c, err := New(b.Context(), cfg, creds)
			if err != nil {
				b.Fatal("AppRole benchmark failed")
			}
			b.StopTimer()
			c.Close()
			b.StartTimer()
		}
	})
	b.Run("kv_v2_reused_connection", func(b *testing.B) {
		c := newLabClient(b, cfg, creds)
		assertLabRead(b, c, lab.marker)
		b.ReportAllocs()
		for b.Loop() {
			assertLabRead(b, c, lab.marker)
		}
	})
	b.Run("kv_v2_new_connection", func(b *testing.B) {
		c := newLabClient(b, cfg, creds)
		b.ReportAllocs()
		for b.Loop() {
			b.StopTimer()
			c.transport.CloseIdleConnections()
			b.StartTimer()
			assertLabRead(b, c, lab.marker)
		}
	})
	b.Run("kv_v2_parallel", func(b *testing.B) {
		c := newLabClient(b, cfg, creds)
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				assertLabRead(b, c, lab.marker)
			}
		})
	})
}
