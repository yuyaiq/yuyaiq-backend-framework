package baox

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureValue = "test-value-never-in-errors"

func serverConfig(server *httptest.Server) Config {
	return Config{Endpoint: server.URL, AuthMount: "approle", Mount: "secret", Timeout: time.Second,
		HTTPClient: &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs},
		}}}
}

func credentialsFixture() Credentials { return Credentials{"test-role", "test-credential"} }

func serveAuth(w http.ResponseWriter, renewable bool) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
		"client_token":   "test-session",
		"lease_duration": 120,
		"renewable":      renewable,
	}})
}

func serveKV(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"data":{"data":{"value":"test-value-never-in-errors"},"metadata":{"version":1,"destroyed":false,"deletion_time":""}}}`)
}

func TestExplicitTLSAndNoEnvironmentFallback(t *testing.T) {
	t.Setenv("BAO_TOKEN", "ambient-test-token")
	t.Setenv("VAULT_TOKEN", "ambient-test-token")
	t.Setenv("BAO_NAMESPACE", "ambient-test-namespace")
	t.Setenv("BAO_ADDR", "http://bad.invalid")
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("X-Vault-Namespace") != "" {
			t.Error("environment namespace was used")
		}
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			if r.Header.Get("X-Vault-Token") != "" || r.Method != "PUT" {
				t.Error("login used an unexpected token or verb")
			}
			var creds map[string]string
			if err := json.NewDecoder(r.Body).Decode(&creds); err != nil ||
				creds["role_id"] != "test-role" || creds["secret_id"] != "test-credential" {
				t.Error("no explicit AppRole authentication")
			}
			serveAuth(w, false)
		case "/v1/secret/data/orders/key":
			if r.Header.Get("X-Vault-Token") != "test-session" || r.Method != "GET" {
				t.Error("KV v2 was not an authorized read")
			}
			serveKV(w)
		case "/v1/secret/data/denied":
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"errors":["test-value-never-in-errors"]}`)
		case "/v1/secret/data/missing":
			w.WriteHeader(404)
			serveKV(w)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer server.Close()
	cfg := serverConfig(server)
	client, err := New(t.Context(), cfg, credentialsFixture())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	data, err := client.Read(t.Context(), "orders/key")
	if err != nil || data["value"] != fixtureValue {
		t.Fatalf("valid KV read failed: %v", err)
	}
	if _, err := client.Read(t.Context(), "denied"); !errors.Is(err, ErrPermission) || strings.Contains(err.Error(), fixtureValue) {
		t.Fatalf("forbidden error not safely classified: %v", err)
	}
	if _, err := client.Read(t.Context(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing error not classified: %v", err)
	}
	client.mu.Lock()
	client.session.renewAt = time.Now().Add(-time.Second)
	client.mu.Unlock()
	if _, err := client.Read(t.Context(), "orders/key"); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	client.session.expires = time.Now().Add(-time.Second)
	client.mu.Unlock()
	if _, err := client.Read(t.Context(), "orders/key"); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token did not fail locally: %v", err)
	}
	if observed := requests.Load(); observed != 5 {
		t.Fatalf("extra requests during non-renewable expiration: %d", observed)
	}
}

func TestRenewalSingleFlight(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			serveAuth(w, true)
		case "/v1/auth/token/renew-self":
			if r.Header.Get("X-Vault-Token") != "test-session" || r.Method != "PUT" {
				t.Error("renew-self was not authorized by the existing token")
			}
			if calls.Add(1) == 1 {
				close(entered)
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			serveAuth(w, true)
		case "/v1/secret/data/orders/key":
			serveKV(w)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	client, err := New(t.Context(), serverConfig(server), credentialsFixture())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.mu.Lock()
	client.session.renewAt = time.Now().Add(-time.Second)
	client.mu.Unlock()
	results := make(chan error, 12)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Go(func() {
			_, err := client.Read(t.Context(), "orders/key")
			results <- err
		})
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("renewal request never arrived")
	}
	waitCtx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancel()
	if _, err := client.Read(waitCtx, "orders/key"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting request ignored its deadline: %v", err)
	}
	close(release)
	wg.Wait()
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("duplicate renewal: %d", calls.Load())
	}
}

func TestCrossOriginRedirectDoesNotSendCredentials(t *testing.T) {
	var hits atomic.Int64
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(500)
	}))
	defer foreign.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, foreign.URL+"/unrelated", 307)
	}))
	defer origin.Close()
	client, err := New(t.Context(), serverConfig(origin), credentialsFixture())
	if client != nil || !errors.Is(err, ErrUnavailable) || hits.Load() != 0 {
		t.Fatalf("redirect did not fail without contact: foreign hits=%d error=%v", hits.Load(), err)
	}
}

func TestUnsafeInputsAreRejected(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Endpoint = "http://example.invalid" },
		func(c *Config) { c.Endpoint = "https://user:" + fixtureValue + "@example.invalid" },
		func(c *Config) { c.AuthMount = "../invalid" },
		func(c *Config) { c.Mount = "invalid%2fpath" },
		func(c *Config) { c.Timeout = 0 },
		func(c *Config) { c.HTTPClient.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true },
	} {
		cfg := serverConfig(server)
		mutate(&cfg)
		client, err := New(t.Context(), cfg, credentialsFixture())
		if client != nil || !errors.Is(err, ErrConfig) || strings.Contains(err.Error(), fixtureValue) {
			t.Fatalf("unsafe config accepted or leaked: %v", err)
		}
	}
}

func TestCloseCancelsReadAndRejectsLaterUse(t *testing.T) {
	entered := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			serveAuth(w, true)
			return
		}
		close(entered)
		<-r.Context().Done()
	}))
	defer server.Close()
	client, err := New(t.Context(), serverConfig(server), credentialsFixture())
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := client.Read(t.Context(), "orders/key")
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("read never started")
	}
	client.Close()
	select {
	case err := <-result:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("unexpected canceled read error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing did not cancel a read")
	}
	if _, err := client.Read(t.Context(), "orders/key"); !errors.Is(err, ErrClosed) {
		t.Fatalf("read after close was not stopped: %v", err)
	}
	client.Close()
}

type renewalLab struct {
	client                     *Client
	entered, release, departed chan struct{}
	logins, renewals, reads    atomic.Int64
	unblock                    sync.Once
}

func newRenewalLab(t *testing.T, timeout time.Duration, reply func(http.ResponseWriter, *http.Request, *renewalLab)) *renewalLab {
	t.Helper()
	f := &renewalLab{entered: make(chan struct{}), release: make(chan struct{}), departed: make(chan struct{})}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			f.logins.Add(1)
			serveAuth(w, true)
		case "/v1/auth/token/renew-self":
			if f.renewals.Add(1) != 1 {
				w.WriteHeader(http.StatusConflict)
				return
			}
			// Drain the request body so net/http observes disconnects while
			// the fixture waits instead of retaining an unread request.
			_, _ = io.Copy(io.Discard, r.Body)
			close(f.entered)
			defer close(f.departed)
			reply(w, r, f)
		case "/v1/secret/data/orders/key":
			f.reads.Add(1)
			serveKV(w)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(f.finish)
	cfg := serverConfig(server)
	cfg.Timeout = timeout
	c, err := New(t.Context(), cfg, credentialsFixture())
	if err != nil {
		t.Fatal(err)
	}
	f.client = c
	t.Cleanup(c.Close)
	c.mu.Lock()
	c.session.renewAt = time.Now().Add(-time.Second)
	c.mu.Unlock()
	return f
}

func (f *renewalLab) finish() { f.unblock.Do(func() { close(f.release) }) }

func (f *renewalLab) read(ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() {
		value, err := f.client.Read(ctx, "orders/key")
		if err == nil && value["value"] != fixtureValue {
			err = errors.New("unexpected KV fixture")
		}
		result <- err
	}()
	return result
}

func readResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("reader did not return within its test budget")
		return nil
	}
}

func waitRenewalSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatal("expected renewal lifecycle signal")
	}
}

func gatedRenewal(w http.ResponseWriter, r *http.Request, f *renewalLab) {
	select {
	case <-f.release:
		serveAuth(w, true)
	case <-r.Context().Done():
	}
}

func TestH1InitiatorCancellationDoesNotPoisonSharedRenewal(t *testing.T) {
	f := newRenewalLab(t, 4*time.Second, gatedRenewal)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := f.read(ctx)
	waitRenewalSignal(t, f.entered)
	b, c := f.read(t.Context()), f.read(t.Context())
	cancel()
	if err := readResult(t, a); !errors.Is(err, context.Canceled) {
		t.Fatalf("initiator did not promptly cancel: %v", err)
	}
	f.finish()
	for _, result := range []<-chan error{b, c, f.read(t.Context())} {
		if err := readResult(t, result); err != nil {
			t.Fatalf("H1: an active reader lost the shared renewal after initiator cancellation: %v", err)
		}
	}
	if f.logins.Load() != 1 || f.renewals.Load() != 1 || f.reads.Load() != 3 {
		t.Fatal("expected one login, one renewal and three surviving KV reads")
	}
}

func TestH1AllReadersCanLeaveBeforeRenewalCompletes(t *testing.T) {
	f := newRenewalLab(t, 4*time.Second, gatedRenewal)
	ctx, stop := context.WithTimeout(t.Context(), 350*time.Millisecond)
	defer stop()
	a := f.read(ctx)
	waitRenewalSignal(t, f.entered)
	waiter, cancel := context.WithCancel(t.Context())
	b := f.read(waiter)
	deadline, stopDeadline := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer stopDeadline()
	c := f.read(deadline)
	cancel()
	if err := readResult(t, b); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter cancellation: %v", err)
	}
	if err := readResult(t, c); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter deadline: %v", err)
	}
	if err := readResult(t, a); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("initiator deadline: %v", err)
	}
	select {
	case <-f.departed:
		t.Fatal("reader deadline terminated shared renewal")
	default:
	}
	f.client.mu.Lock()
	pending := f.client.pending
	f.client.mu.Unlock()
	if pending == nil {
		t.Fatal("readers canceled the pending work")
	}
	f.finish()
	waitRenewalSignal(t, pending.done)
	if err := readResult(t, f.read(t.Context())); err != nil {
		t.Fatal(err)
	}
	if f.renewals.Load() != 1 || f.logins.Load() != 1 {
		t.Fatal("subsequent reader did not reuse the original renewal")
	}
}

func TestH1SharedTimeoutAfterAllReadersCancel(t *testing.T) {
	f := newRenewalLab(t, 350*time.Millisecond, gatedRenewal)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	a := f.read(ctx)
	waitRenewalSignal(t, f.entered)
	b := f.read(ctx)
	f.client.mu.Lock()
	pending := f.client.pending
	f.client.mu.Unlock()
	stop()
	for _, result := range []<-chan error{a, b} {
		if err := readResult(t, result); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled waiter received a shared error: %v", err)
		}
	}
	waitRenewalSignal(t, pending.done)
	waitRenewalSignal(t, f.departed)
	if err := readResult(t, f.read(t.Context())); !errors.Is(err, ErrUnavailable) ||
		!errors.Is(err, context.DeadlineExceeded) || f.client.sdk.Token() != "" {
		t.Fatal("actual timeout did not leave the abandoned operation fail-closed")
	}
	if f.logins.Load() != 1 || f.renewals.Load() != 1 || f.reads.Load() != 0 {
		t.Fatal("abandoned operation retried or allowed a read")
	}
}

func TestH1SharedFailureInvalidatesSession(t *testing.T) {
	for _, mode := range []string{"timeout", "ambiguous", "transport"} {
		t.Run(mode, func(t *testing.T) {
			timeout := 350 * time.Millisecond
			f := newRenewalLab(t, timeout, func(w http.ResponseWriter, r *http.Request, f *renewalLab) {
				switch mode {
				case "timeout":
					select {
					case <-r.Context().Done():
					case <-f.release:
					}
				case "ambiguous":
					serveKV(w) // 200, but no valid authentication result
				case "transport":
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						t.Error("could not close fixture transport")
						return
					}
					_ = conn.Close()
				}
			})
			first := readResult(t, f.read(t.Context()))
			waitRenewalSignal(t, f.departed)
			want := ErrUnavailable
			if mode == "ambiguous" {
				want = ErrAuthentication
			}
			if !errors.Is(first, want) || strings.Contains(first.Error(), fixtureValue) {
				t.Fatalf("failure classification: %v", first)
			}
			if mode == "timeout" && !errors.Is(first, context.DeadlineExceeded) {
				t.Fatal("wrong timeout lifecycle")
			}
			if err := readResult(t, f.read(t.Context())); !errors.Is(err, want) || f.client.sdk.Token() != "" {
				t.Fatal("failed renewal did not invalidate the local session")
			}
			if f.renewals.Load() != 1 || f.logins.Load() != 1 || f.reads.Load() != 0 {
				t.Fatal("failure retried or fell back")
			}
		})
	}
}

func TestH1CloseJoinsRenewalAndRejectsLateSuccess(t *testing.T) {
	cancelled := make(chan struct{})
	f := newRenewalLab(t, 4*time.Second, func(w http.ResponseWriter, r *http.Request, f *renewalLab) {
		select {
		case <-r.Context().Done():
			close(cancelled)
		case <-f.release:
			return
		}
		<-f.release
		serveAuth(w, true)
	})
	a := f.read(t.Context())
	waitRenewalSignal(t, f.entered)
	b, c := f.read(t.Context()), f.read(t.Context())
	var wg sync.WaitGroup
	closed := make(chan struct{})
	for range 4 {
		wg.Go(f.client.Close)
	}
	go func() { wg.Wait(); close(closed) }()
	waitRenewalSignal(t, cancelled)
	waitRenewalSignal(t, closed)
	for _, result := range []<-chan error{a, b, c} {
		if err := readResult(t, result); !errors.Is(err, ErrClosed) {
			t.Fatalf("closed waiter: %v", err)
		}
	}
	f.finish()
	waitRenewalSignal(t, f.departed)
	f.client.mu.Lock()
	pending := f.client.pending
	f.client.mu.Unlock()
	if err := readResult(t, f.read(t.Context())); !errors.Is(err, ErrClosed) ||
		f.client.sdk.Token() != "" || pending != nil || f.reads.Load() != 0 {
		t.Fatal("late renewal reactivated closed client or left work pending")
	}
}
