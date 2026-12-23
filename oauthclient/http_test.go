package oauthclient

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func clientFor(t *testing.T, s *httptest.Server, privateTrust bool, timeout time.Duration) *HTTPS {
	t.Helper()
	p := profileSpec(OIDC)
	p.AllowedOrigins = append(p.AllowedOrigins, s.URL)
	p.TokenURL = s.URL + "/token"
	p.DiscoveryURL = s.URL + "/discovery"
	p.RevocationURL = s.URL + "/revoke"
	root := ""
	if privateTrust {
		root = filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	h, err := NewHTTPS(withConfig(t, p, ClientSecretBasic, timeout), root)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
func post(t *testing.T, ctx context.Context, u string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader("fixture=synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("consumer", "local-fixture")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}
func TestHTTPPolicy(t *testing.T) {
	var requests, followed atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/discovery":
			if r.Header.Get("Authorization") != "" || r.Method != http.MethodGet {
				t.Error("discovery carried authority")
			}
			w.WriteHeader(http.StatusNoContent)
		case "/token":
			http.Redirect(w, r, "/follow", http.StatusTemporaryRedirect)
		case "/revoke":
			w.WriteHeader(http.StatusNoContent)
		default:
			followed.Add(1)
		}
	}))
	defer s.Close()
	h := clientFor(t, s, true, 2*time.Second)
	if requests.Load() != 0 {
		t.Fatal("constructor connected")
	}
	g, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, s.URL+"/discovery", nil)
	r, err := h.Do(g)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusNoContent {
		t.Fatal(r.StatusCode)
	}
	_, err = h.Do(post(t, context.Background(), s.URL+"/token"))
	needKind(t, err, TrustPolicyViolation)
	if err.(Failure).Outcome() != AmbiguousOutcome || followed.Load() != 0 {
		t.Fatal("invalid redirect/ambiguity")
	}
	r, err = h.Do(post(t, context.Background(), s.URL+"/revoke"))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 204 || r.Request != nil {
		t.Fatal("unexpected response/request exposure")
	}
	for _, c := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"override-host", func(r *http.Request) { r.Host = "another.example" }},
		{"same-origin-other-path", func(r *http.Request) { r.URL.Path = "/follow" }},
		{"query", func(r *http.Request) { r.URL.RawQuery = "x=1" }},
		{"cookie", func(r *http.Request) { r.Header.Set("Cookie", "fixture=value") }},
		{"idempotency", func(r *http.Request) { r.Header["Idempotency-Key"] = []string{} }},
		{"duplicate-header", func(r *http.Request) { r.Header["content-type"] = []string{"application/x-www-form-urlencoded"} }},
		{"proxy-header", func(r *http.Request) { r.Header.Set("Proxy-Authorization", "fixture") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := post(t, context.Background(), s.URL+"/token")
			c.change(r)
			_, err := h.Do(r)
			needKind(t, err, TrustPolicyViolation)
		})
	}
	wrong := post(t, context.Background(), s.URL+"/token")
	wrong.SetBasicAuth("different-client", "local-fixture")
	_, err = h.Do(wrong)
	needKind(t, err, InvalidCredentials)
	g.SetBasicAuth("fixture", "local-fixture")
	_, err = h.Do(g)
	needKind(t, err, TrustPolicyViolation)
	if requests.Load() != 3 {
		t.Fatal("rejected requests reached server or retried")
	}
}
func TestTLSFailureAndAbort(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer s.Close()
	t.Run("untrusted", func(t *testing.T) {
		h := clientFor(t, s, false, time.Second)
		_, err := h.Do(post(t, context.Background(), s.URL+"/token"))
		needKind(t, err, ProviderUnavailable)
		if calls.Load() != 0 {
			t.Fatal("untrusted peer accepted")
		}
	})
	t.Run("already-canceled", func(t *testing.T) {
		h := clientFor(t, s, true, time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := h.Do(post(t, ctx, s.URL+"/token"))
		needKind(t, err, Canceled)
		if !errors.Is(err, context.Canceled) || err.(Failure).Outcome() != NotDispatched || calls.Load() != 0 {
			t.Fatal("preflight cancellation")
		}
	})
	t.Run("timeout-after-dispatch", func(t *testing.T) {
		h := clientFor(t, s, true, 400*time.Millisecond)
		_, err := h.Do(post(t, context.Background(), s.URL+"/token"))
		needKind(t, err, Timeout)
		if err.(Failure).Outcome() != AmbiguousOutcome || calls.Load() != 1 {
			t.Fatal("timeout incorrectly retryable or no wire evidence")
		}
		if strings.Contains(err.Error(), s.URL) {
			t.Fatal("endpoint in public error")
		}
	})
}
func TestWireLossNoReplay(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not simulate close")
			return
		}
		_ = conn.Close()
	}))
	defer s.Close()
	h := clientFor(t, s, true, 2*time.Second)
	for i := 1; i <= 2; i++ {
		_, err := h.Do(post(t, context.Background(), s.URL+"/token"))
		needKind(t, err, ProviderUnavailable)
		if err.(Failure).Outcome() != AmbiguousOutcome || calls.Load() != int32(i) {
			t.Fatal("wire attempt repeated")
		}
	}
}
func TestBodyReadTimeoutIsSanitized(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer s.Close()
	h := clientFor(t, s, true, 400*time.Millisecond)
	r, err := h.Do(post(t, context.Background(), s.URL+"/token"))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	_, err = io.ReadAll(r.Body)
	needKind(t, err, Timeout)
	if err.(Failure).Outcome() != AmbiguousOutcome || strings.Contains(err.Error(), s.URL) {
		t.Fatal("state or redaction lost")
	}
}
