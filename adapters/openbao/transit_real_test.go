package baox

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func transitFixtures(t *testing.T) (*baoLab, Credentials) {
	t.Helper()
	l := newBaoLab(t, nil)
	l.admin(t, "sys/mounts/transit", l.root, map[string]any{"type": "transit"}, nil)
	l.admin(t, "transit/keys/documents", l.root, map[string]any{"type": "aes256-gcm96", "derived": true, "convergent_encryption": false}, nil)
	l.admin(t, "transit/keys/non-derived", l.root, map[string]any{"type": "aes256-gcm96"}, nil)
	l.admin(t, "sys/policies/acl/lab-read", l.root, map[string]string{"policy": `
path "transit/keys/documents" { capabilities = ["read"] }
path "transit/keys/non-derived" { capabilities = ["read"] }
path "transit/encrypt/documents" { capabilities = ["update"] }
path "transit/decrypt/documents" { capabilities = ["update"] }
path "transit/rewrap/documents" { capabilities = ["update"] }
`}, nil)
	return l, l.role(t, "crypto-runtime", "30s", "service")
}

func TestTransitRealLifecycle(t *testing.T) {
	l, creds := transitFixtures(t)
	c := newLabClient(t, l.config(), creds)
	configured := map[string]string{"document": "documents"}
	provider, e := NewTransit(t.Context(), c, "transit", configured)
	if e != nil {
		t.Fatal(e)
	}
	configured["document"] = "another-key"
	a, b := []byte("synthetic-binding-A"), []byte("synthetic-binding-B")
	payload := []byte(fixtureMarker(t))
	ctx := t.Context()
	var v1, v2 uint32
	var encrypted, rotated []byte
	t.Run("encrypt_decrypt_wrong_context_and_tamper", func(t *testing.T) {
		var err error
		v1, encrypted, err = provider.Seal(ctx, "document", payload, a)
		if err != nil || v1 != 1 || bytes.Contains(encrypted, payload) {
			t.Fatal("first version encryption failed", err)
		}
		plain, err := provider.Open(ctx, "document", v1, encrypted, a)
		if err != nil || !bytes.Equal(payload, plain) {
			t.Fatal("context A failed", err)
		}
		other, ct, err := provider.Seal(ctx, "document", payload, b)
		if err != nil || other != 1 || bytes.Equal(encrypted, ct) {
			t.Fatal("context B failed", err)
		}
		if p, err := provider.Open(ctx, "document", other, ct, b); err != nil || !bytes.Equal(p, payload) {
			t.Fatal("context B recovery failed")
		}
		if p, err := provider.Open(ctx, "document", v1, encrypted, b); p != nil || !errors.Is(err, transitRejected) {
			t.Fatal("incorrect context accepted", err)
		}
		bad := bytes.Clone(encrypted)
		at := bytes.Index(bad[6:], []byte(":")) + 7
		if bad[at] == 'A' {
			bad[at] = 'B'
		} else {
			bad[at] = 'A'
		}
		if p, err := provider.Open(ctx, "document", v1, bad, a); p != nil || !errors.Is(err, transitRejected) {
			t.Fatal("altered ciphertext accepted", err)
		}
		if p, err := provider.Open(ctx, "document", v1+1, encrypted, a); p != nil || !errors.Is(err, transitRejected) {
			t.Fatal("header mismatch accepted", err)
		}
		if _, p, err := provider.Seal(ctx, "undefined", payload, a); p != nil || !errors.Is(err, transitKey) {
			t.Fatal("unconfigured key accepted")
		}
		if _, err := NewTransit(ctx, c, "transit", map[string]string{"bad": "non-derived"}); !errors.Is(err, ErrConfig) {
			t.Fatal("unbound provider mode accepted", err)
		}
	})
	if t.Failed() {
		return
	}
	t.Run("runtime_least_privilege_and_tls", func(t *testing.T) {
		_, err := c.sdk.Logical().WriteWithContext(ctx, "transit/keys/documents/rotate", map[string]any{})
		if !errors.Is(classify(ctx, err, false), ErrPermission) {
			t.Fatal("runtime can rotate or no 403")
		}
		_, err = c.sdk.Logical().WriteWithContext(ctx, "transit/keys/documents/config", map[string]any{"min_decryption_version": 1})
		if !errors.Is(classify(ctx, err, false), ErrPermission) {
			t.Fatal("runtime can configure or no 403")
		}
		_, err = c.sdk.Logical().WriteWithContext(ctx, "transit/encrypt/missing", map[string]any{"plaintext": "YQ=="})
		if !errors.Is(classify(ctx, err, false), ErrPermission) {
			t.Fatal("runtime can upsert or no 403")
		}
		cfg := l.config()
		cfg.HTTPClient = nil
		if x, err := New(ctx, cfg, creds); err == nil || x != nil {
			t.Fatal("untrusted TLS accepted")
		}
		cfg = l.config()
		cfg.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		if x, err := New(ctx, cfg, creds); !errors.Is(err, ErrConfig) || x != nil {
			t.Fatal("insecure TLS input accepted")
		}
		if x, err := New(ctx, l.config(), Credentials{creds.RoleID, fixtureMarker(t)}); err == nil || x != nil {
			t.Fatal("incorrect AppRole accepted")
		}
	})
	t.Run("provider_rotation_historical_rewrap", func(t *testing.T) {
		l.admin(t, "transit/keys/documents/rotate", l.root, map[string]any{}, nil)
		var err error
		v2, _, err = provider.Seal(ctx, "document", payload, a)
		if err != nil || v2 != 2 {
			t.Fatal("active version not rotated", err)
		}
		if plain, err := provider.Open(ctx, "document", v1, encrypted, a); err != nil || !bytes.Equal(plain, payload) {
			t.Fatal("historical key not usable", err)
		}
		if _, p, err := provider.Rewrap(ctx, "document", v1, encrypted, b); p != nil || !errors.Is(err, transitRejected) {
			t.Fatal("rewrap accepted wrong context", err)
		}
		v2, rotated, err = provider.Rewrap(ctx, "document", v1, encrypted, a)
		if err != nil || v2 != 2 {
			t.Fatal("rewrap did not use active version", err)
		}
		if plain, err := provider.Open(ctx, "document", v2, rotated, a); err != nil || !bytes.Equal(plain, payload) {
			t.Fatal("rewrapped data mismatch", err)
		}
		t.Log("provider v1 -> v2; historical decrypt and context-authenticated server-side rewrap verified")
	})
	if t.Failed() {
		return
	}
	t.Run("retirement_without_destruction", func(t *testing.T) {
		l.admin(t, "transit/keys/documents/config", l.root, map[string]any{"min_decryption_version": 2}, nil)
		if plain, err := provider.Open(ctx, "document", v1, encrypted, a); plain != nil || !errors.Is(err, transitRejected) {
			t.Fatal("retired version not rejected", err)
		}
		if _, out, err := provider.Rewrap(ctx, "document", v1, encrypted, a); out != nil || err == nil {
			t.Fatal("retired version rewrapped")
		}
		if plain, err := provider.Open(ctx, "document", v2, rotated, a); err != nil || !bytes.Equal(plain, payload) {
			t.Fatal("replacement unavailable", err)
		}
		t.Log("min_decryption_version=2 enforced; v1 rejected and v2 recovered; no key destruction")
	})
	t.Run("reference_executable", func(t *testing.T) {
		bin := os.Getenv("YBF_TEST_CRYPTO_EXAMPLE")
		if bin == "" {
			t.Skip("set YBF_TEST_CRYPTO_EXAMPLE to the built demonstration")
		}
		dir := t.TempDir()
		role, secret := filepath.Join(dir, "role"), filepath.Join(dir, "secret")
		if os.WriteFile(role, []byte(creds.RoleID), 0600) != nil || os.WriteFile(secret, []byte(creds.SecretID), 0600) != nil {
			t.Fatal("fixture credential file not written")
		}
		cmd := exec.CommandContext(ctx, bin)
		cmd.Env = []string{"YBF_CRYPTO_DEMO=isolated-lab", "YBF_CRYPTO_ORIGIN=" + l.endpoint, "YBF_CRYPTO_CA_FILE=" + l.caFile, "YBF_CRYPTO_ROLE_FILE=" + role, "YBF_CRYPTO_SECRET_FILE=" + secret}
		out, e := cmd.CombinedOutput()
		if e != nil || string(out) != "PASS: two authenticated contexts sealed and recovered; wrong object rejected\n" {
			t.Fatal("reference program failed or emitted unexpected data")
		}
		t.Log(strings.TrimSpace(string(out)))
	})
	t.Run("concurrent_and_limits", func(t *testing.T) {
		var wg sync.WaitGroup
		for j := range 24 {
			wg.Go(func() {
				binding := []byte(fmt.Sprintf("isolated-operation-%d", j))
				v, ct, err := provider.Seal(ctx, "document", payload, binding)
				if err != nil {
					t.Error("concurrent seal failed")
					return
				}
				if p, err := provider.Open(ctx, "document", v, ct, binding); err != nil || !bytes.Equal(p, payload) {
					t.Error("concurrent open failed")
				}
			})
		}
		wg.Wait()
		if _, _, err := provider.Seal(ctx, "document", make([]byte, transitPlaintextLimit+1), a); !errors.Is(err, transitLimit) {
			t.Fatal("size not bounded")
		}
		deadline, end := context.WithCancel(ctx)
		end()
		if _, out, err := provider.Seal(deadline, "document", payload, a); out != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("cancel lost")
		}
	})
	t.Run("provider_unavailable_and_close", func(t *testing.T) {
		l.stop()
		if _, out, err := provider.Rewrap(ctx, "document", v2, rotated, a); out != nil || err == nil {
			t.Fatal("unexpected success after provider stop")
		}
		c.Close()
		if _, out, err := provider.Seal(ctx, "document", payload, a); out != nil || !errors.Is(err, transitUnavailable) {
			t.Fatal("closed provider used")
		}
	})
}

func TestTransitRealRecoveryAndNormalizedFaults(t *testing.T) {
	l, creds := transitFixtures(t)
	target, _ := url.Parse(l.endpoint)
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }, Transport: l.httpClient.Transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) { w.WriteHeader(503) }}
	var mode atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/encrypt/documents") || strings.HasSuffix(r.URL.Path, "/rewrap/documents") {
			switch mode.Load() {
			case 1:
				w.WriteHeader(503)
				return
			case 2:
				select {
				case <-r.Context().Done():
				case <-time.After(600 * time.Millisecond):
				}
				return
			case 3:
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"data":{"ciphertext":1}}`)
				return
			case 4:
				w.WriteHeader(403)
				return
			case 5:
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"data":{"ciphertext":"`+strings.Repeat("A", maxResponseBytes+100)+`"}}`)
				return
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	defer s.Close()
	cfg := l.config()
	cfg.Endpoint = s.URL
	cfg.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: s.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, MinVersion: tls.VersionTLS13}}}
	cfg.Timeout = 250 * time.Millisecond
	c := newLabClient(t, cfg, creds)
	p, e := NewTransit(t.Context(), c, "transit", map[string]string{"document": "documents"})
	if e != nil {
		t.Fatal(e)
	}
	b, text := []byte("binding"), []byte(fixtureMarker(t))
	v, encrypted, e := p.Seal(t.Context(), "document", text, b)
	if e != nil {
		t.Fatal(e)
	}
	for _, run := range []struct {
		mode     int32
		expected error
	}{
		{1, transitUnavailable}, {2, context.DeadlineExceeded}, {3, transitResponse}, {4, transitDenied}, {5, transitUnavailable},
	} {
		mode.Store(run.mode)
		start := time.Now()
		_, out, err := p.Rewrap(t.Context(), "document", v, encrypted, b)
		if out != nil || !errors.Is(err, run.expected) || strings.Contains(fmt.Sprint(err), string(text)) || time.Since(start) > time.Second {
			t.Fatalf("fault classification failed: mode=%d error=%v", run.mode, err)
		}
	}
	mode.Store(0)
	_, out, e := p.Rewrap(t.Context(), "document", v, encrypted, b)
	if e != nil || out == nil {
		t.Fatal("provider recovery not observed", e)
	}
	t.Log("bounded timeout and response; rejection and malformed response normalized; real rewrap recovered")
}

func TestTransitPerformanceSample(t *testing.T) {
	if os.Getenv("YBF_TEST_TRANSIT_PERF") != "1" {
		t.Skip("enable isolated measurements explicitly")
	}
	l, creds := transitFixtures(t)
	c := newLabClient(t, l.config(), creds)
	p, e := NewTransit(t.Context(), c, "transit", map[string]string{"document": "documents"})
	if e != nil {
		t.Fatal(e)
	}
	for _, size := range []int{128, 4096} {
		data := bytes.Repeat([]byte{13}, size)
		aad := []byte("fixed synthetic context")
		v, ct, e := p.Seal(t.Context(), "document", data, aad)
		if e != nil {
			t.Fatal(e)
		}
		for _, op := range []string{"seal", "open", "rewrap"} {
			call := func() error {
				switch op {
				case "seal":
					_, _, e := p.Seal(t.Context(), "document", data, aad)
					return e
				case "open":
					_, e := p.Open(t.Context(), "document", v, ct, aad)
					return e
				default:
					_, _, e := p.Rewrap(t.Context(), "document", v, ct, aad)
					return e
				}
			}
			for range 12 {
				if call() != nil {
					t.Fatal("warm-up failed")
				}
			}
			results := make([]int64, 80)
			var wg sync.WaitGroup
			start := time.Now()
			for w := range 4 {
				wg.Go(func() {
					for j := w; j < len(results); j += 4 {
						st := time.Now()
						if call() != nil {
							t.Error("sample failed")
						}
						results[j] = time.Since(st).Microseconds()
					}
				})
			}
			wg.Wait()
			elapsed := time.Since(start)
			slices.Sort(results)
			t.Logf("PERF_BYTES=%d OP=%s N=%d CONCURRENCY=4 P50_US=%d P95_US=%d P99_US=%d OPS_S=%.1f", size, op, len(results), results[39], results[75], results[79], float64(len(results))/elapsed.Seconds())
		}
	}
}
