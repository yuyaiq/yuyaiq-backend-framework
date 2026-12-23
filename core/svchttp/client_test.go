package svchttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

func newTestClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func testRequest(t *testing.T, ctx context.Context, address string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func testPlain(t *testing.T, s *httptest.Server) Config {
	t.Helper()
	t.Cleanup(s.Close)
	cfg := DefaultConfig(s.URL)
	cfg.AllowLoopbackHTTP = true
	return cfg
}

func TestOriginRedirectAndForwardedIdentityAreFenced(t *testing.T) {
	var outsideHits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		outsideHits.Add(1)
	}))
	defer outside.Close()
	const secret = "request-fixture-private-value"
	var localHits atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits.Add(1)
		if r.URL.Path == "/bounce" {
			http.Redirect(w, r, outside.URL+"?fixture="+secret, http.StatusFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
			t.Error("explicit caller authorization was not preserved")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if _, err := New(DefaultConfig(local.URL)); !errors.Is(err, ErrOrigin) {
		t.Fatalf("plaintext default was not rejected: %v", err)
	}
	cfg := testPlain(t, local)
	invalid := cfg
	invalid.Origin = strings.Replace(local.URL, "127.0.0.1", "localhost", 1)
	if _, err := New(invalid); !errors.Is(err, ErrOrigin) {
		t.Fatalf("DNS alias accepted in plaintext mode: %v", err)
	}
	type explicitContextKey struct{}
	ctx := context.WithValue(t.Context(), explicitContextKey{}, "approved-hook-context")
	var events []Event
	cfg.Observe = func(observed context.Context, e Event) {
		if observed.Value(explicitContextKey{}) != "approved-hook-context" {
			t.Error("observer context not preserved")
		}
		events = append(events, e)
	}
	cl := newTestClient(t, cfg)
	for _, tc := range []struct {
		name   string
		url    string
		change func(*http.Request)
		want   error
	}{
		{"cross origin", outside.URL, nil, ErrOrigin},
		{"host override", local.URL, func(r *http.Request) { r.Host = "wrong.test" }, ErrOrigin},
		{"user info", strings.Replace(local.URL, "//", "//"+secret+"@", 1), nil, ErrOrigin},
		{"inbound request URI", local.URL, func(r *http.Request) { r.RequestURI = "/incoming" }, ErrInvalidRequest},
		{"proxy authorization", local.URL, func(r *http.Request) { r.Header["proxy-Authorization"] = []string{secret} }, ErrInvalidRequest},
		{"spoofed peer identity", local.URL, func(r *http.Request) { r.Header.Set("X-Forwarded-Client-Cert", secret) }, ErrInvalidRequest},
		{"redirect", local.URL + "/bounce", nil, ErrRedirect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testRequest(t, ctx, tc.url)
			if tc.change != nil {
				tc.change(r)
			}
			_, err := cl.Do(r)
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), secret) {
				t.Fatalf("request not safely fenced: %v", err)
			}
		})
	}
	approved := testRequest(t, ctx, local.URL+"/allowed?fixture="+secret)
	approved.Header.Set("Authorization", "Bearer "+secret)
	res, err := cl.Do(approved)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent || res.Request != nil ||
		approved.Header.Get("Authorization") != "Bearer "+secret || approved.URL.Query().Get("fixture") != secret {
		t.Fatal("wire/request or response privacy semantics changed")
	}
	if localHits.Load() != 2 || outsideHits.Load() != 0 || len(events) != 2 ||
		events[0].Outcome != "redirect_blocked" || events[1].Outcome != "response" ||
		strings.Contains(fmt.Sprint(events), secret) || events[1].Duration <= 0 {
		t.Fatalf("unexpected event/call counts: local=%d outside=%d events=%v", localHits.Load(), outsideHits.Load(), events)
	}
}

func localCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tm := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: tm.Add(-time.Hour), NotAfter: tm.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "lab-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return parsed, key, path
}

func localLeaf(t *testing.T, ca *x509.Certificate, signer *ecdsa.PrivateKey, usage x509.ExtKeyUsage, serial int64, ip net.IP) tlsconfig.CertificateFiles {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tm := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: tm.Add(-time.Hour), NotAfter: tm.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	if ip != nil {
		leaf.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pair := tlsconfig.CertificateFiles{CertFile: filepath.Join(dir, "leaf.crt"), KeyFile: filepath.Join(dir, "leaf.key")}
	for _, f := range []struct {
		path, kind string
		data       []byte
	}{{pair.CertFile, "CERTIFICATE", der}, {pair.KeyFile, "PRIVATE KEY", priv}} {
		if err := os.WriteFile(f.path, pem.EncodeToMemory(&pem.Block{Type: f.kind, Bytes: f.data}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return pair
}

func TestVerifiedOneOriginTLSAndMutualTLS(t *testing.T) {
	root, key, trust := localCA(t)
	_, _, wrongTrust := localCA(t)
	serverPair := localLeaf(t, root, key, x509.ExtKeyUsageServerAuth, 2, net.IPv4(127, 0, 0, 1))
	clientPair := localLeaf(t, root, key, x509.ExtKeyUsageClientAuth, 3, nil)
	for _, mutual := range []bool{false, true} {
		t.Run(fmt.Sprintf("mutual=%t", mutual), func(t *testing.T) {
			var hits atomic.Int32
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.TLS == nil || (len(r.TLS.VerifiedChains) > 0) != mutual || r.ProtoMajor != 1 {
					t.Error("unexpected native TLS state or ALPN")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			server := tlsconfig.ServerConfig{CertificateFiles: serverPair}
			if mutual {
				server.ClientCAFile = trust
			}
			var err error
			s.TLS, err = tlsconfig.Server(server)
			if err != nil {
				t.Fatal(err)
			}
			s.StartTLS()
			t.Cleanup(s.Close)
			cfg := DefaultConfig(s.URL)
			cfg.TLS.RootCAFile = trust
			if mutual {
				cfg.TLS.CertificateFiles = clientPair
			}
			cl := newTestClient(t, cfg)
			res, err := cl.Do(testRequest(t, t.Context(), s.URL))
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if hits.Load() != 1 || res.StatusCode != http.StatusNoContent || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
				t.Fatal("verified TLS did not reach service")
			}
			wrong := cfg
			wrong.TLS.RootCAFile = wrongTrust
			wrong.Retry = RetryPolicy{MaxAttempts: 2, MinBackoff: time.Millisecond, MaxBackoff: 5 * time.Millisecond}
			var failureEvents int
			wrong.Observe = func(_ context.Context, e Event) {
				failureEvents++
				if e.Outcome != "tls_error" {
					t.Errorf("TLS outcome=%s", e.Outcome)
				}
			}
			if _, err := newTestClient(t, wrong).Do(testRequest(t, t.Context(), s.URL)); !errors.Is(err, ErrTLS) {
				t.Fatalf("wrong trust produced %v", err)
			}
			if failureEvents != 1 {
				t.Fatal("certificate rejection should not retry")
			}
			wrong = cfg
			wrong.TLS.ServerName = "unauthorized-name.test"
			if _, err := New(wrong); !errors.Is(err, ErrOrigin) {
				t.Fatalf("overridden TLS identity accepted: %v", err)
			}
			if mutual {
				wrong = cfg
				wrong.TLS.CertificateFiles = tlsconfig.CertificateFiles{}
				if _, err := newTestClient(t, wrong).Do(testRequest(t, t.Context(), s.URL)); !errors.Is(err, ErrTLS) {
					t.Fatalf("peer missing its identity: %v", err)
				}
			}
			if hits.Load() != 1 {
				t.Fatal("TLS rejected peer reached server")
			}
		})
	}
}

func TestKnownAndUnknownResponseLimits(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/known-large":
			w.Header().Set("Content-Length", "5")
			_, _ = io.WriteString(w, "12345")
		case "/unknown-large":
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, "12345")
		case "/exact":
			_, _ = io.WriteString(w, "1234")
		case "/incomplete":
			w.Header().Set("Content-Length", "4")
			_, _ = io.WriteString(w, "12")
		}
	}))
	cfg := testPlain(t, s)
	cfg.MaxResponseBytes = 4
	cfg.MaxInFlight = 1
	cl := newTestClient(t, cfg)
	if _, err := cl.Do(testRequest(t, t.Context(), s.URL+"/known-large")); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("known oversized body: %v", err)
	}
	for _, test := range []struct {
		path, body string
		err        error
	}{{"/unknown-large", "1234", ErrResponseTooLarge}, {"/incomplete", "12", ErrInvalidResponse}, {"/exact", "1234", nil}} {
		res, err := cl.Do(testRequest(t, t.Context(), s.URL+test.path))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if !errors.Is(err, test.err) || string(body) != test.body {
			t.Fatalf("%s: body=%q err=%v", test.path, body, err)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodHead, s.URL+"/known-large", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cl.Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("HEAD representation size is not response body size: %v", err)
	}
	res.Body.Close()
}

func TestTLSAndHeaderBudgetWithoutExternalNetworks(t *testing.T) {
	t.Run("TLS handshake", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		var wg sync.WaitGroup
		stop := make(chan struct{})
		wg.Go(func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			<-stop
		})
		defer func() { close(stop); l.Close(); wg.Wait() }()
		address := "https://" + l.Addr().String()
		cfg := DefaultConfig(address)
		cfg.TLSHandshakeTimeout = 45 * time.Millisecond
		cfg.AttemptTimeout = time.Second
		cl := newTestClient(t, cfg)
		_, err = cl.Do(testRequest(t, t.Context(), address))
		if !errors.Is(err, ErrAttemptTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("unbounded or untyped TLS timeout: %v", err)
		}
	})
	t.Run("response header", func(t *testing.T) {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		cfg := testPlain(t, s)
		cfg.ResponseHeaderTimeout = 40 * time.Millisecond
		cfg.AttemptTimeout = time.Second
		cl := newTestClient(t, cfg)
		_, err := cl.Do(testRequest(t, t.Context(), s.URL))
		if !errors.Is(err, ErrAttemptTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("unbounded or untyped header wait: %v", err)
		}
	})
}

func TestPoolWaitAndInFlightIncludeBodyLifetime(t *testing.T) {
	stop := make(chan struct{})
	defer close(stop)
	var readyHits atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			select {
			case <-stop:
			case <-r.Context().Done():
			}
			return
		}
		readyHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	cfg := testPlain(t, s)
	cfg.MaxConnsPerHost = 1
	cfg.MaxInFlight = 2
	cl := newTestClient(t, cfg)
	held, err := cl.Do(testRequest(t, t.Context(), s.URL+"/hold"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Body.Close()
	queued, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = cl.Do(testRequest(t, queued, s.URL+"/ready"))
	if !errors.Is(err, context.DeadlineExceeded) || readyHits.Load() != 0 {
		t.Fatalf("pool wait ignored budget: %v", err)
	}
	held.Body.Close()
	res, err := cl.Do(testRequest(t, t.Context(), s.URL+"/ready"))
	if err != nil || res.StatusCode != http.StatusNoContent {
		t.Fatalf("pool admission not recovered: %v", err)
	}
	res.Body.Close()
	cl.Close()
	cfg.MaxInFlight = 1
	cfg.AttemptTimeout = 120 * time.Millisecond
	cl = newTestClient(t, cfg)
	held, err = cl.Do(testRequest(t, t.Context(), s.URL+"/hold"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Body.Close()
	if _, err = cl.Do(testRequest(t, t.Context(), s.URL+"/ready")); !errors.Is(err, ErrBusy) {
		t.Fatalf("body did not retain admission: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		res, err = cl.Do(testRequest(t, t.Context(), s.URL+"/ready"))
		if err == nil {
			res.Body.Close()
			break
		}
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			t.Fatalf("abandoned body did not release admission: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	cl.Close()
	if _, err = cl.Do(testRequest(t, t.Context(), s.URL)); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed client accepted request: %v", err)
	}
}
