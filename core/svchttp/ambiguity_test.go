package svchttp

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func h1Post(t *testing.T, ctx context.Context, u string, keyed bool) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader("fixture-payload"))
	if err != nil {
		t.Fatal(err)
	}
	if keyed {
		req.Header.Set("Idempotency-Key", "fixture-operation")
	}
	return req
}

func h1Disconnect(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error(err)
		return
	}
	_ = conn.Close()
}

func TestH1RetainsAmbiguityOnTerminalError(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		final error
	}{
		{"connection_refused", ErrTransport},
		{"connection_reset", ErrTransport},
		{"attempt_timeout", ErrAttemptTimeout},
		{"cancel", context.Canceled},
		{"close", ErrClosed},
		{"body_factory", ErrInvalidRequest},
		{"retry_exhaustion", ErrRetryExhausted},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var effects, wires, dials atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer r.Body.Close()
				data, err := io.ReadAll(r.Body)
				if err != nil || string(data) != "fixture-payload" || r.Header.Get("Idempotency-Key") != "fixture-operation" {
					t.Error("unexpected request")
				}
				wires.Add(1)
				effects.Add(1)
				h1Disconnect(t, w)
			}))
			defer server.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var cl *Client
			cl = retryTestClient(t, server, func(cfg *Config) {
				cfg.AttemptTimeout = 100 * time.Millisecond
				cfg.Retry.MaxAttempts = 2
				cfg.Observe = func(_ context.Context, e Event) {
					if e.Outcome != "retry_transport" {
						return
					}
					switch scenario.name {
					case "connection_refused":
						_ = server.Listener.Close()
					case "cancel":
						cancel()
					case "close":
						cl.Close()
					}
				}
			})
			dial := cl.transport.DialContext
			cl.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) > 1 {
					switch scenario.name {
					case "connection_reset", "retry_exhaustion":
						return nil, syscall.ECONNRESET
					case "attempt_timeout":
						return nil, context.DeadlineExceeded
					}
				}
				return dial(ctx, network, addr)
			}
			req := h1Post(t, ctx, server.URL, true)
			if scenario.name == "body_factory" {
				req.GetBody = func() (io.ReadCloser, error) { return nil, errors.New("fixture private value") }
			}
			res, err := cl.DoIdempotent(req)
			if res != nil {
				_ = res.Body.Close()
				t.Fatal("unexpected response")
			}
			wantDials := int32(2)
			if scenario.name == "cancel" || scenario.name == "close" || scenario.name == "body_factory" {
				wantDials = 1
			}
			t.Logf("dials=%d accepted_writes=%d effects=%d", dials.Load(), wires.Load(), effects.Load())
			if !errors.Is(err, scenario.final) || !errors.Is(err, ErrAmbiguousWrite) ||
				strings.Contains(fmt.Sprint(err), "fixture private value") || effects.Load() != 1 || wires.Load() != 1 || dials.Load() != wantDials {
				t.Fatalf("want ambiguity and %v, got %v", scenario.final, err)
			}
		})
	}
}

func TestH1DiscardedWriteResponse(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		final error
	}{
		{"redirect", ErrRedirect},
		{"content_length", ErrResponseTooLarge},
		{"chunked", ErrResponseTooLarge},
		{"unexpected_eof", ErrInvalidResponse},
		{"read_timeout", ErrAttemptTimeout},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var writes atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.WriteHeader(204)
					return
				}
				_, _ = io.Copy(io.Discard, r.Body)
				writes.Add(1)
				switch scenario.name {
				case "redirect":
					w.Header().Set("Location", "/no-replay")
					w.WriteHeader(307)
				case "content_length":
					w.Header().Set("Content-Length", "64")
					_, _ = io.WriteString(w, strings.Repeat("x", 64))
				case "chunked":
					w.(http.Flusher).Flush()
					_, _ = io.WriteString(w, strings.Repeat("x", 64))
				case "unexpected_eof":
					w.Header().Set("Content-Length", "6")
					_, _ = io.WriteString(w, "x")
				case "read_timeout":
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}
			}))
			defer s.Close()
			cl := retryTestClient(t, s, func(cfg *Config) {
				cfg.MaxResponseBytes = 8
				cfg.MaxInFlight = 1
				cfg.AttemptTimeout = 150 * time.Millisecond
			})
			res, err := cl.Do(h1Post(t, t.Context(), s.URL, false))
			if res != nil {
				_, err = io.ReadAll(res.Body)
				_ = res.Body.Close()
			}
			if !errors.Is(err, scenario.final) || !errors.Is(err, ErrAmbiguousWrite) || writes.Load() != 1 {
				t.Fatalf("want one write and ambiguity with %v; got %d writes: %v", scenario.final, writes.Load(), err)
			}
			res, err = cl.Do(testRequest(t, t.Context(), s.URL))
			if err != nil {
				t.Fatalf("subsequent read: %v", err)
			}
			_ = res.Body.Close()
		})
	}
}

func TestH1LaterResponseAndCallerReconciliation(t *testing.T) {
	for _, code := range []int{200, 201, 204, 401, 403, 409, 429, 500, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			var wires, effects atomic.Int32
			var final Event
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				_ = r.Body.Close()
				if err != nil || string(body) != "fixture-payload" || r.Header.Get("Idempotency-Key") != "fixture-operation" {
					t.Error("request identity or payload changed")
				}
				if wires.Add(1) == 1 {
					effects.Add(1)
					h1Disconnect(t, w)
					return
				}
				if code == 201 {
					w.Header().Set("Content-Type", "text/plain")
				}
				w.WriteHeader(code)
				if code == 201 {
					_, _ = io.WriteString(w, "deduplicated: original-effect")
				}
			}))
			defer s.Close()
			cl := retryTestClient(t, s, func(cfg *Config) {
				cfg.Retry.MaxAttempts = 2
				cfg.Observe = func(_ context.Context, e Event) { final = e }
			})
			res, err := cl.DoIdempotent(h1Post(t, t.Context(), s.URL, true))
			if err != nil || res == nil {
				t.Fatalf("need HTTP response without transport error, got %v", err)
			}
			if !HasAmbiguousWriteOutcome(res) || res.StatusCode != code || final.Outcome != "ambiguous_write" {
				t.Errorf("prior outcome lost; status=%d event=%+v", res.StatusCode, final)
			}
			body := readRetryTestResponse(t, res)
			// This fixture, not the generic HTTP client, defines the receipt.
			if code == 201 && body != "deduplicated: original-effect" {
				t.Errorf("missing contract-specific receipt: %q", body)
			}
			if wires.Load() != 2 || effects.Load() != 1 {
				t.Fatalf("requests=%d effects=%d", wires.Load(), effects.Load())
			}
		})
	}
}

func TestH1ParentDeadlineAndTotalBudget(t *testing.T) {
	for _, parentDeadline := range []bool{true, false} {
		t.Run(fmt.Sprint(parentDeadline), func(t *testing.T) {
			var effects, dials atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
				effects.Add(1)
				h1Disconnect(t, w)
			}))
			defer s.Close()
			ctx := t.Context()
			cl := retryTestClient(t, s, func(cfg *Config) {
				cfg.AttemptTimeout = time.Second
				if !parentDeadline {
					cfg.TotalTimeout = 150 * time.Millisecond
				}
			})
			if parentDeadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 150*time.Millisecond)
				defer cancel()
			}
			dial := cl.transport.DialContext
			cl.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if dials.Add(1) > 1 {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return dial(ctx, network, addr)
			}
			res, err := cl.DoIdempotent(h1Post(t, ctx, s.URL, true))
			if res != nil {
				_ = res.Body.Close()
			}
			var joined interface{ Unwrap() []error }
			if !errors.Is(err, ErrAmbiguousWrite) || !errors.Is(err, ErrTimeout) ||
				!errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &joined) ||
				dials.Load() != 2 || effects.Load() != 1 || len(cl.inflight) != 0 {
				t.Fatalf("dials=%d effects=%d err=%v", dials.Load(), effects.Load(), err)
			}
		})
	}
}

type partialWriteConn struct{ net.Conn }

func (c partialWriteConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p[:min(8, len(p))])
	if err == nil {
		err = syscall.ECONNRESET
	}
	return n, err
}

func TestH1PartialTransmissionAndPreSendControls(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()
	cl := retryTestClient(t, s, nil)
	dial := cl.transport.DialContext
	var connected, headers atomic.Bool
	cl.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if connected.Swap(true) {
			return nil, syscall.ECONNREFUSED
		}
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return partialWriteConn{conn}, nil
	}
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{WroteHeaders: func() { headers.Store(true) }})
	request := h1Post(t, ctx, s.URL, false)
	request.Header.Set("X-Fixture-Large", strings.Repeat("x", 16<<10))
	if _, err := cl.Do(request); !errors.Is(err, ErrAmbiguousWrite) || headers.Load() {
		t.Fatalf("partial transmission without WroteHeaders: %v, headers=%v", err, headers.Load())
	}
	if _, err := cl.Do(h1Post(t, t.Context(), s.URL, false)); !errors.Is(err, ErrTransport) || errors.Is(err, ErrAmbiguousWrite) {
		t.Fatalf("pre-send dial failure incorrectly classified: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		req   *http.Request
		want  error
		keyed bool
	}{
		{h1Post(t, ctx, s.URL, false), context.Canceled, false},
		{h1Post(t, t.Context(), "https://different.invalid", false), ErrOrigin, false},
		{h1Post(t, t.Context(), s.URL, false), ErrIdempotency, true},
	} {
		var err error
		if tc.keyed {
			_, err = cl.DoIdempotent(tc.req)
		} else {
			_, err = cl.Do(tc.req)
		}
		if !errors.Is(err, tc.want) || errors.Is(err, ErrAmbiguousWrite) {
			t.Fatalf("local rejection should not be ambiguous, want %v: %v", tc.want, err)
		}
	}
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer tlsServer.Close()
	tlsClient := newTestClient(t, DefaultConfig(tlsServer.URL))
	if _, err := tlsClient.Do(h1Post(t, t.Context(), tlsServer.URL, false)); !errors.Is(err, ErrTLS) || errors.Is(err, ErrAmbiguousWrite) {
		t.Fatalf("pre-send untrusted certificate incorrectly classified: %v", err)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		req, _ := http.NewRequestWithContext(t.Context(), method, s.URL, nil)
		if _, err := cl.Do(req); !errors.Is(err, ErrTransport) || errors.Is(err, ErrAmbiguousWrite) {
			t.Errorf("safe method %s: %v", method, err)
		}
	}
}

func TestH1LaterTLSHandshakeFailure(t *testing.T) {
	var writes, dials atomic.Int32
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		writes.Add(1)
		h1Disconnect(t, w)
	}))
	defer secure.Close()
	untrusted := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("second connection must fail before HTTP transmission")
	}))
	untrusted.Start() // Sending plain HTTP to this fixture is not permitted by the TLS client.
	defer untrusted.Close()
	cfg := DefaultConfig(secure.URL)
	ca := filepath.Join(t.TempDir(), "fixture-root.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.TLS.RootCAFile = ca
	cfg.Retry = RetryPolicy{MaxAttempts: 2, MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond}
	cl := newTestClient(t, cfg)
	dial := cl.transport.DialContext
	cl.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 2 {
			addr = untrusted.Listener.Addr().String()
		}
		return dial(ctx, network, addr)
	}
	res, err := cl.DoIdempotent(h1Post(t, t.Context(), secure.URL, true))
	if res != nil {
		_ = res.Body.Close()
	}
	if !errors.Is(err, ErrTLS) || !errors.Is(err, ErrAmbiguousWrite) || writes.Load() != 1 || dials.Load() != 2 {
		t.Fatalf("later handshake: dials=%d writes=%d err=%v", dials.Load(), writes.Load(), err)
	}
}

func TestH1CancelAndCloseAfterResponseHeaders(t *testing.T) {
	for _, closeClient := range []bool{false, true} {
		t.Run(fmt.Sprint(closeClient), func(t *testing.T) {
			var wires atomic.Int32
			drained := make(chan struct{})
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
				if wires.Add(1) == 1 {
					h1Disconnect(t, w)
					return
				}
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				close(drained)
			}))
			defer s.Close()
			cl := retryTestClient(t, s, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			res, err := cl.DoIdempotent(h1Post(t, ctx, s.URL, true))
			if err != nil || !HasAmbiguousWriteOutcome(res) {
				t.Fatalf("prior uncertainty missing after response headers: %v", err)
			}
			defer res.Body.Close()
			done := make(chan error, 1)
			go func() { _, err := io.ReadAll(res.Body); done <- err }()
			expected := error(context.Canceled)
			if closeClient {
				expected = ErrClosed
				cl.Close()
			} else {
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, expected) || !errors.Is(err, ErrAmbiguousWrite) {
					t.Errorf("want %v and ambiguity: %v", expected, err)
				}
			case <-time.After(time.Second):
				t.Fatal("response body read did not stop")
			}
			select {
			case <-drained:
				if len(cl.inflight) != 0 {
					t.Error("admission not released")
				}
			case <-time.After(time.Second):
				t.Fatal("upstream handler did not stop")
			}
		})
	}
}
