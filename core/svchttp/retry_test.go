package svchttp

import (
	"context"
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

func TestRetryStatusAndPolicyBounds(t *testing.T) {
	statuses := map[int]bool{408: true, 429: true, 502: true, 503: true, 504: true}
	for status := range 600 {
		if got := retryStatus(status); got != statuses[status] {
			t.Errorf("retryStatus(%d)=%v", status, got)
		}
	}
	for _, tc := range []struct {
		p     RetryPolicy
		valid bool
	}{
		{RetryPolicy{}, true},
		{RetryPolicy{MaxAttempts: 1}, true},
		{RetryPolicy{MaxAttempts: 8, MinBackoff: time.Nanosecond, MaxBackoff: time.Minute}, true},
		{RetryPolicy{MaxAttempts: 9, MinBackoff: time.Millisecond, MaxBackoff: time.Second}, false},
		{RetryPolicy{MaxAttempts: 3}, false},
		{RetryPolicy{MaxAttempts: 3, MinBackoff: time.Second, MaxBackoff: time.Millisecond}, false},
		{RetryPolicy{MaxAttempts: 3, MinBackoff: -1, MaxBackoff: time.Second}, false},
		{RetryPolicy{MaxAttempts: 3, MinBackoff: time.Millisecond, MaxBackoff: time.Minute + 1}, false},
	} {
		if got := tc.p.valid(); got != tc.valid {
			t.Errorf("policy %+v: valid=%v, want %v", tc.p, got, tc.valid)
		}
	}
}

func TestRetryDelayHonorsServerMinimumAndBoundsFullJitter(t *testing.T) {
	now := time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)
	p := RetryPolicy{MaxAttempts: 5, MinBackoff: 10 * time.Millisecond, MaxBackoff: 3 * time.Second}
	for _, tc := range []struct {
		value string
		want  time.Duration
		ok    bool
	}{
		{"0", 0, true}, {" 2\t", 2 * time.Second, true}, {"3", 3 * time.Second, true}, {"4", 4 * time.Second, false},
		{"99999999999999999999999999999999", time.Duration(1<<63 - 1), false},
		{now.Add(2 * time.Second).Format(http.TimeFormat), 2 * time.Second, true},
		{now.Add(4 * time.Second).Format(http.TimeFormat), 4 * time.Second, false},
		{now.Add(-2 * time.Second).Format(http.TimeFormat), 0, true},
	} {
		if got, ok := p.delay(1, tc.value, now); got != tc.want || ok != tc.ok {
			t.Errorf("delay(%q)=%v,%v want %v,%v", tc.value, got, ok, tc.want, tc.ok)
		}
	}
	capped := RetryPolicy{MaxAttempts: 8, MinBackoff: 10 * time.Millisecond, MaxBackoff: 25 * time.Millisecond}
	for i, maxDelay := range []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 25 * time.Millisecond, 25 * time.Millisecond} {
		for _, invalid := range []string{"", "-1", "+1", "0.5", "false"} {
			for range 20 {
				delay, ok := capped.delay(i+1, invalid, now)
				if !ok || delay < 0 || delay > maxDelay {
					t.Fatalf("attempt %d invalid Retry-After %q yielded %s, %v; cap %s", i+1, invalid, delay, ok, maxDelay)
				}
			}
		}
	}
}

func retryTestClient(t *testing.T, server *httptest.Server, tune func(*Config)) *Client {
	t.Helper()
	cfg := DefaultConfig(server.URL)
	cfg.AllowLoopbackHTTP = true
	cfg.Retry = RetryPolicy{MaxAttempts: 3, MinBackoff: time.Millisecond, MaxBackoff: 4 * time.Millisecond}
	if tune != nil {
		tune(&cfg)
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func readRetryTestResponse(t *testing.T, res *http.Response) string {
	t.Helper()
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestSafeGETRetryAndStatusCap(t *testing.T) {
	for _, tc := range []struct{ status, sent, result int }{
		{408, 3, 200}, {429, 3, 200}, {502, 3, 200}, {503, 3, 200}, {504, 3, 200},
		{400, 1, 400}, {401, 1, 401}, {403, 1, 403}, {500, 1, 500},
	} {
		var hits atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) <= 2 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(tc.status)
				return
			}
			_, _ = io.WriteString(w, "done")
		}))
		t.Cleanup(server.Close)
		client := retryTestClient(t, server, nil)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/orders", nil)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body := readRetryTestResponse(t, res)
		if res.StatusCode != tc.result || int(hits.Load()) != tc.sent || (tc.result == 200 && body != "done") {
			t.Fatalf("source status %d: got code=%d requests=%d body=%q", tc.status, res.StatusCode, hits.Load(), body)
		}
	}
}

func TestExplicitIdempotencyReplaysSameBodyAndKey(t *testing.T) {
	var mu sync.Mutex
	hits, effects := 0, 0
	keys := make(map[string]bool)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		got, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || string(got) != "fixture payload" ||
			r.Header.Get("Idempotency-Key") != "fixture-key" {
			t.Error("retry did not preserve the method, key, and body")
		}
		mu.Lock()
		defer mu.Unlock()
		hits++
		key := r.Header.Get("Idempotency-Key")
		if !keys[key] {
			keys[key] = true
			effects++
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "created")
	}))
	t.Cleanup(server.Close)
	client := retryTestClient(t, server, nil)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/orders", strings.NewReader("fixture payload"))
	req.Header.Set("Idempotency-Key", "fixture-key")
	res, err := client.DoIdempotent(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readRetryTestResponse(t, res)
	mu.Lock()
	defer mu.Unlock()
	if res.StatusCode != 201 || body != "created" || hits != 2 || effects != 1 {
		t.Fatalf("unexpected replay: %d %q hits=%d effects=%d", res.StatusCode, body, hits, effects)
	}
}

func TestUnsafePostProcessedThenDisconnectedIsNotDuplicated(t *testing.T) {
	var applied atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/warm" {
			_, _ = io.WriteString(w, "ready")
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		applied.Add(1) // Simulate an upstream committing before the wire response is lost.
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	t.Cleanup(server.Close)
	client := retryTestClient(t, server, nil)
	warm, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/warm", nil)
	res, err := client.Do(warm)
	if err != nil {
		t.Fatal(err)
	}
	readRetryTestResponse(t, res)
	post, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/orders", strings.NewReader("effect"))
	res, err = client.Do(post)
	if res != nil {
		_ = res.Body.Close()
	}
	if !errors.Is(err, ErrTransport) || !errors.Is(err, ErrAmbiguousWrite) || applied.Load() != 1 {
		t.Fatalf("expected one processed POST and ambiguous transport error; got count=%d err=%v", applied.Load(), err)
	}
}

func TestRetryAfterOverCapAndCallerBudgetPreventEarlyRetry(t *testing.T) {
	for _, tc := range []struct {
		cap    time.Duration
		caller time.Duration
	}{
		{10 * time.Millisecond, 0}, {2 * time.Second, 150 * time.Millisecond},
	} {
		var count atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			count.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(server.Close)
		client := retryTestClient(t, server, func(cfg *Config) { cfg.Retry.MaxBackoff = tc.cap })
		ctx := t.Context()
		if tc.caller != 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, tc.caller)
			defer cancel()
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/orders", nil)
		before := time.Now()
		res, err := client.Do(req)
		if res != nil {
			defer res.Body.Close()
			if res.StatusCode != 503 {
				t.Fatalf("unexpected HTTP %d", res.StatusCode)
			}
		}
		if res == nil && err == nil {
			t.Fatal("neither result nor error")
		}
		if got, elapsed := count.Load(), time.Since(before); got != 1 || elapsed >= 900*time.Millisecond {
			t.Fatalf("retried early or exceeded budget: calls=%d elapsed=%s", got, elapsed)
		}
	}
}

func TestExplicitIdempotencyRejectsAnUnrecreatableBodyBeforeSending(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	client := retryTestClient(t, server, nil)
	for _, tc := range []struct {
		name string
		body io.Reader
	}{
		{"non-recreatable stream", io.NopCloser(strings.NewReader("unstored fixture stream"))},
		{"no body", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/orders", tc.body)
			req.Header.Set("Idempotency-Key", "fixture-key")
			if req.GetBody != nil {
				t.Fatal("fixture body unexpectedly has a replay factory")
			}
			res, err := client.DoIdempotent(req)
			if res != nil {
				res.Body.Close()
			}
			if res != nil || !errors.Is(err, ErrIdempotency) || hits.Load() != 0 {
				t.Fatalf("unsafe explicit write escaped validation: count=%d err=%v", hits.Load(), err)
			}
		})
	}
}

func TestExplicitCancellationStopsRetryWait(t *testing.T) {
	backoff := make(chan struct{}, 1)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		hits.Add(1)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := retryTestClient(t, server, func(cfg *Config) {
		cfg.Retry.MaxBackoff = 2 * time.Second
		cfg.TotalTimeout = 4 * time.Second
		cfg.Observe = func(_ context.Context, event Event) {
			if event.Attempt == 1 && event.Outcome == "retry_status" {
				backoff <- struct{}{}
			}
		}
	})
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/orders", nil)
		res, err := client.Do(req)
		if res != nil {
			res.Body.Close()
		}
		done <- err
	}()
	select {
	case <-backoff:
	case <-time.After(2 * time.Second):
		t.Fatal("client never reached its first retry wait")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || hits.Load() != 1 {
			t.Fatalf("caller cancellation ignored: requests=%d err=%v", hits.Load(), err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("caller cancellation did not stop pending retry")
	}
}
