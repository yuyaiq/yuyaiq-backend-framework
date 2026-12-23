package svchttp

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	perfPayload     = `{"status":"ok"}`
	perfConcurrency = 8
	perfResponses   = 320
)

type perfFixture struct {
	*httptest.Server
	hits        atomic.Int64
	connections atomic.Int64
	healthy     atomic.Bool
	failures    atomic.Int64
}

// Includes one actual, local socket hop, HTTP parsing, status and small body.
// Neither the successful profiles nor this outage fixture use external hosts.
func newPerfFixture(t testing.TB) *perfFixture {
	t.Helper()
	f := &perfFixture{}
	f.healthy.Store(true)
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/work" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		failed := !f.healthy.Load()
		for remaining := f.failures.Load(); remaining > 0; remaining = f.failures.Load() {
			if f.failures.CompareAndSwap(remaining, remaining-1) {
				failed = true
				break
			}
		}
		if failed {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = io.WriteString(w, perfPayload)
	}))
	f.Server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			f.connections.Add(1)
		}
	}
	f.Start()
	t.Cleanup(f.Close)
	return f
}

func perfConfig(origin string) Config {
	cfg := DefaultConfig(origin)
	cfg.AllowLoopbackHTTP = true
	cfg.DialTimeout = 200 * time.Millisecond
	cfg.TLSHandshakeTimeout = 200 * time.Millisecond
	cfg.ResponseHeaderTimeout = 300 * time.Millisecond
	cfg.AttemptTimeout = 500 * time.Millisecond
	cfg.TotalTimeout = 2 * time.Second
	cfg.MaxConnsPerHost = perfConcurrency
	cfg.MaxIdleConns = perfConcurrency
	cfg.MaxInFlight = perfConcurrency
	cfg.MaxResponseBytes = 4 << 10
	return cfg
}

type perfProfile struct {
	name   string
	native bool
	retry  bool
	hook   bool
}

var perfProfiles = []perfProfile{
	{name: "P00_native_net_http", native: true},
	{name: "P01_svchttp_no_retry"},
	{name: "P02_svchttp_explicit_retry", retry: true},
	{name: "P03_svchttp_operational_hook", hook: true},
}

type profiledRequest struct {
	do           func(*http.Request) (*http.Response, error)
	events       atomic.Int64
	nativeBudget time.Duration
	url          string
	maxBody      int64
}

func newProfiledRequest(t testing.TB, fixture *perfFixture, profile perfProfile) *profiledRequest {
	t.Helper()
	cfg := perfConfig(fixture.URL)
	p := &profiledRequest{url: fixture.URL + "/work", maxBody: int64(cfg.MaxResponseBytes)}
	if profile.native {
		dialer := &net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second}
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		tr := &http.Transport{
			Protocols:              protocols,
			DialContext:            dialer.DialContext,
			TLSHandshakeTimeout:    cfg.TLSHandshakeTimeout,
			ResponseHeaderTimeout:  cfg.ResponseHeaderTimeout,
			MaxConnsPerHost:        cfg.MaxConnsPerHost,
			MaxIdleConnsPerHost:    cfg.MaxIdleConns,
			MaxIdleConns:           cfg.MaxIdleConns,
			IdleConnTimeout:        60 * time.Second,
			MaxResponseHeaderBytes: maxHeaderBytes,
			DisableCompression:     true,
		}
		t.Cleanup(tr.CloseIdleConnections)
		cl := &http.Client{Transport: tr, Timeout: cfg.TotalTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		p.do = cl.Do
		p.nativeBudget = cfg.AttemptTimeout
		return p
	}
	if profile.retry {
		cfg.Retry = RetryPolicy{MaxAttempts: 2, MinBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond}
	}
	if profile.hook {
		// This is just an explicit native operational callback, not the OTel SDK.
		cfg.Observe = func(_ context.Context, _ Event) { p.events.Add(1) }
	}
	cl, err := New(cfg)
	if err != nil {
		t.Fatalf("could not construct performance profile: %v", err)
	}
	t.Cleanup(cl.Close)
	p.do = cl.Do
	if profile.retry {
		p.do = cl.DoIdempotent
	}
	return p
}

func (p *profiledRequest) run(ctx context.Context) (int, error) {
	if p.nativeBudget != 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.nativeBudget)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := p.do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	// The equivalently bounded native baseline and svchttp consumer both
	// complete and validate the same application-level response payload.
	data, err := io.ReadAll(io.LimitReader(resp.Body, p.maxBody+1))
	if err != nil {
		return 0, err
	}
	if string(data) != perfPayload {
		return 0, fmt.Errorf("invalid performance fixture payload")
	}
	return resp.StatusCode, nil
}

func BenchmarkServiceHTTPProfiles(b *testing.B) {
	for _, profile := range perfProfiles {
		b.Run(profile.name, func(b *testing.B) {
			f := newPerfFixture(b)
			p := newProfiledRequest(b, f, profile)
			if status, err := p.run(b.Context()); err != nil || status != http.StatusOK {
				b.Fatalf("profile warmup: status=%d err=%v", status, err)
			}
			hits, conns, events := f.hits.Load(), f.connections.Load(), p.events.Load()
			b.ReportAllocs()
			for b.Loop() {
				if status, err := p.run(b.Context()); err != nil || status != http.StatusOK {
					b.Fatalf("profile request: status=%d err=%v", status, err)
				}
			}
			wire := f.hits.Load() - hits
			cold := f.connections.Load() - conns
			if wire != int64(b.N) {
				b.Fatalf("unexpected wire calls: %d for %d operations", wire, b.N)
			}
			b.ReportMetric(float64(wire)/float64(b.N), "wire/op")
			b.ReportMetric(float64(cold)/float64(b.N), "new_conn/op")
			b.ReportMetric(float64(p.events.Load()-events)/float64(b.N), "hooks/op")
		})
	}
}

func perfNearestRank(sorted []time.Duration, q int) time.Duration {
	return sorted[(len(sorted)*q+99)/100-1]
}

func TestServiceHTTPProfileLatency(t *testing.T) {
	for _, profile := range perfProfiles {
		t.Run(profile.name, func(t *testing.T) {
			f := newPerfFixture(t)
			p := newProfiledRequest(t, f, profile)
			if status, err := p.run(t.Context()); err != nil || status != http.StatusOK {
				t.Fatalf("profile warmup: status=%d err=%v", status, err)
			}
			hits, conns, events := f.hits.Load(), f.connections.Load(), p.events.Load()
			latencies := make([]time.Duration, perfResponses)
			var fresh, reused atomic.Int64
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				if info.Reused {
					reused.Add(1)
				} else {
					fresh.Add(1)
				}
			}})
			start := make(chan struct{})
			var wg sync.WaitGroup
			failed := make(chan error, perfResponses)
			for worker := range perfConcurrency {
				wg.Go(func() {
					<-start
					for i := worker; i < perfResponses; i += perfConcurrency {
						began := time.Now()
						status, err := p.run(ctx)
						latencies[i] = time.Since(began)
						if err != nil || status != http.StatusOK {
							failed <- fmt.Errorf("latency sample status=%d err=%v", status, err)
						}
					}
				})
			}
			began := time.Now()
			close(start)
			wg.Wait()
			elapsed := time.Since(began)
			close(failed)
			if err := <-failed; err != nil {
				t.Fatal(err)
			}
			wire := f.hits.Load() - hits
			cold := f.connections.Load() - conns
			hooks := p.events.Load() - events
			var wantHooks int64
			if profile.hook {
				wantHooks = perfResponses
			}
			if wire != perfResponses || hooks != wantHooks || fresh.Load()+reused.Load() != wire || reused.Load() <= 0 {
				t.Fatalf("unexpected profile counters: wire=%d hooks=%d new=%d reused=%d", wire, hooks, fresh.Load(), reused.Load())
			}
			slices.Sort(latencies)
			t.Logf("PERF profile=%s samples=%d concurrency=%d p50=%s p95=%s p99=%s throughput_rps=%.0f wire=%d accepted_connections=%d new_trips=%d reused_trips=%d hook_events=%d",
				profile.name, perfResponses, perfConcurrency, perfNearestRank(latencies, 50), perfNearestRank(latencies, 95), perfNearestRank(latencies, 99),
				float64(perfResponses)/elapsed.Seconds(), wire, cold, fresh.Load(), reused.Load(), hooks)
		})
	}
}

// A finite, real transient distinguishes explicit retries from unrequested
// retries. Sustained failure also proves the two-attempt physical cap.
func TestServiceHTTPRetryWireOutcomes(t *testing.T) {
	cases := []struct {
		name     string
		retry    bool
		failures int64
		status   int
		wire     int64
	}{
		{"retry_not_requested", false, 1, http.StatusServiceUnavailable, 1},
		{"retry_success", true, 1, http.StatusOK, 2},
		{"retry_exhausted", true, 3, http.StatusServiceUnavailable, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPerfFixture(t)
			f.failures.Store(tc.failures)
			p := newProfiledRequest(t, f, perfProfile{name: tc.name, retry: tc.retry, hook: true})
			got, err := p.run(t.Context())
			wire, events := f.hits.Load(), p.events.Load()
			if err != nil || got != tc.status || wire != tc.wire || events != wire {
				t.Fatalf("unexpected outcome: status=%d wire=%d hooks=%d err=%v", got, wire, events, err)
			}
			t.Logf("RETRY case=%s status=%d physical_wire_hits=%d hook_events=%d", tc.name, got, wire, events)
		})
	}
}

func TestServiceHTTPOutageRecoveryCounterfactual(t *testing.T) {
	const (
		healthySlot = 8
		slots       = 12
		tick        = 15 * time.Millisecond
	)
	type result struct {
		failed, skipped, recoverySlot int
		recoveryDelay                 time.Duration
		failureHits, wire             int64
	}
	run := func(t *testing.T, cooldown bool) result {
		t.Helper()
		f := newPerfFixture(t)
		p := newProfiledRequest(t, f, perfProfiles[2])
		if status, err := p.run(t.Context()); err != nil || status != http.StatusOK {
			t.Fatalf("profile warmup: status=%d err=%v", status, err)
		}
		baseline := f.hits.Load()
		f.healthy.Store(false)
		now := time.Now()
		var healthyAt time.Time
		nextProbe := 0
		out := result{recoverySlot: -1}
		for slot := 0; slot < slots; slot++ {
			at := now.Add(time.Duration(slot) * tick)
			timer := time.NewTimer(time.Until(at))
			select {
			case <-timer.C:
			case <-t.Context().Done():
				timer.Stop()
				t.Fatal("outage experiment canceled")
			}
			if slot == healthySlot {
				out.failureHits = f.hits.Load() - baseline
				f.healthy.Store(true)
				healthyAt = time.Now()
			}
			// Diagnostic only: after three consecutive failures, probe
			// every fourth slot. This policy is not product client code.
			if cooldown && slot < nextProbe {
				out.skipped++
				continue
			}
			status, err := p.run(t.Context())
			if err != nil {
				t.Fatalf("controlled upstream response failed: %v", err)
			}
			if slot < healthySlot {
				if status != http.StatusServiceUnavailable {
					t.Fatalf("wanted HTTP 503, got %d", status)
				}
				out.failed++
				if cooldown && out.failed >= 3 {
					nextProbe = slot + 4
				}
				continue
			}
			if status != http.StatusOK {
				t.Fatalf("wanted real recovery response, got %d", status)
			}
			out.recoverySlot = slot
			out.recoveryDelay = time.Since(healthyAt)
			out.wire = f.hits.Load() - baseline
			return out
		}
		t.Fatal("no real upstream success within the recovery window")
		return out
	}
	base := run(t, false)
	sim := run(t, true)
	t.Logf("OUTAGE profile=bounded_retry logical_failures=%d skipped=%d failed_wire_hits=%d wire_to_recovery=%d recovery_slot=%d recovery_after_healthy=%s",
		base.failed, base.skipped, base.failureHits, base.wire, base.recoverySlot, base.recoveryDelay)
	t.Logf("OUTAGE profile=test_only_cooldown_counters logical_failures=%d skipped=%d failed_wire_hits=%d wire_to_recovery=%d recovery_slot=%d recovery_after_healthy=%s",
		sim.failed, sim.skipped, sim.failureHits, sim.wire, sim.recoverySlot, sim.recoveryDelay)
	if base.recoverySlot != healthySlot || sim.recoverySlot <= base.recoverySlot || sim.skipped == 0 ||
		base.failureHits != int64(base.failed*2) || sim.failureHits != int64(sim.failed*2) ||
		sim.failureHits >= base.failureHits || base.wire != base.failureHits+1 || sim.wire != sim.failureHits+1 {
		t.Fatal("counterfactual did not demonstrate a measurable traffic vs recovery trade-off")
	}
	t.Log("BREAKER_DEFERRED measured bounded-retry recovery versus traffic saved and delayed recovery by a test-only cooldown; no production breaker implemented")
}
