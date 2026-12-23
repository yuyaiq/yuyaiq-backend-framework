package otelx

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	metricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	datapb "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

const (
	traceID          = "4bf92f3577b34da6a3ce929d0e0e4736"
	parentID         = "00f067aa0ba902b7"
	validParent      = "00-" + traceID + "-" + parentID + "-01"
	sensitiveFixture = "ybf-private-fixture-9c4ac"
)

type received struct {
	path   string
	body   []byte
	header http.Header
}

func configFor(endpoint string) Config {
	cfg := DefaultConfig("orders")
	cfg.Version, cfg.Environment, cfg.Endpoint = "v1", "lab", endpoint
	cfg.SampleRate = 1
	cfg.ExportTimeout = 150 * time.Millisecond
	cfg.ExportInterval = 200 * time.Millisecond
	cfg.ShutdownTimeout = 750 * time.Millisecond
	cfg.QueueSize, cfg.BatchSize = 8, 1
	return cfg
}

func TestOTLPWireExportsTracesAndMetrics(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization="+sensitiveFixture+",Cookie="+sensitiveFixture)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_HEADERS", "Authorization="+sensitiveFixture)
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_HEADERS", "Cookie="+sensitiveFixture)
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "trace.sensitiveFixture="+sensitiveFixture)
	inbox := make(chan received, 16)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(400)
			return
		}
		select {
		case inbox <- received{r.URL.Path, body, r.Header.Clone()}:
		default:
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	}))
	defer collector.Close()
	cfg := configFor(collector.URL)
	cfg.TrustRemote = func(r *http.Request) bool { return r.RemoteAddr == "trusted-peer" }
	type idsKey struct{}
	cfg.TraceContext = func(ctx context.Context, traceID, spanID string) context.Context {
		return context.WithValue(ctx, idsKey{}, [2]string{traceID, spanID})
	}
	tel, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tel.Shutdown(context.Background())
	req := httptest.NewRequest("GET", "/orders/42517?credential="+sensitiveFixture, strings.NewReader(sensitiveFixture))
	req.RemoteAddr = "trusted-peer"
	req.Header.Set("Traceparent", validParent)
	req.Header.Set("Tracestate", "sensitiveFixture="+sensitiveFixture)
	req.Header.Set("Baggage", "sensitiveFixture="+sensitiveFixture)
	req.Header.Set("Authorization", "Bearer "+sensitiveFixture)
	req.Header.Set("Cookie", sensitiveFixture)
	observed, done := tel.Start(req, "GET", "/orders/{id}")
	id := trace.SpanContextFromContext(observed.Context())
	if !id.IsValid() || id.TraceID().String() != traceID || id.SpanID().String() == parentID {
		t.Fatalf("expected child server span, got %+v", id)
	}
	if observed.Context().Value(idsKey{}) != [2]string{traceID, id.SpanID().String()} {
		t.Fatal("context injector did not receive the local span IDs")
	}
	out := req.Header.Clone()
	tel.Inject(observed.Context(), out)
	if out.Get("Traceparent") != "00-"+traceID+"-"+id.SpanID().String()+"-01" || out.Get("Tracestate") != "" ||
		out.Get("Baggage") != "" {
		t.Fatalf("unexpected outgoing propagation: traceparent=%q", out.Get("Traceparent"))
	}
	done(201, 20*time.Millisecond, "ok")
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	var traced, counted, timed bool
	for {
		select {
		case r := <-inbox:
			if r.header.Get("Content-Type") != "application/x-protobuf" || r.header.Get("Authorization") != "" ||
				r.header.Get("Cookie") != "" || strings.Contains(string(r.body), sensitiveFixture) ||
				strings.Contains(string(r.body), "42517") {
				t.Fatalf("unsafe OTLP request to %s: content-type=%q auth=%t cookie=%t sensitiveFixture=%t rawID=%t", r.path, r.header.Get("Content-Type"), r.header.Get("Authorization") != "", r.header.Get("Cookie") != "", strings.Contains(string(r.body), sensitiveFixture), strings.Contains(string(r.body), "42517"))
			}
			switch r.path {
			case "/v1/traces":
				var msg tracepb.ExportTraceServiceRequest
				if err := proto.Unmarshal(r.body, &msg); err != nil {
					t.Fatal(err)
				}
				for _, resource := range msg.ResourceSpans {
					for _, scope := range resource.ScopeSpans {
						for _, span := range scope.Spans {
							if span.Name != "GET /orders/{id}" || hex.EncodeToString(span.TraceId) != traceID ||
								hex.EncodeToString(span.ParentSpanId) != parentID ||
								hex.EncodeToString(span.SpanId) != id.SpanID().String() {
								t.Fatalf("unexpected OTLP span %v", span)
							}
							traced = true
						}
					}
				}
			case "/v1/metrics":
				var msg metricpb.ExportMetricsServiceRequest
				if err := proto.Unmarshal(r.body, &msg); err != nil {
					t.Fatal(err)
				}
				for _, resource := range msg.ResourceMetrics {
					for _, scope := range resource.ScopeMetrics {
						for _, m := range scope.Metrics {
							switch m.Name {
							case "ybf.http.server.requests":
								for _, p := range m.GetSum().GetDataPoints() {
									if len(p.Attributes) != 3 || len(p.Exemplars) != 0 || p.GetAsInt() != 1 {
										t.Fatalf("unexpected counter data point %v", p)
									}
									attrs := map[string]string{}
									for _, a := range p.Attributes {
										attrs[a.Key] = a.Value.GetStringValue()
									}
									if attrs["http.route"] != "/orders/{id}" || attrs["http.request.method"] != "GET" ||
										attrs["ybf.http.status_class"] != "2xx" {
										t.Fatalf("unbounded or wrong dimensions %v", attrs)
									}
									counted = true
								}
							case "http.server.request.duration":
								for _, p := range m.GetHistogram().GetDataPoints() {
									if len(p.Attributes) != 3 || len(p.Exemplars) != 0 || p.Count != 1 || p.GetSum() != 0.020 {
										t.Fatalf("unexpected histogram data point %v", p)
									}
									timed = true
								}
							}
						}
					}
				}
			default:
				t.Fatalf("unexpected receiver path %q", r.path)
			}
		default:
			if !traced || !counted || !timed || tel.ExportFailures() != 0 {
				t.Fatalf("missing wire data: span=%v count=%v duration=%v errors=%d", traced, counted, timed, tel.ExportFailures())
			}
			return
		}
	}
}

func TestRemoteTrustAndSampling(t *testing.T) {
	for _, tc := range []struct {
		name       string
		trust      bool
		headers    []string
		wantRemote bool
		wantSample bool
		rate       float64
	}{
		{"public forged sampled", false, []string{validParent}, false, false, 0},
		{"trusted sampled", true, []string{validParent}, true, true, 0},
		{"trusted invalid zero trace", true, []string{"00-" + strings.Repeat("0", 32) + "-" + parentID + "-01"}, false, false, 0},
		{"duplicate parent rejected", true, []string{validParent, validParent}, false, false, 0},
		{"root sampler enabled", false, nil, false, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := configFor("")
			cfg.SampleRate = tc.rate
			if tc.trust {
				cfg.TrustRemote = func(*http.Request) bool { return true }
			}
			otel, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer otel.Shutdown(context.Background())
			req := httptest.NewRequest("GET", "/", nil)
			for _, header := range tc.headers {
				req.Header.Add("Traceparent", header)
			}
			r, end := otel.Start(req, "GET", "/")
			defer end(200, 0, "ok")
			sc := trace.SpanContextFromContext(r.Context())
			if !sc.IsValid() || (sc.TraceID().String() == traceID) != tc.wantRemote || sc.IsSampled() != tc.wantSample {
				t.Fatalf("unexpected context %v", sc)
			}
		})
	}
}

func TestExplicitProvidersRemainOwnedByCaller(t *testing.T) {
	spans := tracetest.NewSpanRecorder()
	tracer := sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSpanProcessor(spans))
	defer tracer.Shutdown(context.Background())
	meter := sdkmetric.NewMeterProvider()
	defer meter.Shutdown(context.Background())
	tel, err := NewWithProviders(DefaultConfig("orders"), tracer, meter)
	if err != nil {
		t.Fatal(err)
	}
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	r, end := tel.Start(httptest.NewRequest("GET", "/", nil), "GET", "/")
	id := trace.SpanContextFromContext(r.Context()).SpanID()
	end(503, 0, "ok")
	if ended := spans.Ended(); len(ended) != 1 || ended[0].SpanContext().SpanID() != id {
		t.Fatalf("explicit provider did not record span %v", ended)
	}
}

func TestCollectorFailuresDoNotChangeHTTPResponse(t *testing.T) {
	for _, mode := range []string{"absent", "slow", "500"} {
		t.Run(mode, func(t *testing.T) {
			hits := new(atomic.Int32)
			collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if mode == "slow" {
					select {
					case <-r.Context().Done():
					case <-time.After(2 * time.Second):
					}
					return
				}
				http.Error(w, sensitiveFixture, http.StatusInternalServerError)
			}))
			if mode == "absent" {
				collector.Close()
			} else {
				defer collector.Close()
			}
			cfg := configFor(collector.URL)
			cfg.ExportTimeout, cfg.ExportInterval = 35*time.Millisecond, 45*time.Millisecond
			cfg.ShutdownTimeout = 250 * time.Millisecond
			tel, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprint(w, "created")
			})
			run := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r, end := tel.Start(r, "GET", "/orders/{id}")
				next.ServeHTTP(w, r)
				end(201, 0, "ok")
			})
			for range 24 {
				res := httptest.NewRecorder()
				run.ServeHTTP(res, httptest.NewRequest("GET", "/orders/123", nil))
				if res.Code != 201 || res.Body.String() != "created" {
					t.Fatalf("collector altered HTTP response: %d", res.Code)
				}
			}
			if mode != "absent" {
				limit := time.After(500 * time.Millisecond)
				for hits.Load() == 0 {
					select {
					case <-limit:
						t.Fatal("collector did not receive a request")
					case <-time.After(time.Millisecond):
					}
				}
			}
			start := time.Now()
			if err := tel.Shutdown(context.Background()); err != nil && strings.Contains(err.Error(), sensitiveFixture) {
				t.Fatal("collector diagnostic escaped shutdown")
			}
			if time.Since(start) > time.Second || tel.ExportFailures() == 0 {
				t.Fatalf("unbounded or invisible exporter failure: %s / %d", time.Since(start), tel.ExportFailures())
			}
		})
	}
}

func TestConfigRejectsUnsafeOriginsWithoutEcho(t *testing.T) {
	for _, endpoint := range []string{"https://user:" + sensitiveFixture + "@collector", "https://collector?key=" + sensitiveFixture,
		"http://example.invalid", "http://localhost:4318", "https://collector/path", "https://collector:0"} {
		cfg := configFor(endpoint)
		_, err := New(t.Context(), cfg)
		if err == nil || strings.Contains(err.Error(), sensitiveFixture) {
			t.Fatalf("expected sanitized endpoint error, got %v", err)
		}
	}
}

func TestShutdownHonorsCallerBudgetWithPendingExport(t *testing.T) {
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer collector.Close()
	defer close(release)
	cfg := configFor(collector.URL)
	cfg.ExportTimeout = 5 * time.Second
	cfg.ExportInterval = 6 * time.Second
	tel, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, end := tel.Start(httptest.NewRequest("GET", "/", nil), "GET", "/")
	end(200, 0, "ok")
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("did not start export")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := tel.Shutdown(ctx); err == nil {
		t.Fatal("expected deliberate shutdown deadline to be reported")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("caller deadline exceeded: %s", elapsed)
	}
}

func TestHTTPDurationHistogramOTLP(t *testing.T) {
	inbox := make(chan []byte, 4)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-protobuf" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/v1/metrics" {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			select {
			case inbox <- body:
			default:
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	cfg := configFor(collector.URL)
	cfg.ExportTimeout, cfg.ExportInterval, cfg.ShutdownTimeout = time.Second, 30*time.Second, 2*time.Second
	tel, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tel.Shutdown(context.Background())

	ms, ns := time.Millisecond, time.Nanosecond
	for _, latency := range []time.Duration{
		ms, 5*ms - ns, 5 * ms, 5*ms + ns, 20 * ms,
		100*ms - ns, 100 * ms, 100*ms + ns, 250*ms - ns, 250 * ms, 250*ms + ns,
		800 * ms, 2 * time.Second, 10*time.Second - ns, 10 * time.Second, 10*time.Second + ns, 12 * time.Second,
	} {
		req := httptest.NewRequest(http.MethodGet, "/orders/42517?credential="+sensitiveFixture, nil)
		req.Header.Set("Authorization", "Bearer "+sensitiveFixture)
		req.Header.Set("Cookie", sensitiveFixture)
		_, finish := tel.Start(req, "GET", "/orders/{id}")
		finish(200, latency, "ok")
	}
	if err := tel.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(inbox) != 1 || tel.ExportFailures() != 0 {
		t.Fatalf("expected one OTLP metrics payload, got %d; export failures %d", len(inbox), tel.ExportFailures())
	}
	wire := <-inbox
	if strings.Contains(string(wire), sensitiveFixture) || strings.Contains(string(wire), "42517") {
		t.Fatal("unexpected request data on OTLP wire")
	}
	var msg metricpb.ExportMetricsServiceRequest
	if err := proto.Unmarshal(wire, &msg); err != nil {
		t.Fatal(err)
	}
	var point *datapb.HistogramDataPoint
	for _, resource := range msg.ResourceMetrics {
		for _, scope := range resource.ScopeMetrics {
			for _, metric := range scope.Metrics {
				if metric.Name != "http.server.request.duration" {
					continue
				}
				points := metric.GetHistogram().GetDataPoints()
				if metric.Unit != "s" || len(points) != 1 || point != nil {
					t.Fatalf("expected a single seconds histogram, got unit %q and %d points", metric.Unit, len(points))
				}
				point = points[0]
			}
		}
	}
	if point == nil {
		t.Fatal("http.server.request.duration not received")
	}

	// An independent, hand-checked oracle: buckets are (previous, bound];
	// a latency exactly at 5ms, 100ms, 250ms, or 10s stays in that bucket.
	wantBounds := []float64{.005, .01, .025, .05, .075, .1, .25, .5, .75, 1, 2.5, 5, 7.5, 10}
	wantCounts := []uint64{3, 1, 1, 0, 0, 2, 3, 1, 0, 1, 1, 0, 0, 2, 2}
	const wantCount, wantSum = 17, 45.886
	t.Logf("decoded OTLP: metric=http.server.request.duration unit=s bounds=%v buckets=%v count=%d sum=%.12g exemplars=%d",
		point.ExplicitBounds, point.BucketCounts, point.Count, point.GetSum(), len(point.Exemplars))
	if !slices.Equal(point.ExplicitBounds, wantBounds) {
		t.Fatalf("HTTP duration bounds mismatch: got %v, want %v", point.ExplicitBounds, wantBounds)
	}
	if len(point.BucketCounts) != len(point.ExplicitBounds)+1 || !slices.Equal(point.BucketCounts, wantCounts) {
		t.Fatalf("HTTP duration bucket counts mismatch: got %v, want %v", point.BucketCounts, wantCounts)
	}
	if point.Count != wantCount || point.Sum == nil || math.Abs(point.GetSum()-wantSum) > 1e-12 {
		t.Fatalf("distribution count/sum mismatch: got %d / %.15g, want %d / %.15g", point.Count, point.GetSum(), wantCount, wantSum)
	}
	attrs := make(map[string]string, len(point.Attributes))
	for _, a := range point.Attributes {
		attrs[a.Key] = a.Value.GetStringValue()
	}
	wantAttrs := map[string]string{"http.request.method": "GET", "http.route": "/orders/{id}", "ybf.http.status_class": "2xx"}
	if len(point.Attributes) != len(wantAttrs) || !maps.Equal(attrs, wantAttrs) || len(point.Exemplars) != 0 {
		t.Fatal("unexpected dimensions or exemplars on exported duration histogram")
	}
}

func TestExternalProviderHTTPDurationViewTakesPrecedence(t *testing.T) {
	ownedBounds := []float64{.02, 1}
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader), sdkmetric.WithView(sdkmetric.NewView(
		sdkmetric.Instrument{Name: "http.server.request.duration"},
		sdkmetric.Stream{Aggregation: sdkmetric.AggregationExplicitBucketHistogram{Boundaries: ownedBounds}},
	)))
	defer meter.Shutdown(context.Background())
	tracer := sdktrace.NewTracerProvider()
	defer tracer.Shutdown(context.Background())
	tel, err := NewWithProviders(DefaultConfig("orders"), tracer, meter)
	if err != nil {
		t.Fatal(err)
	}
	_, finish := tel.Start(httptest.NewRequest(http.MethodGet, "/", nil), "GET", "/")
	finish(200, 20*time.Millisecond, "ok")
	var data metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &data); err != nil {
		t.Fatal(err)
	}
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "http.server.request.duration" {
				continue
			}
			h, ok := m.Data.(metricdata.Histogram[float64])
			if !ok || len(h.DataPoints) != 1 || !slices.Equal(h.DataPoints[0].Bounds, ownedBounds) ||
				!slices.Equal(h.DataPoints[0].BucketCounts, []uint64{1, 0, 0}) {
				t.Fatal("the injected provider's View did not take precedence")
			}
			t.Logf("injected provider View: bounds=%v buckets=%v", h.DataPoints[0].Bounds, h.DataPoints[0].BucketCounts)
			return
		}
	}
	t.Fatal("injected provider did not collect an HTTP duration histogram")
}
