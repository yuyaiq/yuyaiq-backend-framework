package otelx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	logpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

func TestActiveAndErrorMetrics(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer meter.Shutdown(context.Background())
	tr := sdktrace.NewTracerProvider()
	defer tr.Shutdown(context.Background())
	tel, e := NewWithProviders(DefaultConfig("manual"), tr, meter)
	if e != nil {
		t.Fatal(e)
	}
	q := httptest.NewRequest("GET", "/private?query="+sensitiveFixture, nil)
	_, end := tel.Start(q, "GET", "/stable")
	var rm metricdata.ResourceMetrics
	if e := reader.Collect(t.Context(), &rm); e != nil {
		t.Fatal(e)
	}
	check := func(name string, want int64) {
		t.Helper()
		for _, s := range rm.ScopeMetrics {
			for _, m := range s.Metrics {
				if m.Name != name {
					continue
				}
				data, ok := m.Data.(metricdata.Sum[int64])
				if !ok || len(data.DataPoints) != 1 || data.DataPoints[0].Value != want {
					t.Fatal("unexpected value", name)
				}
				for _, a := range data.DataPoints[0].Attributes.ToSlice() {
					if strings.Contains(a.Value.Emit(), sensitiveFixture) {
						t.Fatal("unsafe label")
					}
				}
				return
			}
		}
		t.Fatal("missing instrument", name)
	}
	check("http.server.active_requests", 1)
	end(503, time.Millisecond, "completed")
	if e := reader.Collect(t.Context(), &rm); e != nil {
		t.Fatal(e)
	}
	check("http.server.active_requests", 0)
	check("ybf.http.server.errors", 1)
}
func TestDisabledEndpointAndLevels(t *testing.T) {
	hits := new(atomic.Int64)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(200) }))
	defer collector.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	c := DefaultConfig("local")
	c.OperationNames = []string{"operation.fixed"}
	tel, e := New(t.Context(), c)
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&b, &slog.HandlerOptions{Level: slog.LevelError}))
	ctx, end := tel.StartOperation(t.Context(), "operation.fixed")
	tel.LogOperation(ctx, logger, "operation.fixed", true)
	if b.Len() != 0 {
		t.Fatal("configured level ignored")
	}
	tel.LogOperation(ctx, logger, sensitiveFixture, false)
	tel.LogOperation(ctx, logger, "operation.fixed", false)
	end(false)
	if !strings.Contains(b.String(), "\"level\":\"ERROR\"") || strings.Contains(b.String(), sensitiveFixture) {
		t.Fatal("unsafe local operation logs")
	}
	if tel.Flush(t.Context()) != nil || tel.Shutdown(t.Context()) != nil || hits.Load() != 0 {
		t.Fatal("export used without opt-in")
	}
}
func TestRejectAmbientLogResourceAndUntrustedTLS(t *testing.T) {
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "secret="+sensitiveFixture)
	c := configFor("http://127.0.0.1:9999")
	c.RemoteLogs = true
	if _, e := New(t.Context(), c); e == nil || strings.Contains(e.Error(), sensitiveFixture) {
		t.Fatal("unsafe ambient metadata config")
	}
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
	t.Setenv("OTEL_SERVICE_NAME", "")
	accepted := new(atomic.Int64)
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { accepted.Add(1); w.WriteHeader(200) }))
	defer dest.Close()
	c.Endpoint = dest.URL
	c.OperationNames = []string{"fixed"}
	c.DisableMetrics = true
	c.DisableTraces = true
	tel, e := New(t.Context(), c)
	if e != nil {
		t.Fatal(e)
	}
	tel.LogOperation(t.Context(), nil, "fixed", true)
	_ = tel.Flush(t.Context())
	_ = tel.Shutdown(t.Context())
	if accepted.Load() != 0 || tel.ExportFailures() == 0 {
		t.Fatal("untrusted CA was accepted or not recorded")
	}
}
func TestBoundedLogQueueAndRecovery(t *testing.T) {
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
	t.Setenv("OTEL_SERVICE_NAME", "")
	hits, delivered := new(atomic.Int64), new(atomic.Int64)
	bad := new(atomic.Bool)
	bad.Store(true)
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if bad.Load() {
			select {
			case <-r.Context().Done():
			case <-time.After(250 * time.Millisecond):
			}
			return
		}
		data, e := io.ReadAll(r.Body)
		if e != nil {
			w.WriteHeader(400)
			return
		}
		var req logpb.ExportLogsServiceRequest
		if proto.Unmarshal(data, &req) != nil {
			w.WriteHeader(400)
			return
		}
		for _, a := range req.ResourceLogs {
			for _, b := range a.ScopeLogs {
				delivered.Add(int64(len(b.LogRecords)))
			}
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	}))
	defer recv.Close()
	defer recv.CloseClientConnections()
	c := configFor(recv.URL)
	c.RemoteLogs = true
	c.DisableTraces = true
	c.DisableMetrics = true
	c.OperationNames = []string{"fixed"}
	c.ExportTimeout = 30 * time.Millisecond
	c.ExportInterval = 100 * time.Millisecond
	c.ShutdownTimeout = 750 * time.Millisecond
	tel, e := New(t.Context(), c)
	if e != nil {
		t.Fatal(e)
	}
	defer tel.Shutdown(context.Background())
	tel.LogOperation(t.Context(), nil, "fixed", true)
	bound := time.Now().Add(time.Second)
	for hits.Load() == 0 && time.Now().Before(bound) {
		time.Sleep(time.Millisecond)
	}
	if hits.Load() == 0 {
		t.Fatal("failure fixture received no request")
	}
	start := time.Now()
	for range 2000 {
		tel.LogOperation(t.Context(), nil, "fixed", true)
	}
	if time.Since(start) > 750*time.Millisecond {
		t.Fatal("log enqueue blocked behind collector")
	}
	for tel.ExportFailures() == 0 && time.Now().Before(bound) {
		time.Sleep(time.Millisecond)
	}
	if tel.ExportFailures() == 0 {
		t.Fatal("timeout not counted")
	}
	bad.Store(false)
	for range 3 {
		tel.LogOperation(t.Context(), nil, "fixed", true)
		_ = tel.Flush(t.Context())
		if delivered.Load() > 0 {
			break
		}
	}
	if delivered.Load() == 0 || delivered.Load() >= 2000 {
		t.Fatalf("recovery or bounded drop not observed: records=%d", delivered.Load())
	}
	t.Logf("attempts=%d failures=%d delivered=%d of >2000 offered", hits.Load(), tel.ExportFailures(), delivered.Load())
}
func TestOutboundOriginPolicyAndContextIsolation(t *testing.T) {
	c := DefaultConfig("client")
	c.SampleRate = 1
	c.OperationNames = []string{"fixed"}
	tel, e := New(t.Context(), c)
	if e != nil {
		t.Fatal(e)
	}
	defer tel.Shutdown(context.Background())
	received := make(chan string, 32)
	delegate := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Baggage") != "" || r.Header.Get("Tracestate") != "" {
			t.Error("unsafe trace metadata")
		}
		received <- r.Header.Get("Traceparent")
		return nil, errors.New("synthetic failure")
	})
	trans, e := tel.Outbound("fixed", "https://expected.invalid", delegate)
	if e != nil {
		t.Fatal(e)
	}
	for range 24 {
		go func() {
			q := httptest.NewRequest("GET", "https://expected.invalid/data", nil)
			q.Header.Set("Baggage", "tenant="+sensitiveFixture)
			q.Header.Set("Tracestate", sensitiveFixture)
			_, _ = trans.RoundTrip(q)
		}()
	}
	seen := map[string]bool{}
	for range 24 {
		select {
		case p := <-received:
			if len(p) != 55 || seen[p] {
				t.Fatal("context reused or absent")
			}
			seen[p] = true
		case <-time.After(time.Second):
			t.Fatal("outbound fixture timeout")
		}
	}
	ctx, finish := tel.StartOperation(t.Context(), "fixed")
	defer finish(true)
	if !trace.SpanContextFromContext(ctx).IsValid() {
		t.Fatal("missing operation trace")
	}
	q := httptest.NewRequest("GET", "https://different.invalid/data", nil).WithContext(ctx)
	q.Header.Set("Traceparent", validParent)
	_, _ = trans.RoundTrip(q)
	if p := <-received; p != "" || q.Header.Get("Traceparent") != validParent {
		t.Fatal("origin leak or caller header mutated")
	}
}
