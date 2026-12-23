package otelx

import (
	"fmt"
	metricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestEventTelemetryOnlyBoundedDimensions(t *testing.T) {
	spans := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	defer tp.Shutdown(t.Context())
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer mp.Shutdown(t.Context())
	r, err := NewEventRecorder(tp, mp)
	if err != nil {
		t.Fatal(err)
	}
	ctx, done := r.Start(t.Context(), "create", "", false)
	done("ok")
	parent := EventTraceparent(ctx)
	ctx, done = r.Start(t.Context(), "consume", parent, true)
	done("duplicate")
	remote := trace.SpanContextFromContext(ctx)
	_, done = r.Start(t.Context(), sensitiveFixture, parent, false)
	done(sensitiveFixture)
	r.Backlog(ctx, 3, 100*time.Millisecond)
	got := spans.Ended()
	if len(got) != 3 || !got[1].Parent().IsRemote() || got[1].Parent().TraceID() != remote.TraceID() || got[2].Parent().IsValid() {
		t.Fatal("incorrect trust boundary propagation")
	}
	var data metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &data); err != nil {
		t.Fatal(err)
	}
	txt := fmt.Sprintf("%+v %+v", data, got[2].Attributes())
	if strings.Contains(txt, sensitiveFixture) || !strings.Contains(txt, "ybf.events.outbox.pending") {
		t.Fatal("unexpected exported data")
	}
}

func TestEventTelemetryOTLP(t *testing.T) {
	received := make(chan received, 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(400)
			return
		}
		select {
		case received <- structReceived(r, b):
		default:
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	}))
	defer server.Close()
	runtime, err := New(t.Context(), configFor(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := runtime.Events()
	if err != nil {
		t.Fatal(err)
	}
	remote, done := obs.Start(t.Context(), "create", "", false)
	done("ok")
	_, done = obs.Start(t.Context(), "consume", EventTraceparent(remote), true)
	done("duplicate")
	obs.Backlog(t.Context(), 7, time.Second)
	if err = runtime.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	var spans, metrics bool
	for len(received) > 0 {
		traceOrMetrics := <-received
		if strings.Contains(string(traceOrMetrics.body), sensitiveFixture) {
			t.Fatal("unexpected secret")
		}
		switch traceOrMetrics.path {
		case "/v1/traces":
			var request tracepb.ExportTraceServiceRequest
			if err := proto.Unmarshal(traceOrMetrics.body, &request); err != nil {
				t.Fatal(err)
			}
			for _, rs := range request.ResourceSpans {
				for _, ss := range rs.ScopeSpans {
					for _, s := range ss.Spans {
						if s.Name == "event consume" {
							spans = len(s.ParentSpanId) == 8
						}
					}
				}
			}
		case "/v1/metrics":
			var request metricpb.ExportMetricsServiceRequest
			if err := proto.Unmarshal(traceOrMetrics.body, &request); err != nil {
				t.Fatal(err)
			}
			for _, rs := range request.ResourceMetrics {
				for _, ss := range rs.ScopeMetrics {
					for _, m := range ss.Metrics {
						if m.Name == "ybf.events.outbox.pending" {
							pts := m.GetGauge().GetDataPoints()
							metrics = len(pts) == 1 && pts[0].GetAsInt() == 7
						}
					}
				}
			}
		}
	}
	if !spans || !metrics {
		t.Fatalf("traces with parent=%t pending gauge=%t", spans, metrics)
	}
}
func structReceived(r *http.Request, body []byte) received {
	return received{r.URL.Path, body, r.Header.Clone()}
}
