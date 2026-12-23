package otelx

import (
	"context"
	"errors"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const scope = "yuyaiq.ybf.http"

var w3c = propagation.TraceContext{}

type instruments struct {
	traceContext  func(context.Context, string, string) context.Context
	tracer        trace.Tracer
	meterProvider metric.MeterProvider
	count         metric.Int64Counter
	active        metric.Int64UpDownCounter
	httpFailures  metric.Int64Counter
	operations    *operationInstruments
	duration      metric.Float64Histogram
	trustRemote   func(*http.Request) bool
}

func newInstruments(cfg Config, tracer trace.TracerProvider, meter metric.MeterProvider) (instruments, error) {
	if tracer == nil || meter == nil {
		return instruments{}, errors.New("telemetry providers must be explicit")
	}
	m := meter.Meter(scope)
	count, err := m.Int64Counter("ybf.http.server.requests", metric.WithUnit("{request}"))
	if err != nil {
		return instruments{}, errors.New("could not create HTTP request counter")
	}
	// HTTP server duration semantic-convention boundaries, expressed in seconds.
	duration, err := m.Float64Histogram("http.server.request.duration", metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10))
	if err != nil {
		return instruments{}, errors.New("could not create HTTP request duration histogram")
	}
	active, err := m.Int64UpDownCounter("http.server.active_requests", metric.WithUnit("{request}"))
	if err != nil {
		return instruments{}, errors.New("could not create active request instrument")
	}
	failures, err := m.Int64Counter("ybf.http.server.errors", metric.WithUnit("{error}"))
	if err != nil {
		return instruments{}, errors.New("could not create HTTP error instrument")
	}
	operations, err := newOperations(m, cfg.OperationNames)
	if err != nil {
		return instruments{}, err
	}
	return instruments{traceContext: cfg.TraceContext, tracer: tracer.Tracer(scope), meterProvider: meter, count: count, duration: duration, trustRemote: cfg.TrustRemote, active: active, httpFailures: failures, operations: operations}, nil
}

// Start is a hook for observe.HTTP. method and route must come from its
// bounded normalization and route allowlist, never from raw request data.
func (t *Telemetry) Start(r *http.Request, method, route string) (*http.Request, func(status int, duration time.Duration, outcome string)) {
	ctx := r.Context()
	parent := trace.SpanContext{}
	if t.trustRemote != nil && t.trustRemote(r) {
		if values := r.Header.Values("Traceparent"); len(values) == 1 && len(values[0]) <= 512 {
			// Deliberately omit tracestate and baggage, including from trusted peers.
			extracted := w3c.Extract(context.Background(), propagation.MapCarrier{"traceparent": values[0]})
			parent = trace.SpanContextFromContext(extracted)
		}
	}
	methodAttr, routeAttr := attribute.String("http.request.method", method), attribute.String("http.route", route)
	live := metric.WithAttributes(methodAttr, routeAttr)
	t.active.Add(ctx, 1, live)
	ctx = trace.ContextWithRemoteSpanContext(ctx, parent)
	ctx, span := t.tracer.Start(ctx, method+" "+route, trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(methodAttr, routeAttr))
	ids := span.SpanContext()
	if ids.IsValid() && t.traceContext != nil {
		ctx = t.traceContext(ctx, ids.TraceID().String(), ids.SpanID().String())
	}
	return r.WithContext(ctx), func(status int, duration time.Duration, outcome string) {
		t.active.Add(ctx, -1, live)
		class := "none"
		if status >= 100 && status <= 599 {
			class = [...]string{"none", "1xx", "2xx", "3xx", "4xx", "5xx"}[status/100]
			span.SetAttributes(attribute.Int("http.response.status_code", status))
		}
		failure := ""
		switch {
		case outcome == "panic":
			failure = "panic"
		case outcome == "deadline":
			failure = "deadline"
		case outcome == "canceled":
			failure = "canceled"
		case status >= 500 && status <= 599:
			failure = "server_error"
		}
		if failure != "" {
			span.SetStatus(codes.Error, "")
			span.SetAttributes(attribute.String("error.type", failure))
			t.httpFailures.Add(ctx, 1, metric.WithAttributes(methodAttr, routeAttr, attribute.String("error.type", failure)))
		}
		dimensions := metric.WithAttributeSet(attribute.NewSet(methodAttr, routeAttr,
			attribute.String("ybf.http.status_class", class)))
		t.count.Add(ctx, 1, dimensions)
		t.duration.Record(ctx, duration.Seconds(), dimensions)
		span.End()
	}
}

// Inject forwards only a valid W3C traceparent. It removes stale trace headers
// and baggage rather than accidentally forwarding another request's metadata.
func (t *Telemetry) Inject(ctx context.Context, header http.Header) {
	clean := propagation.MapCarrier{}
	w3c.Inject(ctx, clean)
	header.Del("Traceparent")
	header.Del("Tracestate")
	header.Del("Baggage")
	if parent := clean.Get("traceparent"); parent != "" {
		header.Set("Traceparent", parent)
	}
}
