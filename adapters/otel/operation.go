package otelx

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

var operationLabel = regexp.MustCompile("^[a-z][a-z0-9_.-]{0,47}$")

type operationInstruments struct {
	names   map[string]struct{}
	count   metric.Int64Counter
	latency metric.Float64Histogram
}

func newOperations(m metric.Meter, names []string) (*operationInstruments, error) {
	if len(names) > 32 {
		return nil, errors.New("too many telemetry operation names")
	}
	if len(names) == 0 {
		return nil, nil
	}
	known := make(map[string]struct{}, len(names))
	for _, n := range names {
		if !operationLabel.MatchString(n) {
			return nil, errors.New("invalid telemetry operation label")
		}
		if _, ok := known[n]; ok {
			return nil, errors.New("duplicate telemetry operation label")
		}
		known[n] = struct{}{}
	}
	count, e := m.Int64Counter("ybf.operation.requests", metric.WithUnit("{operation}"))
	if e != nil {
		return nil, errors.New("could not create operation count instrument")
	}
	latency, e := m.Float64Histogram("ybf.operation.duration", metric.WithUnit("s"))
	if e != nil {
		return nil, errors.New("could not create operation duration instrument")
	}
	return &operationInstruments{known, count, latency}, nil
}

func (t *Telemetry) permits(name string) bool {
	if t.operations == nil {
		return false
	}
	_, ok := t.operations.names[name]
	return ok
}

// StartOperation instruments a declared application operation. Unknown labels
// are ignored. Call finish with a normalized success flag, never an error body.
func (t *Telemetry) StartOperation(ctx context.Context, name string) (context.Context, func(bool)) {
	if !t.permits(name) {
		return ctx, func(bool) {}
	}
	return t.operation(ctx, name, trace.SpanKindInternal)
}

func (t *Telemetry) operation(ctx context.Context, name string, kind trace.SpanKind) (context.Context, func(bool)) {
	dim := attribute.String("ybf.operation.name", name)
	ctx, span := t.tracer.Start(ctx, name, trace.WithSpanKind(kind), trace.WithAttributes(dim))
	if id := span.SpanContext(); id.IsValid() && t.traceContext != nil {
		ctx = t.traceContext(ctx, id.TraceID().String(), id.SpanID().String())
	}
	start := time.Now()
	var once sync.Once
	return ctx, func(ok bool) {
		once.Do(func() {
			outcome := "ok"
			if !ok {
				outcome = "error"
				span.SetStatus(codes.Error, "")
				span.SetAttributes(attribute.String("error.type", "operation_error"))
			}
			a := metric.WithAttributes(dim, attribute.String("ybf.operation.outcome", outcome))
			t.operations.count.Add(ctx, 1, a)
			t.operations.latency.Record(ctx, time.Since(start).Seconds(), a)
			span.End()
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Outbound returns a transport that propagates only to its explicitly allowed
// origin. It does not change request deadlines, credentials, redirect policy,
// or errors. Duration ends at response headers, not at response-body close.
func (t *Telemetry) Outbound(name, origin string, delegate http.RoundTripper) (http.RoundTripper, error) {
	if !t.permits(name) {
		return nil, errors.New("undeclared outbound telemetry operation")
	}
	u, e := url.Parse(origin)
	if e != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("invalid outbound telemetry origin")
	}
	if delegate == nil {
		delegate = http.DefaultTransport
	}
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		ctx := r.Context()
		if r.URL.Scheme != u.Scheme || r.URL.Host != u.Host || r.URL.User != nil {
			// A redirect to any other origin must not forward tracing metadata.
			q := r.Clone(ctx)
			t.Inject(context.Background(), q.Header)
			return delegate.RoundTrip(q)
		}
		ctx, done := t.operation(ctx, name, trace.SpanKindClient)
		q := r.Clone(ctx)
		if q.Header == nil {
			q.Header = make(http.Header)
		}
		t.Inject(ctx, q.Header)
		response, err := delegate.RoundTrip(q)
		done(err == nil && response != nil && response.StatusCode < 500)
		return response, err
	}), nil
}
