package otelx

import (
	"context"
	"errors"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// EventRecorder is optional and uses application-owned providers. Neither
// CloudEvents nor a broker SDK enters the dependency graph here.
type EventRecorder struct {
	tracer   trace.Tracer
	count    metric.Int64Counter
	duration metric.Float64Histogram
	backlog  metric.Int64Gauge
	age      metric.Float64Gauge
}

func NewEventRecorder(tp trace.TracerProvider, mp metric.MeterProvider) (*EventRecorder, error) {
	if tp == nil || mp == nil {
		return nil, errors.New("event telemetry providers must be explicit")
	}
	return newEventRecorder(tp.Tracer("yuyaiq.ybf.events"), mp.Meter("yuyaiq.ybf.events"))
}

// Events attaches the optional event instruments to the existing runtime.
func (t *Telemetry) Events() (*EventRecorder, error) {
	if t == nil || t.meterProvider == nil {
		return nil, errors.New("event telemetry unavailable")
	}
	return newEventRecorder(t.tracer, t.meterProvider.Meter("yuyaiq.ybf.events"))
}

func newEventRecorder(tracer trace.Tracer, m metric.Meter) (*EventRecorder, error) {
	count, err := m.Int64Counter("ybf.events.operations", metric.WithUnit("{operation}"))
	if err != nil {
		return nil, err
	}
	d, err := m.Float64Histogram("ybf.events.operation.duration", metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10))
	if err != nil {
		return nil, err
	}
	backlog, err := m.Int64Gauge("ybf.events.outbox.pending", metric.WithUnit("{event}"))
	if err != nil {
		return nil, err
	}
	age, err := m.Float64Gauge("ybf.events.outbox.oldest.age", metric.WithUnit("s"))
	if err != nil {
		return nil, err
	}
	return &EventRecorder{tracer, count, d, backlog, age}, nil
}

func (r *EventRecorder) Start(ctx context.Context, stage, remoteTraceparent string, trusted bool) (context.Context, func(string)) {
	kind := trace.SpanKindInternal
	switch stage {
	case "create", "relay":
		kind = trace.SpanKindProducer
	case "consume", "terminal":
		kind = trace.SpanKindConsumer
	default:
		stage = "other"
	}
	if trusted && len(remoteTraceparent) == 55 {
		ctx = w3c.Extract(ctx, propagation.MapCarrier{"traceparent": remoteTraceparent})
	}
	attr := attribute.String("ybf.event.stage", stage)
	ctx, span := r.tracer.Start(ctx, "event "+stage, trace.WithSpanKind(kind), trace.WithAttributes(attr))
	start := time.Now()
	return ctx, func(outcome string) {
		switch outcome {
		case "ok", "published", "ambiguous", "retry", "terminal", "duplicate", "rejected", "saturated", "error":
		default:
			outcome = "other"
		}
		key := attribute.String("ybf.event.outcome", outcome)
		span.SetAttributes(key)
		opts := metric.WithAttributes(attr, key)
		r.count.Add(ctx, 1, opts)
		r.duration.Record(ctx, time.Since(start).Seconds(), opts)
		span.End()
	}
}

// EventTraceparent exports only W3C traceparent, never baggage or tracestate.
func EventTraceparent(ctx context.Context) string {
	c := propagation.MapCarrier{}
	w3c.Inject(ctx, c)
	return c.Get("traceparent")
}

// Backlog takes a workload-scoped or aggregate sample without tenant labels.
func (r *EventRecorder) Backlog(ctx context.Context, pending int64, oldest time.Duration) {
	if pending < 0 || oldest < 0 {
		return
	}
	r.backlog.Record(ctx, pending)
	r.age.Record(ctx, oldest.Seconds())
}
