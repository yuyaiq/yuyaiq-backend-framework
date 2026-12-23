package otelx

import (
	"context"
	"errors"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// JobObserver attaches bounded worker-step instruments to the existing runtime.
// Callers translate postgresjobs.Observation to (Outcome, Duration) at their
// composition boundary. Neither module needs to depend on the other. Stop the
// workers before shutting down Telemetry to flush their last observations.
func (t *Telemetry) JobObserver() (func(string, time.Duration), error) {
	if t == nil || t.meterProvider == nil {
		return nil, errors.New("job telemetry unavailable")
	}
	m := t.meterProvider.Meter("yuyaiq.ybf.jobs")
	count, err := m.Int64Counter("ybf.jobs.worker.steps", metric.WithUnit("{step}"))
	if err != nil {
		return nil, err
	}
	duration, err := m.Float64Histogram("ybf.jobs.worker.step.duration", metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10))
	if err != nil {
		return nil, err
	}
	var labels [7]metric.MeasurementOption
	for i, label := range [...]string{"succeeded", "retry", "dead", "uncertain", "storage", "reaped", "other"} {
		labels[i] = metric.WithAttributeSet(attribute.NewSet(attribute.String("ybf.job.outcome", label)))
	}
	ctx := context.Background()
	return func(outcome string, elapsed time.Duration) {
		if elapsed < 0 {
			return
		}
		i := 6
		switch outcome {
		case "succeeded":
			i = 0
		case "queued":
			i = 1
		case "dead":
			i = 2
		case "uncertain":
			i = 3
		case "storage":
			i = 4
		case "reaped":
			i = 5
		}
		count.Add(ctx, 1, labels[i])
		duration.Record(ctx, elapsed.Seconds(), labels[i])
	}, nil
}
