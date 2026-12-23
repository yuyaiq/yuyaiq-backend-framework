package otelx

import (
	"context"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Quantifies synchronous callback cost separately from PostgreSQL and OTLP.
func BenchmarkJobObserver(b *testing.B) {
	for _, enabled := range []bool{false, true} {
		name := "disabled"
		if enabled {
			name = "sdk"
		}
		b.Run(name, func(b *testing.B) {
			var observe func(string, time.Duration)
			if enabled {
				mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader()))
				tp := sdktrace.NewTracerProvider()
				b.Cleanup(func() { _ = mp.Shutdown(context.Background()); _ = tp.Shutdown(context.Background()) })
				t, err := NewWithProviders(DefaultConfig("jobs-d4-microbench"), tp, mp)
				if err != nil {
					b.Fatal(err)
				}
				observe, err = t.JobObserver()
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				if observe != nil {
					observe("succeeded", 8*time.Millisecond)
				}
			}
		})
	}
}
