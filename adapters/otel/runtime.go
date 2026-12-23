package otelx

import (
	"context"
	"crypto/tls"
	"errors"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/exemplar"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const maxResponseBytes = 64 << 10

// Telemetry owns the providers created by New. It never installs globals.
type Telemetry struct {
	instruments
	logger       otellog.Logger
	flush        func(context.Context) error
	shutdown     func(context.Context) error
	shutdownOnce sync.Once
	shutdownErr  error
	shutdownDone chan struct{}
	failures     *atomic.Uint64
}

// New creates explicit SDK providers and starts exporters only if Endpoint is
// set. Construction does not require the collector to be reachable.
func New(ctx context.Context, cfg Config) (*Telemetry, error) {
	endpoint, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	// The SDK log provider merges ambient resource metadata. Do not allow it
	// to read or export arbitrary environment-sourced labels.
	if cfg.RemoteLogs && (os.Getenv("OTEL_RESOURCE_ATTRIBUTES") != "" || os.Getenv("OTEL_SERVICE_NAME") != "") {
		return nil, errors.New("remote log resource must be configured explicitly")
	}
	headers, err := credentialHeaders(cfg.CredentialFile)
	if err != nil {
		return nil, err
	}
	attrs := []attribute.KeyValue{attribute.String("service.name", cfg.Service)}
	if cfg.Version != "" {
		attrs = append(attrs, attribute.String("service.version", cfg.Version))
	}
	if cfg.Environment != "" {
		attrs = append(attrs, attribute.String("deployment.environment.name", cfg.Environment))
	}
	res := resource.NewSchemaless(attrs...)
	traceOpts := []sdktrace.TracerProviderOption{sdktrace.WithResource(res), sdktrace.WithoutPanicRecording(),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(cfg.SampleRate)))}
	meterOpts := []sdkmetric.Option{sdkmetric.WithResource(res),
		sdkmetric.WithExemplarFilter(exemplar.AlwaysOffFilter), sdkmetric.WithCardinalityLimit(256)}
	failures := new(atomic.Uint64)
	var client *http.Client
	var logs *sdklog.LoggerProvider
	stopExports := func() {}
	if endpoint != nil {
		var lifetime context.Context
		lifetime, stopExports = context.WithCancel(context.Background())
		gate := exportGate{lifetime, failures}
		client = collectorClient(cfg)
		// Construction opens no network connections. Finish validation and
		// isolate all three channels before constructing the owned providers.
		var cleanup []func(context.Context) error
		failed := func() {
			stopExports()
			stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
			defer cancel()
			for _, close := range cleanup {
				_ = close(stop)
			}
			client.CloseIdleConnections()
		}
		if !cfg.DisableTraces {
			tr, e := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(signalURL(endpoint, "/v1/traces")),
				otlptracehttp.WithHTTPClient(client), otlptracehttp.WithHeaders(headers),
				otlptracehttp.WithTimeout(cfg.ExportTimeout), otlptracehttp.WithMaxResponseSize(maxResponseBytes),
				otlptracehttp.WithCompression(otlptracehttp.NoCompression),
				otlptracehttp.WithRetry(otlptracehttp.RetryConfig{Enabled: false}))
			if e != nil {
				failed()
				return nil, errors.New("could not initialize trace exporter")
			}
			cleanup = append(cleanup, tr.Shutdown)
			traceOpts = append(traceOpts, sdktrace.WithBatcher(traceExport{tr, gate, res},
				sdktrace.WithMaxQueueSize(cfg.QueueSize), sdktrace.WithMaxExportBatchSize(cfg.BatchSize),
				sdktrace.WithBatchTimeout(cfg.ExportInterval), sdktrace.WithExportTimeout(cfg.ExportTimeout)))
		}
		if !cfg.DisableMetrics {
			mt, e := otlpmetrichttp.New(ctx, otlpmetrichttp.WithEndpointURL(signalURL(endpoint, "/v1/metrics")),
				otlpmetrichttp.WithHTTPClient(client), otlpmetrichttp.WithHeaders(headers),
				otlpmetrichttp.WithTimeout(cfg.ExportTimeout), otlpmetrichttp.WithMaxResponseSize(maxResponseBytes),
				otlpmetrichttp.WithCompression(otlpmetrichttp.NoCompression),
				otlpmetrichttp.WithRetry(otlpmetrichttp.RetryConfig{Enabled: false}))
			if e != nil {
				failed()
				return nil, errors.New("could not initialize metric exporter")
			}
			cleanup = append(cleanup, mt.Shutdown)
			meterOpts = append(meterOpts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExport{mt, gate, res},
				sdkmetric.WithInterval(cfg.ExportInterval), sdkmetric.WithTimeout(cfg.ExportTimeout))))
		}
		if cfg.RemoteLogs {
			logs, err = remoteLogProvider(cfg, endpoint, client, headers, gate, res)
			if err != nil {
				failed()
				return nil, err
			}
		}
	}
	tracer := sdktrace.NewTracerProvider(traceOpts...)
	meter := sdkmetric.NewMeterProvider(meterOpts...)
	closeList := []func(context.Context) error{tracer.Shutdown, meter.Shutdown}
	flushList := []func(context.Context) error{tracer.ForceFlush, meter.ForceFlush}
	var logger otellog.Logger
	if logs != nil {
		closeList = append(closeList, logs.Shutdown)
		flushList = append(flushList, logs.ForceFlush)
		logger = logs.Logger("yuyaiq.ybf.operational")
	}
	closeProviders := func(parent context.Context) error {
		defer stopExports()
		if client != nil {
			defer client.CloseIdleConnections()
		}
		return runProviders(parent, cfg.ShutdownTimeout, closeList)
	}
	i, err := newInstruments(cfg, tracer, meter)
	if err != nil {
		_ = closeProviders(context.WithoutCancel(ctx))
		return nil, err
	}
	return &Telemetry{instruments: i, logger: logger, flush: func(ctx context.Context) error { return runProviders(ctx, cfg.ShutdownTimeout, flushList) }, shutdown: closeProviders, shutdownDone: make(chan struct{}), failures: failures}, nil
}

// Flush asks owned providers to export pending data within the configured
// lifecycle budget. ExportFailures reports exporter errors separately; a
// successful flush does not establish delivery.
func (t *Telemetry) Flush(ctx context.Context) error {
	if t.flush == nil {
		return nil
	}
	return t.flush(ctx)
}
func runProviders(parent context.Context, budget time.Duration, fs []func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	results := make(chan error, len(fs))
	for _, f := range fs {
		go func() { results <- f(ctx) }()
	}
	failed := false
	for range fs {
		select {
		case e := <-results:
			failed = failed || e != nil
		case <-ctx.Done():
			return errors.New("telemetry lifecycle deadline exceeded")
		}
	}
	if failed {
		return errors.New("telemetry lifecycle did not finish cleanly")
	}
	return nil
}

// NewWithProviders connects application-owned providers. Shutdown is a no-op
// for this instance; the caller remains responsible for both lifecycles.
func NewWithProviders(cfg Config, tracer trace.TracerProvider, meter metric.MeterProvider) (*Telemetry, error) {
	if err := cfg.validateIdentity(); err != nil {
		return nil, err
	}
	i, err := newInstruments(cfg, tracer, meter)
	if err != nil {
		return nil, err
	}
	return &Telemetry{instruments: i}, nil
}

// Shutdown flushes owned exporters within the shorter of the caller's and
// configured deadline. Call after the HTTP server drains its requests.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t.shutdown == nil {
		return nil
	}
	t.shutdownOnce.Do(func() {
		go func() {
			defer close(t.shutdownDone)
			t.shutdownErr = t.shutdown(ctx)
		}()
	})
	select {
	case <-t.shutdownDone:
		return t.shutdownErr
	case <-ctx.Done():
		return errors.New("telemetry shutdown canceled")
	}
}

// ExportFailures returns the number of failed export operations, without
// including addresses, payloads or collector-supplied error messages.
func (t *Telemetry) ExportFailures() uint64 {
	if t.failures == nil {
		return 0
	}
	return t.failures.Load()
}

func signalURL(origin *url.URL, path string) string {
	u := *origin
	u.Path = path
	return u.String()
}

func collectorClient(cfg Config) *http.Client {
	return &http.Client{
		Timeout: cfg.ExportTimeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cloneRoots(cfg)},
			ForceAttemptHTTP2: true, DisableCompression: true, MaxIdleConns: 2,
			MaxIdleConnsPerHost: 2, MaxConnsPerHost: 2, IdleConnTimeout: cfg.ExportInterval,
			ResponseHeaderTimeout: cfg.ExportTimeout, MaxResponseHeaderBytes: maxResponseBytes},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Background exporter errors are accounted for locally, never emitted via
// the SDK's process-wide diagnostic handler (collector replies can be unsafe).
type exportGate struct {
	lifetime context.Context
	failures *atomic.Uint64
}

func (g exportGate) send(parent context.Context, send func(context.Context) error) {
	if g.lifetime.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	unregister := context.AfterFunc(g.lifetime, cancel)
	defer cancel()
	defer unregister()
	if err := send(ctx); err != nil {
		g.failures.Add(1)
	}
}

// The SDK merges OTEL_RESOURCE_ATTRIBUTES even with WithResource. Replace
// the resource at the exporter boundary with the explicitly allowed tuple.
type safeResourceSpan struct {
	sdktrace.ReadOnlySpan
	resource *resource.Resource
}

func (s safeResourceSpan) Resource() *resource.Resource { return s.resource }

type traceExport struct {
	sdktrace.SpanExporter
	exportGate
	resource *resource.Resource
}

func (e traceExport) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	e.send(ctx, func(ctx context.Context) error {
		safe := make([]sdktrace.ReadOnlySpan, len(spans))
		for i, span := range spans {
			safe[i] = safeResourceSpan{span, e.resource}
		}
		return e.SpanExporter.ExportSpans(ctx, safe)
	})
	return nil
}

type metricExport struct {
	sdkmetric.Exporter
	exportGate
	resource *resource.Resource
}

func (e metricExport) Export(ctx context.Context, metrics *metricdata.ResourceMetrics) error {
	e.send(ctx, func(ctx context.Context) error {
		safe := *metrics
		safe.Resource = e.resource
		return e.Exporter.Export(ctx, &safe)
	})
	return nil
}
