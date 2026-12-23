package otelx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
)

var credentialSyntax = regexp.MustCompile("^[a-zA-Z0-9._~+/-]+={0,2}$")

func credentialHeaders(path string) (map[string]string, error) {
	// Pass an explicit map to the SDK; do not discover ambient headers.
	if path == "" {
		return map[string]string{}, nil
	}
	invalid := errors.New("could not load external telemetry credential")
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4098 {
		return nil, invalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, invalid
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(info, actual) || actual.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	b, e := io.ReadAll(io.LimitReader(f, 4099))
	if e != nil || len(b) > 4098 {
		return nil, invalid
	}
	token := strings.TrimRight(string(b), "\r\n")
	if len(token) > 4096 || !credentialSyntax.MatchString(token) {
		return nil, invalid
	}
	return map[string]string{"Authorization": "Bearer " + token}, nil
}
func cloneRoots(c Config) *x509.CertPool {
	if c.RootCAs == nil {
		return nil
	}
	return c.RootCAs.Clone()
}

func remoteLogProvider(c Config, endpoint *url.URL, client *http.Client, headers map[string]string, gate exportGate, res *resource.Resource) (*sdklog.LoggerProvider, error) {
	// Literal HTTP loopback is already validated by Config. The exporter
	// rejects a TLS client option combined with an insecure endpoint.
	transport := otlploghttp.WithInsecure()
	if endpoint.Scheme == "https" {
		transport = otlploghttp.WithTLSClientConfig(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cloneRoots(c)})
	}
	exp, e := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(signalURL(endpoint, "/v1/logs")), otlploghttp.WithHTTPClient(client),
		otlploghttp.WithHeaders(headers), transport, otlploghttp.WithProxy(nil),
		otlploghttp.WithTimeout(c.ExportTimeout), otlploghttp.WithMaxResponseSize(maxResponseBytes), otlploghttp.WithMaxRequestSize(1<<20),
		otlploghttp.WithCompression(otlploghttp.NoCompression), otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}))
	if e != nil {
		return nil, errors.New("could not initialize log exporter")
	}
	b := sdklog.NewBatchProcessor(logExport{exp, gate, res}, sdklog.WithMaxQueueSize(c.QueueSize), sdklog.WithExportMaxBatchSize(c.BatchSize),
		sdklog.WithExportInterval(c.ExportInterval), sdklog.WithExportTimeout(c.ExportTimeout))
	return sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(b), sdklog.WithAttributeCountLimit(2)), nil
}

type logExport struct {
	sdklog.Exporter
	exportGate
	resource *resource.Resource
}

func (e logExport) Export(ctx context.Context, records []sdklog.Record) error {
	e.send(ctx, func(ctx context.Context) error {
		for i := range records {
			if !e.resource.Equal(records[i].Resource()) {
				return errors.New("unexpected log resource")
			}
		}
		return e.Exporter.Export(ctx, records)
	})
	return nil
}

// LogOperation emits a bounded operational event locally using the injected
// slog logger, and optionally sends the same classification to OTLP. Supply
// observe.Logger(ctx, local) to include safe correlation in the local record.
// No free-form messages, identifiers, request data, or exceptions are copied.
// Remote correlation uses the OTel span context, not untrusted request IDs.
func (t *Telemetry) LogOperation(ctx context.Context, local *slog.Logger, operation string, ok bool) {
	if !t.permits(operation) {
		return
	}
	level, severity, outcome := slog.LevelInfo, otellog.SeverityInfo1, "ok"
	if !ok {
		level, severity, outcome = slog.LevelError, otellog.SeverityError1, "error"
	}
	if local != nil && !local.Enabled(ctx, level) {
		return
	}
	if local != nil {
		local.LogAttrs(ctx, level, "operation completed", slog.String("operation", operation), slog.String("outcome", outcome))
	}
	if t.logger == nil {
		return
	}
	var r otellog.Record
	r.SetTimestamp(time.Now())
	r.SetSeverity(severity)
	r.SetSeverityText(level.String())
	r.SetBody(attribute.StringValue("operation completed"))
	r.AddAttributes(attribute.String("ybf.operation.name", operation), attribute.String("ybf.operation.outcome", outcome))
	t.logger.Emit(ctx, r)
}
