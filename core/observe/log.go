// Package observe provides opt-in operational logging and HTTP observation
// without exporters, production dependencies, or global configuration.
package observe

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
)

// LogConfig identifies a service with deployment metadata, not credentials
// or request-derived values. Version and Environment are optional.
type LogConfig struct {
	Service     string
	Version     string
	Environment string
	Level       slog.Level
}

// NewLogger constructs an independently configured JSON logger. Arbitrary
// application attributes passed to it are the caller's responsibility.
func NewLogger(w io.Writer, cfg LogConfig) (*slog.Logger, error) {
	if w == nil {
		return nil, errors.New("observability requires a log writer")
	}
	if !label(cfg.Service, 80) || cfg.Version != "" && !label(cfg.Version, 80) ||
		cfg.Environment != "" && !label(cfg.Environment, 80) {
		return nil, errors.New("invalid observability service metadata")
	}
	l := slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: cfg.Level})).
		With("service.name", cfg.Service)
	if cfg.Version != "" {
		l = l.With("service.version", cfg.Version)
	}
	if cfg.Environment != "" {
		l = l.With("deployment.environment.name", cfg.Environment)
	}
	return l, nil
}

// label allows simple bounded metadata, not free-form text.
func label(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
			b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.') {
			return false
		}
	}
	return true
}

type traceKey struct{}

type traceContext struct {
	traceID string
	spanID  string
}

// WithTrace adds identifiers from a trusted tracing integration. It never
// parses request headers; callers must establish trust before propagating.
func WithTrace(ctx context.Context, traceID, spanID string) context.Context {
	if !validHexID(traceID, 32) || !validHexID(spanID, 16) {
		return ctx
	}
	return context.WithValue(ctx, traceKey{}, traceContext{traceID: traceID, spanID: spanID})
}

func validHexID(s string, size int) bool {
	if len(s) != size {
		return false
	}
	nonzero := false
	for i := range len(s) {
		b := s[i]
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
		nonzero = nonzero || b != '0'
	}
	return nonzero
}

func requestAttrs(ctx context.Context, dst []slog.Attr) []slog.Attr {
	if requestID := httpx.RequestID(ctx); requestID != "" {
		dst = append(dst, slog.String("request_id", requestID))
		// A valid-shape inbound correlation value could still carry secrets.
		if httpx.CorrelationID(ctx) == requestID {
			dst = append(dst, slog.String("correlation_id", requestID))
		}
	}
	if trace, ok := ctx.Value(traceKey{}).(traceContext); ok {
		dst = append(dst, slog.String("trace_id", trace.traceID), slog.String("span_id", trace.spanID))
	}
	return dst
}

// Logger adds safe request and trace context to an injected logger. A nil
// logger is discarded without consulting any process-global logger.
func Logger(ctx context.Context, base *slog.Logger) *slog.Logger {
	if base == nil {
		return slog.New(slog.DiscardHandler)
	}
	attrs := requestAttrs(ctx, nil)
	if len(attrs) == 0 {
		return base
	}
	return slog.New(base.Handler().WithAttrs(attrs))
}
