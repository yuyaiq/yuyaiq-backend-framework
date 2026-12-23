package observe

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
)

// Result contains bounded observations, not business errors, HTTP data, or
// identifiers. Status is zero when no final response status is observable.
type Result struct {
	Status   int
	Duration time.Duration
	Outcome  string
}

// Start optionally wraps a request's context and returns a completion hook.
// It receives a normalized method and allowlisted route, or "unmatched".
type Start func(r *http.Request, method, route string) (*http.Request, func(status int, duration time.Duration, outcome string))

type HTTPConfig struct {
	Logger *slog.Logger
	// Routes are static operation names or HTTP route templates, not data.
	Routes []string
	Route  func(*http.Request) string
	Start  Start
}

// HTTP observes request completion. Install it inside httpx.RequestScope
// when using a request deadline and wire correlation. Logs include only
// bounded operational fields and server-owned identifiers, not audit data.
// To suppress panic payloads in net/http logs, a handler panic is recorded
// and rethrown as http.ErrAbortHandler, retaining the transport abort.
func HTTP(cfg HTTPConfig, next http.Handler) http.Handler {
	if cfg.Logger == nil && cfg.Start == nil {
		return next
	}
	routes := make(map[string]struct{}, len(cfg.Routes))
	for _, route := range cfg.Routes {
		if safeRoute(route) {
			routes[route] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		route := "unmatched"
		if cfg.Route != nil {
			if candidate := cfg.Route(r); has(routes, candidate) {
				route = candidate
			}
		}
		method := safeMethod(r.Method)
		var end func(int, time.Duration, string)
		if cfg.Logger != nil {
			id := httpx.RequestID(r.Context())
			if id == "" {
				r = r.WithContext(httpx.EnsureRequestID(r.Context()))
				id = httpx.RequestID(r.Context())
			}
			if httpx.CorrelationID(r.Context()) != id {
				w.Header().Set(httpx.RequestIDHeader, id)
			}
		}
		if cfg.Start != nil {
			r, end = cfg.Start(r, method, route)
		}
		writer := &responseWriter{ResponseWriter: w}
		completed := false
		defer func() {
			result := Result{Duration: time.Since(started), Status: writer.status, Outcome: "completed"}
			if !completed {
				if recover() != nil {
					result.Outcome = "panic"
					defer func() { panic(http.ErrAbortHandler) }()
				} else {
					result.Outcome = "aborted"
				}
			}
			switch {
			case !completed:
			case writer.hijacked:
				result.Outcome = "hijacked"
			case r.Context().Err() == context.Canceled:
				result.Outcome = "canceled"
			case r.Context().Err() == context.DeadlineExceeded:
				result.Outcome = "deadline"
			// net/http writes an implicit 200 when a handler returns
			// without explicitly committing headers or body.
			case result.Status == 0:
				result.Status = http.StatusOK
			}
			if cfg.Logger != nil {
				logHTTP(cfg.Logger, r.Context(), method, route, result)
			}
			if end != nil {
				end(result.Status, result.Duration, result.Outcome)
			}
		}()
		next.ServeHTTP(writer.optional(), r)
		completed = true
	})
}

func has(routes map[string]struct{}, route string) bool {
	_, ok := routes[route]
	return ok
}

func safeRoute(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' ||
			b >= '0' && b <= '9' || strings.IndexByte("/._-{}", b) >= 0) {
			return false
		}
	}
	return true
}

func safeMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodConnect, http.MethodOptions,
		http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}

func logHTTP(log *slog.Logger, ctx context.Context, method, route string, result Result) {
	level := slog.LevelInfo
	switch {
	case result.Status >= 500 || result.Outcome == "panic":
		level = slog.LevelError
	case result.Status >= 400 || result.Outcome == "canceled" || result.Outcome == "deadline":
		level = slog.LevelWarn
	}
	if !log.Enabled(ctx, level) {
		return
	}
	var stack [9]slog.Attr
	attrs := requestAttrs(ctx, append(stack[:0],
		slog.String("method", method),
		slog.String("route", route),
		slog.Int("status", result.Status),
		slog.Float64("duration_ms", float64(result.Duration)/float64(time.Millisecond)),
		slog.String("outcome", result.Outcome),
	))
	log.LogAttrs(ctx, level, "http.request", attrs...)
}
