package httpx

import (
	"context"
	"errors"
	"net/http"
	"time"
)

type drainSignalKey struct{}

// Probes registers process health and an optional application readiness check.
// The check must respect cancellation and may run concurrently for different requests.
type Probes struct {
	Check   func(context.Context) error
	Timeout time.Duration
	// Unavailable is an optional response writer for 503. No dependency
	// error is passed to it so probes cannot inadvertently expose details.
	Unavailable http.HandlerFunc
}

func (p Probes) Register(mux *http.ServeMux) error {
	if mux == nil {
		return errors.New("health probes require an HTTP mux")
	}
	if p.Check != nil && p.Timeout <= 0 {
		return errors.New("readiness check requires a positive timeout")
	}
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		// Liveness must not depend on storage or a remote service.
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, r *http.Request) {
		unavailable := p.Unavailable
		if unavailable == nil {
			unavailable = func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}
		signal, _ := r.Context().Value(drainSignalKey{}).(<-chan struct{})
		if isDraining(signal) || r.Context().Err() != nil {
			unavailable(w, r)
			return
		}
		if p.Check != nil {
			ctx, cancel := context.WithTimeout(r.Context(), p.Timeout)
			defer cancel()
			if err := p.Check(ctx); err != nil || ctx.Err() != nil || isDraining(signal) {
				unavailable(w, r)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return nil
}

func isDraining(signal <-chan struct{}) bool {
	select {
	case <-signal:
		return true
	default:
		return false
	}
}
