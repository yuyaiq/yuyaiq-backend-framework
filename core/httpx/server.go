// Package httpx provides net/http server lifecycle and request policy.
package httpx

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

type ServerConfig struct {
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	DrainTimeout      time.Duration
	MaxHeaderBytes    int
}

func (c ServerConfig) Validate() error {
	if c.ReadHeaderTimeout <= 0 || c.ReadTimeout <= 0 || c.WriteTimeout <= 0 ||
		c.IdleTimeout <= 0 || c.DrainTimeout <= 0 || c.MaxHeaderBytes <= 0 {
		return errors.New("HTTP server limits must be positive")
	}
	return nil
}

// Serve takes ownership of the listener and drains active requests on cancellation.
// net/http handles panics by aborting the response, not rewriting sent bytes.
func (c ServerConfig) Serve(ctx context.Context, listener net.Listener, handler http.Handler) error {
	if err := c.Validate(); err != nil {
		_ = listener.Close()
		return err
	}
	requests, cancelRequests := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelRequests()
	base := context.WithValue(requests, drainSignalKey{}, ctx.Done())
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: c.ReadHeaderTimeout, ReadTimeout: c.ReadTimeout,
		WriteTimeout: c.WriteTimeout, IdleTimeout: c.IdleTimeout, MaxHeaderBytes: c.MaxHeaderBytes,
		BaseContext: func(net.Listener) context.Context { return base },
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err := <-done:
		_ = server.Close()
		return err
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.DrainTimeout)
	defer cancel()
	err := server.Shutdown(drain)
	if err != nil {
		cancelRequests()
		err = errors.Join(err, server.Close())
	}
	if serveErr := <-done; !errors.Is(serveErr, http.ErrServerClosed) {
		err = errors.Join(err, serveErr)
	}
	return err
}
