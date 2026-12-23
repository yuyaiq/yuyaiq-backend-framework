package foundation

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
)

// ProcessContext installs the standard process stop signals. Call stop to
// release the signal registration.
func ProcessContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

// InitHTTP prepares a handler before accepting requests. Use the startup
// context only for initialization, not as the lifetime of a returned resource.
// If returned, cleanup runs once after drain, even following a startup error;
// it must return promptly. Applications own their dependencies and diagnostics.
type InitHTTP func(startup context.Context) (handler http.Handler, cleanup func(), err error)

// RunHTTP binds only after successful initialization.
func RunHTTP(ctx context.Context, cfg HTTPConfig, init InitHTTP) error {
	return runHTTP(ctx, cfg, init, func() (net.Listener, error) {
		listener, err := net.Listen("tcp", cfg.Addr)
		if err != nil {
			return nil, errors.New("could not bind HTTP listener")
		}
		return listener, nil
	})
}

// ServeHTTP is RunHTTP for an already provisioned listener (e.g. TLS). It takes
// ownership of that listener, including when startup fails.
func ServeHTTP(ctx context.Context, cfg HTTPConfig, listener net.Listener, init InitHTTP) error {
	if listener == nil {
		return errors.New("HTTP lifecycle requires a listener")
	}
	defer listener.Close()
	return runHTTP(ctx, cfg, init, func() (net.Listener, error) { return listener, nil })
}

func runHTTP(ctx context.Context, cfg HTTPConfig, init InitHTTP, listen func() (net.Listener, error)) error {
	if cfg.StartupTimeout <= 0 || init == nil {
		return errors.New("HTTP lifecycle requires an initializer and a positive startup timeout")
	}
	if err := cfg.Server.Validate(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	startup, cancel := context.WithTimeout(ctx, cfg.StartupTimeout)
	defer cancel()
	handler, cleanup, err := init(startup)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return err
	}
	if err := startup.Err(); err != nil {
		return err
	}
	cancel()
	if handler == nil {
		return errors.New("HTTP initializer must return a handler")
	}
	listener, err := listen()
	if err != nil {
		return err
	}
	return cfg.Server.Serve(ctx, listener, handler)
}
