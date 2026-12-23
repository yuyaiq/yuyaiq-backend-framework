package httpx

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbesSeparateLivenessFromBoundedReadiness(t *testing.T) {
	if err := (Probes{Check: func(context.Context) error { return nil }}).Register(http.NewServeMux()); err == nil {
		t.Fatal("check must have a timeout")
	}
	for _, tc := range []struct {
		check func(context.Context) error
		want  int
	}{
		{nil, 204},
		{func(context.Context) error { return nil }, 204},
		{func(context.Context) error { return errors.New("private dependency error") }, 503},
		{func(ctx context.Context) error { <-ctx.Done(); return nil }, 503},
	} {
		mux := http.NewServeMux()
		if err := (Probes{Check: tc.check, Timeout: 20 * time.Millisecond}).Register(mux); err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]int{"/health/live": 204, "/health/ready": tc.want} {
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, httptest.NewRequest("GET", path, nil))
			if res.Code != want || res.Body.Len() != 0 {
				t.Fatalf("%s returned %d %q; want %d with no body", path, res.Code, res.Body, want)
			}
		}
	}
}

func TestReadinessClosesWhileHTTPDrainsInFlightRequests(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	checkEntered := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	mux := http.NewServeMux()
	if err := (Probes{Timeout: 3 * time.Second, Check: func(ctx context.Context) error {
		close(checkEntered)
		select {
		case <-release:
			return ctx.Err()
		case <-ctx.Done():
			return ctx.Err()
		}
	}}).Register(mux); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	cfg := ServerConfig{ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 4 * time.Second, IdleTimeout: time.Second, DrainTimeout: 3 * time.Second, MaxHeaderBytes: 8192}
	go func() { done <- cfg.Serve(ctx, listener, mux) }()
	client := &http.Client{Timeout: 4 * time.Second}
	status := make(chan int, 1)
	go func() {
		res, err := client.Get("http://" + listener.Addr().String() + "/health/ready")
		if err != nil {
			status <- 0
			return
		}
		res.Body.Close()
		status <- res.StatusCode
	}()
	select {
	case <-checkEntered:
	case <-time.After(4 * time.Second):
		t.Fatal("readiness check did not start")
	}
	cancel()
	select {
	case err := <-done:
		t.Fatalf("server stopped instead of draining active probe: %v", err)
	default:
	}
	close(release)
	select {
	case code := <-status:
		if code != 503 {
			t.Fatalf("readiness while draining = %d; want 503", code)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("no readiness response")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("server did not shut down")
	}
}
