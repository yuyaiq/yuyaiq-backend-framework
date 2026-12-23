//go:build linux

package svchttp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"syscall"
	"testing"
	"time"
)

func TestLinuxDialBudgetAndCancellation(t *testing.T) {
	raw, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	fd, err := raw.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// Linux allows one pending connection plus one extra for backlog=1.
	// Leave both slots full rather than depending on an external blackhole.
	var listenErr error
	if err := fd.Control(func(n uintptr) { listenErr = syscall.Listen(int(n), 1) }); err != nil || listenErr != nil {
		t.Fatalf("could not configure local dial fixture: %v %v", err, listenErr)
	}
	for range 2 {
		c, err := net.DialTimeout("tcp4", raw.Addr().String(), time.Second)
		if err != nil {
			t.Fatal("could not fill local listener backlog")
		}
		defer c.Close()
	}

	origin := "http://" + raw.Addr().String()
	cfg := DefaultConfig(origin)
	cfg.AllowLoopbackHTTP = true
	cfg.DialTimeout = 100 * time.Millisecond
	cfg.AttemptTimeout = 2 * time.Second
	cfg.TotalTimeout = 3 * time.Second
	cfg.ResponseHeaderTimeout = 2 * time.Second
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, origin, nil)
	start := time.Now()
	if _, err := client.Do(req); err == nil {
		t.Fatal("saturated local socket unexpectedly connected")
	}
	elapsed := time.Since(start)
	if elapsed < 70*time.Millisecond || elapsed > time.Second {
		t.Fatalf("dial did not obey its own deadline: %s", elapsed)
	}

	cfg.DialTimeout = time.Second
	next, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dial := make(chan struct{}, 1)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(string, string) {
			select {
			case dial <- struct{}{}:
			default:
			}
		},
	})
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, origin, nil)
	result := make(chan error, 1)
	go func() { _, err := next.Do(req); result <- err }()
	select {
	case <-dial:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("the loopback dial never started")
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("in-flight dial did not honor cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight dial remained blocked")
	}
}
