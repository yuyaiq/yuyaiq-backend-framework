//go:build linux && !android

package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStartupAndShutdown(t *testing.T) {
	reserve, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(reserve.Addr().String())
	addr := reserve.Addr().String()
	reserve.Close()
	file := filepath.Join(t.TempDir(), "fixture")
	settings := map[string]string{"LAB_HOST": host, "LAB_PORT": port, "LAB_CREDENTIAL_FILE": file}
	lookup := func(k string) (string, bool) { v, b := settings[k]; return v, b }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := run(ctx, lookup); err == nil || err.Error() != "LAB_CREDENTIAL_FILE: unavailable" {
		t.Fatalf("invalid startup: %v", err)
	}
	conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatal("listener exposed after invalid startup")
	}
	settings["LAB_HOST"] = "0.0.0.0"
	if err := run(ctx, lookup); err == nil || err.Error() != "LAB_HOST: plaintext_outside_loopback" {
		t.Fatal("wildcard not refused")
	}
	settings["LAB_HOST"] = host
	if err := os.WriteFile(file, []byte("discardable LAB fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- run(ctx, lookup) }()
	client := http.Client{Timeout: 200 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	for {
		res, e := client.Get("http://" + addr + "/healthz")
		if e == nil {
			res.Body.Close()
			if res.StatusCode != 204 {
				t.Fatalf("status=%d", res.StatusCode)
			}
			break
		}
		select {
		case e := <-done:
			t.Fatalf("early exit: %v", e)
		case <-ctx.Done():
			t.Fatal("startup deadline")
		case <-time.After(15 * time.Millisecond):
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown deadline")
	}
	if conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("listener not released")
	}
}
