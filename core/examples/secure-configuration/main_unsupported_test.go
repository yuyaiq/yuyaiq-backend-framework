//go:build !linux || android

package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnsupportedCredentialPreventsStartup(t *testing.T) {
	reserve, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(reserve.Addr().String())
	addr := reserve.Addr().String()
	reserve.Close()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "fixture")
	if err := os.WriteFile(file, []byte("discardable LAB fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{"LAB_HOST": host, "LAB_PORT": port, "LAB_CREDENTIAL_FILE": file}
	lookup := func(k string) (string, bool) { v, b := settings[k]; return v, b }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := run(ctx, lookup); err == nil || err.Error() != "LAB_CREDENTIAL_FILE: unsupported" {
		t.Fatal("unsupported credential did not prevent startup")
	}
	if conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("listener exposed after unsupported startup")
	}
}
