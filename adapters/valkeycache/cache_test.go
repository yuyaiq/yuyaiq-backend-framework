package valkeycache

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestScopedKey(t *testing.T) {
	c := &Cache{namespace: "products-v1"}
	a, err := c.key(Scope{"ab", "c", "original"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []Scope{{"a", "bc", "original"}, {"ab", "c", "updated"}, {"second-tenant", "c", "original"}} {
		k, err := c.key(s)
		if err != nil || k == a || strings.Contains(k, "original") {
			t.Fatalf("scope collision or disclosure for %#v", s)
		}
	}
	if _, err := c.key(Scope{"", "c", "original"}); !errors.Is(err, ErrScope) {
		t.Fatal(err)
	}
	if _, err := c.key(Scope{"a", strings.Repeat("z", 513), "original"}); !errors.Is(err, ErrScope) {
		t.Fatal(err)
	}
}
func TestRejectUnverifiedEndpoint(t *testing.T) {
	const a = "127.0.0.1:1"
	cfg := Config{Address: a, Namespace: "cache-v1", TTL: time.Second, Timeout: time.Millisecond, MaxValueBytes: 512, MaxInFlight: 1}
	tests := []func(*Config){
		func(c *Config) { c.Address = "https://example.invalid" },
		func(c *Config) { c.AllowLoopbackPlaintext = false },
		func(c *Config) { c.AllowLoopbackPlaintext = true; c.Password = "synthetic" },
		func(c *Config) { c.AllowLoopbackPlaintext = true; c.Address = "example.invalid:1234" },
		func(c *Config) { c.Namespace = "abc:bad"; c.AllowLoopbackPlaintext = true },
		func(c *Config) { c.TLS = &tls.Config{InsecureSkipVerify: true} }, // explicitly rejected by Open
		func(c *Config) { c.TLS = &tls.Config{ServerName: "different.invalid"} },
		func(c *Config) { c.TLS = &tls.Config{MaxVersion: tls.VersionTLS12} },
	}
	for i, change := range tests {
		b := cfg
		change(&b)
		if _, err := Open(b); !errors.Is(err, ErrConfig) {
			t.Errorf("%d: %v", i, err)
		}
	}
}
func TestNoNetworkOnAuthorizationErrorOrPreCanceled(t *testing.T) {
	c := &Cache{}
	denied := errors.New("fixture denied")
	got := 0
	auth := func(context.Context) (Scope, error) { got++; return Scope{}, denied }
	source := func(context.Context, Scope) ([]byte, error) { t.Error("source invoked"); return nil, nil }
	if _, err := c.Load(t.Context(), auth, source); !errors.Is(err, denied) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Load(ctx, auth, source); !errors.Is(err, context.Canceled) || got != 1 {
		t.Fatal(err)
	}
}
func TestCacheOperationBudgetAndAdmission(t *testing.T) {
	c := &Cache{timeout: time.Second, inFlight: make(chan struct{}, 1)}
	parent, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	go func() {
		_, err, _ := runCacheOp(c, parent, func(context.Context) (int, error) {
			close(entered)
			<-release
			return 9, nil
		})
		finished <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("work not admitted")
	}
	if _, _, ok := runCacheOp(c, t.Context(), func(context.Context) (int, error) { return 1, nil }); ok {
		t.Fatal("admission not bounded")
	}
	select {
	case err := <-finished:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("caller blocked after deadline")
	}
	if _, _, ok := runCacheOp(c, t.Context(), func(context.Context) (int, error) { return 1, nil }); ok {
		t.Fatal("worker capacity released before real completion")
	}
	close(release)
	c.workers.Wait()
	if v, err, ok := runCacheOp(c, t.Context(), func(context.Context) (int, error) { return 1, nil }); err != nil || !ok || v != 1 {
		t.Fatal("capacity not released", err)
	}
}
func TestUnreachableEndpointErrorIsSanitized(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().String()
	_ = l.Close()
	_, err = Open(Config{Address: a, Namespace: "fixture", TTL: time.Second, Timeout: 20 * time.Millisecond,
		MaxValueBytes: 10, MaxInFlight: 1, AllowLoopbackPlaintext: true})
	if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), a) {
		t.Fatal(err)
	}
}
