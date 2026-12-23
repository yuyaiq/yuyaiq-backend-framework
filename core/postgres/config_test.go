package postgres

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func testConfig() Config {
	return Config{Host: "127.0.0.1", Port: 5432, Database: "application", Username: "login", Password: "  fixture\n",
		ConnectTimeout: time.Second, MaxConnections: 2}
}

func TestStructuredConfigPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"source mutually exclusive", func(c *Config) { c.PasswordSource = FilePassword("/does-not-exist", 42) }},
		{"missing source", func(c *Config) { c.Password = "" }},
		{"invalid host", func(c *Config) { c.Host = "127.0.0.1,other" }},
		{"TLS downgrade", func(c *Config) { c.SSLMode = "prefer" }},
		{"disable without opt-in", func(c *Config) { c.SSLMode = "disable" }},
		{"not literal loopback", func(c *Config) { c.SSLMode = "disable"; c.AllowLoopbackPlaintext = true; c.Host = "localhost" }},
		{"remote plaintext", func(c *Config) { c.SSLMode = "disable"; c.AllowLoopbackPlaintext = true; c.Host = "192.0.2.4" }},
		{"invalid CA", func(c *Config) { c.CAFile = "/nonexistent/private-marker" }},
		{"invalid pool bounds", func(c *Config) { c.MaxConnections = 0 }},
		{"invalid deadline", func(c *Config) { c.ConnectTimeout = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			tc.change(&c)
			if _, err := configured(c); !errors.Is(err, ErrConfig) || err.Error() != ErrConfig.Error() {
				t.Fatal("expected sanitized configuration rejection")
			}
		})
	}
	t.Run("verified TLS", func(t *testing.T) {
		c := testConfig()
		t.Setenv("PGHOST", "foreign.invalid")
		t.Setenv("PGPASSWORD", "foreign-marker")
		t.Setenv("PGAPPNAME", "untrusted-value")
		cfg, err := configured(c)
		if err != nil {
			t.Fatal(err)
		}
		p := cfg.ConnConfig
		if p.Host != c.Host || p.Password != c.Password || p.TLSConfig == nil || p.TLSConfig.InsecureSkipVerify ||
			p.TLSConfig.ServerName != c.Host || len(p.Fallbacks) != 0 || len(p.RuntimeParams) != 0 {
			t.Fatal("unexpected connection or TLS policy")
		}
	})
	t.Run("service file excluded", func(t *testing.T) {
		t.Setenv("PGSERVICE", "foreign-service")
		if _, err := configured(testConfig()); !errors.Is(err, ErrConfig) {
			t.Fatal("implicit service configuration accepted")
		}
	})
}

func TestPasswordHook(t *testing.T) {
	c := testConfig()
	c.Password = ""
	n := 0
	supplied := []byte("  fixture\n")
	c.PasswordSource = func(ctx context.Context) ([]byte, error) {
		n++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("source called without deadline")
		}
		if n == 2 {
			return nil, errors.New("private-marker")
		}
		return supplied, nil
	}
	cfg, err := configured(c)
	if err != nil {
		t.Fatal(err)
	}
	cc := cfg.ConnConfig.Copy()
	if err := cfg.BeforeConnect(t.Context(), cc); err != nil || cc.Password != "  fixture\n" || n != 1 || !bytes.Equal(supplied, make([]byte, len(supplied))) {
		t.Fatal("source bytes not applied and released")
	}
	if err := cfg.BeforeConnect(t.Context(), &pgx.ConnConfig{}); err != ErrCredentials || n != 2 {
		t.Fatal("expected sanitized error on second physical connection")
	}
	c.PasswordSource = func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }
	c.ConnectTimeout = time.Millisecond
	cfg, err = configured(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.BeforeConnect(t.Context(), cfg.ConnConfig.Copy()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("missing source deadline")
	}
}

func TestFilePasswordReadsRotation(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux secureconfig implementation")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "pg.pass")
	src := FilePassword(path, 100)
	if _, err := src(t.Context()); err != ErrCredentials {
		t.Fatal("missing file was accepted")
	}
	for _, want := range []string{" one\n", " two\r\n"} {
		next := filepath.Join(dir, "next")
		if os.WriteFile(next, []byte(want), 0600) != nil || os.Rename(next, path) != nil {
			t.Fatal("file rotation fixture failed")
		}
		got, err := src(t.Context())
		if err != nil || string(got) != want {
			t.Fatal("password bytes changed")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := src(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("file source ignored cancellation")
	}
}
