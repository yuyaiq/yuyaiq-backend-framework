//go:build !linux || android

package postgres

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFilePasswordUnsupported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pg.pass")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	src := FilePassword(path, 100)
	if raw, err := src(t.Context()); raw != nil || err != ErrCredentials {
		t.Fatal("unsupported file password did not fail closed")
	}
	c := testConfig()
	c.Password = ""
	c.PasswordSource = src
	cfg, err := configured(c)
	if err != nil {
		t.Fatal(err)
	}
	cc := cfg.ConnConfig.Copy()
	if err := cfg.BeforeConnect(t.Context(), cc); err != ErrCredentials || cc.Password != "" {
		t.Fatal("unsupported password source admitted a connection")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if raw, err := src(ctx); raw != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("file source ignored cancellation")
	}
}
