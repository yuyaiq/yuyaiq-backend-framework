//go:build linux && !android

package postgres

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFilePasswordReadsRotation(t *testing.T) {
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
