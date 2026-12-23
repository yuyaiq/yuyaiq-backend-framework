//go:build !linux || android

package secureconfig

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadSecretFileUnsupported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "valid-fixture")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "fixture" {
		t.Fatal("invalid fixture")
	}
	raw, err := ReadSecretFile("LAB_FILE", path, FileOptions{MaxBytes: 64})
	var issue Issue
	if raw != nil || !errors.As(err, &issue) || issue.Code() != Unsupported || err.Error() != "LAB_FILE: unsupported" {
		t.Fatal("unsupported file custody did not fail closed")
	}
}
