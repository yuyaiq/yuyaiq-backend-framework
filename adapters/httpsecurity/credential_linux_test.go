//go:build linux && !android

package httpsecurity_test

import (
	"os"
	"path/filepath"
	"testing"

	hs "github.com/yuyaiq/yuyaiq-backend-framework/adapters/httpsecurity"
)

func TestFileCredentialsAndEvidenceReal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "technical-value")
	write := func(v string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	remove := func() {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	checkCredentialsAndEvidenceReal(t, hs.FileCredential(path), write, remove)
}
