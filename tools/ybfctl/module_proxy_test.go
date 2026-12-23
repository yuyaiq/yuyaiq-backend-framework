package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGuardedModuleProxySeparatesPrivateAndPublic(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if !strings.HasPrefix(r.URL.Path, "/example.test/public/") {
			t.Error("non-public path left the resolver")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	root := t.TempDir()
	private := strings.TrimSuffix(repo, "/") + "/core/@v/v0.0.1.mod"
	file := filepath.Join(root, filepath.FromSlash(private))
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("module "+repo+"core\n"), 0600); err != nil {
		t.Fatal(err)
	}
	gateway := httptest.NewServer(guardedModuleProxy(http.FileServer(http.Dir(root)), upstream.URL))
	defer gateway.Close()
	for _, test := range []struct {
		name, path string
		status     int
	}{
		{"found", "/" + private, 200},
		{"missing official", "/" + repo + "core/@v/v0.0.2.mod", 404},
		{"missing historical", "/" + historicalModuleRoot + "/core/@v/v0.0.2.mod", 404},
		{"escaped case", "/github.com/!yuyaiq/private/@v/list", 404},
		{"sumdb not proxied", "/sumdb/sum.golang.org/supported", 404},
		{"public", "/example.test/public/@v/v0.0.1.mod", 200},
	} {
		r, err := gateway.Client().Get(gateway.URL + test.path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != test.status {
			t.Fatalf("%s status %d, want %d", test.name, r.StatusCode, test.status)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("public origin calls = %d, want 1", calls.Load())
	}
}

func TestPinnedDefaultPrivateMissUsesVerifiedKitOnly(t *testing.T) {
	out, err := exec.Command("go", "version").Output()
	if err != nil || !strings.HasPrefix(string(out), "go version go1.27.5 ") {
		t.Skip("exact Go 1.27.5 not available")
	}
	t.Setenv("UAG_OFFLINE", "")
	t.Setenv("GOMODCACHE", t.TempDir())
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "go.mod"), []byte("module example.test/consumer\n\ngo 1.27.5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run, err := pinnedGenerationTool(t.TempDir(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{repo + "core", historicalModuleRoot + "/core"} {
		err := run(context.Background(), d, "mod", "download", m+"@v0.0.1-ybf.lab.namespace.20261211")
		if err == nil || !strings.Contains(err.Error(), "private module missing or invalid in the verified local kit") {
			t.Fatalf("expected explicit local-kit failure, got %v", err)
		}
	}
}
