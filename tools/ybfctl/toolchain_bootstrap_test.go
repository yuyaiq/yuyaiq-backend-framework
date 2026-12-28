package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestToolBootstrapIdentityLock(t *testing.T) {
	for _, s := range generatorToolSpecs {
		t.Run(s.name, func(t *testing.T) {
			sum, e := publicGeneratorTools.ReadFile("public-tools/" + s.name + ".sum")
			if e != nil {
				t.Fatal(e)
			}
			mod, e := publicGeneratorTools.ReadFile("public-tools/" + s.name + ".mod")
			if e != nil {
				t.Fatal(e)
			}
			if toolCacheKey(s, mod, sum) == toolCacheKey(s, mod, append(append([]byte(nil), sum...), 'x')) {
				t.Fatal("cache key did not bind lock")
			}
			get := func(p, v string) *debug.Module {
				for _, line := range strings.Split(string(sum), "\n") {
					f := strings.Fields(line)
					if len(f) == 3 && f[0] == p && f[1] == v {
						return &debug.Module{Path: p, Version: v, Sum: f[2]}
					}
				}
				t.Fatalf("missing lock %s", p)
				return nil
			}
			i := &debug.BuildInfo{Path: s.pkg, Main: *get(s.module, s.version), GoVersion: "go1.27.5", Deps: []*debug.Module{get("golang.org/x/net", "v0.64.0")}, Settings: []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}, {Key: "GOOS", Value: runtime.GOOS}, {Key: "GOARCH", Value: runtime.GOARCH}, {Key: "-trimpath", Value: "true"}}}
			if s.name == "sqlc" {
				i.Deps = append(i.Deps, get("google.golang.org/grpc", "v1.83.2"), get("github.com/google/cel-go", "v0.30.0"))
			}
			if !verifyToolIdentity(i, s, sum) {
				t.Fatal("correct identity rejected")
			}
			orig := i.Main.Version
			i.Main.Version = "v0.0.0"
			if verifyToolIdentity(i, s, sum) {
				t.Fatal("wrong version")
			}
			i.Main.Version = orig
			orig = i.Deps[0].Sum
			i.Deps[0].Sum = "h1:bad"
			if verifyToolIdentity(i, s, sum) {
				t.Fatal("wrong checksum")
			}
			i.Deps[0].Sum = orig
			i.Deps[0].Replace = &debug.Module{Path: "example.invalid"}
			if verifyToolIdentity(i, s, sum) {
				t.Fatal("replace accepted")
			}
			i.Deps[0].Replace = nil
			i.Settings[0].Value = "1"
			if verifyToolIdentity(i, s, sum) {
				t.Fatal("wrong build settings")
			}
		})
	}
}

func TestToolBootstrapAtomicPublication(t *testing.T) {
	r, base := testOutputRoot(t)
	key := strings.Repeat("f", 64) + ".bundle"
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, data := range [][]byte{[]byte("first"), []byte("second")} {
		wg.Add(1)
		go func(b []byte) { defer wg.Done(); results <- publishToolBundle(t.Context(), r, key, b) }(data)
	}
	wg.Wait()
	close(results)
	ok, exists := 0, 0
	for e := range results {
		if e == nil {
			ok++
		} else if errors.Is(e, fs.ErrExist) {
			exists++
		} else {
			t.Fatal(e)
		}
	}
	if ok != 1 || exists != 1 {
		t.Fatalf("unexpected publish outcome %d, %d", ok, exists)
	}
	b, e := os.ReadFile(filepath.Join(base, key))
	if e != nil || (string(b) != "first" && string(b) != "second") {
		t.Fatal("invalid winner")
	}
	entries, e := os.ReadDir(base)
	if e != nil || len(entries) != 1 {
		t.Fatal("provisional bundle remained")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e = publishToolBundle(ctx, r, "cancelled.bundle", []byte("not valid")); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(base, "cancelled.bundle")); !errors.Is(e, fs.ErrNotExist) {
		t.Fatal("cancelled cache committed")
	}
}

func TestToolBootstrapRejectsCorruption(t *testing.T) {
	r, base := testOutputRoot(t)
	s := generatorToolSpecs[0]
	sum, _ := publicGeneratorTools.ReadFile("public-tools/ogen.sum")
	key := "corrupt.bundle"
	if e := publishToolBundle(t.Context(), r, key, toolBundle([]byte("not an executable"))); e != nil {
		t.Fatal(e)
	}
	if _, e := readToolBundle(r, key, s, sum); e == nil {
		t.Fatal("untrusted executable accepted")
	}
	f, e := os.OpenFile(filepath.Join(base, key), os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.WriteAt([]byte("X"), 0)
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = readToolBundle(r, key, s, sum); e == nil || !strings.Contains(e.Error(), "checksum") {
		t.Fatal("corrupt bundle accepted", e)
	}
}

func TestToolBootstrapBoundaries(t *testing.T) {
	if bootstrapBudget != 40*time.Minute || toolBuildBudget != 20*time.Minute || generationBudget(true, true) != 20*time.Minute {
		t.Fatal("wrong bounded budgets")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	t.Setenv("YBF_TOOL_CACHE_ROOT", "relative-not-allowed")
	if _, e := preparePublicTools(ctx, "", "", nil); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled bootstrap started", e)
	}
	if _, e := openToolCache(); e == nil {
		t.Fatal("relative cache root admitted")
	}
}
