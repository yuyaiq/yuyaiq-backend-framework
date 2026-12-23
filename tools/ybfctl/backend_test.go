package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleSpec(t *testing.T) string {
	t.Helper()
	b, e := os.ReadFile("backend-fixtures/supplier.json")
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}

func TestBackendValidation(t *testing.T) {
	good := sampleSpec(t)
	for _, tc := range []struct {
		name, doc string
		accepted  bool
	}{
		{"good", good, true},
		{"schema", strings.Replace(good, "ybf.generator/v1", "ybf.generator/v2", 1), false},
		{"duplicate", strings.Replace(good, `"tenantIsolation": true`, `"tenantIsolation": true,"TenantIsolation":false`, 1), false},
		{"unknown", strings.Replace(good, `"tenantIsolation": true`, `"tenantIsolation": true,"command":"echo bad"`, 1), false},
		{"duplicate-field", strings.Replace(good, `"name":"name"`, `"name":"code"`, 1), false},
		{"type", strings.Replace(good, `"type":"string"`, `"type":"sql"`, 1), false},
		{"reserved", strings.Replace(good, `"name": "supplier"`, `"name":"select"`, 1), false},
		{"identifier", strings.Replace(good, `"name": "supplier"`, `"name":"../supplier"`, 1), false},
		{"operation", strings.Replace(good, `"list":`, `"drop":`, 1), false},
		{"action", strings.Replace(good, `"supplier.get"`, `"supplier.list"`, 1), false},
		{"capability", strings.Replace(good, `"enable":[]`, `"enable":["valkey"]`, 1), false},
		{"tenant", strings.Replace(good, `"tenantIsolation": true`, `"tenantIsolation": false`, 1), false},
		{"oversize", strings.Repeat(" ", maxInput+1), false},
		{"depth", strings.Repeat("[", 17) + strings.Repeat("]", 17), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			e := run([]string{"backend", "validate"}, strings.NewReader(tc.doc), &out, os.LookupEnv)
			if (e == nil) != tc.accepted {
				t.Fatalf("unexpected validation result: %v", e)
			}
		})
	}
}

func TestBackendPlanDeterministic(t *testing.T) {
	s := sampleSpec(t)
	var previous []byte
	for range 2 {
		var out bytes.Buffer
		if e := run([]string{"backend", "plan"}, strings.NewReader(s), &out, os.LookupEnv); e != nil {
			t.Fatal(e)
		}
		if previous != nil && !bytes.Equal(previous, out.Bytes()) {
			t.Fatal("non-reproducible plan")
		}
		previous = out.Bytes()
	}
}

func TestBackendFilesystem(t *testing.T) {
	base := t.TempDir()
	other := t.TempDir()
	root, e := openSecureOutputRoot(base)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	for _, name := range []string{"../escape", "/absolute", "name/child", "Upper"} {
		if out, e := root.reserve(name, nil); e == nil {
			out.close()
			t.Fatal("accepted invalid output path")
		}
	}
	if e = os.Symlink(other, filepath.Join(base, "linked")); e != nil {
		t.Fatal(e)
	}
	if out, e := root.inspect("linked", false); e == nil {
		out.close()
		t.Fatal("followed application symlink")
	}
	if e = os.Mkdir(filepath.Join(base, "Existing"), 0700); e != nil {
		t.Fatal(e)
	}
	if out, e := root.reserve("existing", nil); e == nil {
		out.close()
		t.Fatal("accepted case collision")
	}
	output, e := root.reserve("clean", nil)
	if e != nil {
		t.Fatal(e)
	}
	output.close()
	previous, e := root.inspect("clean", false)
	if e != nil || previous == nil {
		t.Fatal("preexisting empty destination rejected", e)
	}
	defer previous.close()
	out, e := root.reserve("clean", previous)
	if e != nil {
		t.Fatal("preexisting empty destination rejected", e)
	}
	defer out.close()
	if e = os.Mkdir(filepath.Join(base, "clean", "target"), 0700); e != nil {
		t.Fatal(e)
	}
	sentinel := filepath.Join(base, "clean", "target", "sentinel")
	if e = os.WriteFile(sentinel, []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = publishSecureOutput(t.Context(), root, out, map[string][]byte{"aaa": []byte("first"), "target/sentinel": []byte("changed"), "generation.json": []byte("{}")}); e == nil {
		t.Fatal("overwrote existing file")
	}
	if b, e := os.ReadFile(sentinel); e != nil || string(b) != "untouched" {
		t.Fatal("sentinel modified")
	}
	if _, e = os.Stat(filepath.Join(base, "clean", "generation.json")); !os.IsNotExist(e) {
		t.Fatal("partial write published a manifest")
	}
	if e = os.Symlink(other, filepath.Join(base, "clean", "escape")); e != nil {
		t.Fatal(e)
	}
	if e = publishSecureOutput(t.Context(), root, out, map[string][]byte{"escape/out": []byte("x"), "generation.json": []byte("{}")}); e == nil {
		t.Fatal("escaped via symlink")
	}
	if _, e = os.Stat(filepath.Join(other, "out")); !os.IsNotExist(e) {
		t.Fatal("wrote outside the root")
	}
}

func TestBackendToolFailureDoesNotPublish(t *testing.T) {
	proxy := os.Getenv("UAG_TEST_CORE_PROXY")
	if proxy == "" {
		t.Skip("requires verified local module artifact")
	}
	t.Setenv("TMPDIR", t.TempDir())
	var r registry
	if err := decode(bytes.NewReader(catalog), &r); err != nil {
		t.Fatal(err)
	}
	s, p, e := readBackend(r, strings.NewReader(sampleSpec(t)))
	if e != nil {
		t.Fatal(e)
	}
	target := t.TempDir()
	_, e = generateBackendWith(makeBackendPlan(s, p), target, proxy, func(string) (backendTool, error) {
		return func(context.Context, string, ...string) error { return os.ErrInvalid }, nil
	})
	if e == nil {
		t.Fatal("tool failure ignored")
	}
	for _, d := range []string{target, os.Getenv("TMPDIR")} {
		if ls, e := os.ReadDir(d); e != nil || len(ls) > 0 {
			t.Fatal("tool failure published files or left private scratch")
		}
	}
}

func TestBackendCompilationFailureDoesNotPublish(t *testing.T) {
	proxy := os.Getenv("UAG_TEST_CORE_PROXY")
	if proxy == "" {
		t.Skip("requires verified local Core module artifact")
	}
	t.Setenv("TMPDIR", t.TempDir())
	var r registry
	if err := decode(bytes.NewReader(catalog), &r); err != nil {
		t.Fatal(err)
	}
	s, p, err := readBackend(r, strings.NewReader(sampleSpec(t)))
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	destination := filepath.Join(target, s.Name)
	if err = os.Mkdir(destination, 0700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(target, "existing.txt")
	if err = os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	reached := false
	m, err := generateBackendWith(makeBackendPlan(s, p), target, proxy, func(path string) (backendTool, error) {
		base, err := pinnedBackendTool(path)
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context, dir string, args ...string) error {
			if args[0] == "test" {
				reached = true
				// Inject invalid Go test source into private staging, never the destination.
				if e := os.WriteFile(filepath.Join(dir, "broken_test.go"), []byte("package app\nfunc broken("), 0600); e != nil {
					return e
				}
			}
			return base(ctx, dir, args...)
		}, nil
	})
	if err == nil || !reached || len(m.Files) != 0 {
		t.Fatalf("expected real compiler failure before a manifest: %v", err)
	}
	for _, dir := range []string{destination, os.Getenv("TMPDIR")} {
		if entries, e := os.ReadDir(dir); e != nil || len(entries) != 0 {
			t.Fatal("invalid application published or staging not cleaned")
		}
	}
	if b, e := os.ReadFile(sentinel); e != nil || string(b) != "keep" {
		t.Fatal("preexisting file changed")
	}
}
