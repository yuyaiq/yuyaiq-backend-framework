//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ownedTestProbe(pid int) (func() bool, func(), error) {
	path := fmt.Sprintf("/proc/%d/stat", pid)
	state := func() (string, string, error) {
		b, e := os.ReadFile(path)
		if e != nil {
			return "", "", e
		}
		s := string(b)
		i := strings.LastIndex(s, ") ")
		if i < 0 {
			return "", "", fmt.Errorf("invalid proc stat")
		}
		f := strings.Fields(s[i+2:])
		if len(f) < 20 {
			return "", "", fmt.Errorf("short proc stat")
		}
		return f[0], f[19], nil
	}
	_, start, e := state()
	if e != nil {
		return nil, nil, e
	}
	return func() bool { s, now, e := state(); return e == nil && now == start && s != "Z" && s != "X" }, func() {}, nil
}

// Only run inside the explicitly isolated diagnostic lab. The legacy direct
// CommandContext kill does not own descendants. The fixture can terminate
// itself via its private stop file; the lab is also destroyed on completion.
func TestLegacyDirectCancellationGap(t *testing.T) {
	if os.Getenv("YBF_OWNED_LEGACY_LAB") != "1" {
		t.Skip("isolated diagnostic only")
	}
	dir := t.TempDir()
	defer os.WriteFile(filepath.Join(dir, "stop-grandchild"), nil, 0600)
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestOwnedProcessHelper$")
	cmd.Env = append(os.Environ(), "YBF_OWNED_FIXTURE=child", "YBF_OWNED_FIXTURE_DIR="+dir)
	cmd.WaitDelay = 5 * time.Second
	done := make(chan error, 1)
	go func() { _, e := cmd.Output(); done <- e }()
	_ = fixturePID(t, filepath.Join(dir, "child.pid"))
	gp := fixturePID(t, filepath.Join(dir, "grandchild.pid"))
	probe, closeProbe, e := ownedTestProbe(gp)
	if e != nil {
		t.Fatal(e)
	}
	defer closeProbe()
	cancel()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("legacy wait exceeded bound")
	}
	if !probe() {
		t.Fatal("legacy live descendant was not reproduced")
	}
	t.Logf("legacy direct cancel returned with live grandchild %d", gp)
	if e = os.WriteFile(filepath.Join(dir, "stop-grandchild"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && probe() {
		time.Sleep(20 * time.Millisecond)
	}
	if probe() {
		t.Fatal("fixture self-stop failed")
	}
}
