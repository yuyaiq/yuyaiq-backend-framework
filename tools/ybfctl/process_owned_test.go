//go:build linux || windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestOwnedProcessHelper(t *testing.T) {
	role := os.Getenv("YBF_OWNED_FIXTURE")
	if role == "" {
		return
	}
	dir := os.Getenv("YBF_OWNED_FIXTURE_DIR")
	switch role {
	case "echo":
		fmt.Print("normal exit")
		os.Exit(0)
	case "grandchild":
		if err := os.WriteFile(filepath.Join(dir, "grandchild.pid"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
			os.Exit(9)
		}
		for i := 0; ; i++ {
			if _, e := os.Stat(filepath.Join(dir, "stop-grandchild")); e == nil {
				os.Exit(0)
			}
			if err := os.WriteFile(filepath.Join(dir, "heartbeat"), []byte(strconv.Itoa(i)), 0600); err != nil {
				os.Exit(9)
			}
			time.Sleep(25 * time.Millisecond)
		}
	case "child", "leave":
		exe, err := os.Executable()
		if err != nil {
			os.Exit(9)
		}
		child := exec.Command(exe, "-test.run=^TestOwnedProcessHelper$")
		child.Env = append(os.Environ(), "YBF_OWNED_FIXTURE=grandchild")
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if child.Start() != nil {
			os.Exit(9)
		}
		if err = os.WriteFile(filepath.Join(dir, "child.pid"), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
			os.Exit(9)
		}
		if role == "leave" {
			for {
				if _, err = os.Stat(filepath.Join(dir, "exit-leader")); err == nil {
					os.Exit(0)
				}
				time.Sleep(25 * time.Millisecond)
			}
		}
		if child.Wait() != nil {
			os.Exit(8)
		}
		os.Exit(0)
	}
	os.Exit(9)
}
func fixturePID(t *testing.T, name string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		b, e := os.ReadFile(name)
		if e == nil {
			pid, e := strconv.Atoi(strings.TrimSpace(string(b)))
			if e == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("fixture process did not start")
	return 0
}
func TestOwnedProcessLifecycle(t *testing.T) {
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	t.Run("normal", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.Command(exe, "-test.run=^TestOwnedProcessHelper$")
		cmd.Env = append(os.Environ(), "YBF_OWNED_FIXTURE=echo")
		out, _, e := ownedCommandOutput(ctx, cmd)
		if e != nil || string(out) != "normal exit" {
			t.Fatalf("normal execution failed: %v", e)
		}
	})
	for _, mode := range []string{"cancel", "deadline", "leader-exit"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			var ctx context.Context
			var cancel context.CancelFunc
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
			} else {
				ctx, cancel = context.WithTimeout(t.Context(), 8*time.Second)
			}
			defer cancel()
			role := "child"
			if mode == "leader-exit" {
				role = "leave"
			}
			cmd := exec.Command(exe, "-test.run=^TestOwnedProcessHelper$")
			cmd.Env = append(os.Environ(), "YBF_OWNED_FIXTURE="+role, "YBF_OWNED_FIXTURE_DIR="+dir)
			result := make(chan error, 1)
			go func() { _, _, err := ownedCommandOutput(ctx, cmd); result <- err }()
			cp := fixturePID(t, filepath.Join(dir, "child.pid"))
			gp := fixturePID(t, filepath.Join(dir, "grandchild.pid"))
			childProbe, childClose, e := ownedTestProbe(cp)
			if e != nil {
				t.Fatal(e)
			}
			defer childClose()
			grandProbe, grandClose, e := ownedTestProbe(gp)
			if e != nil {
				t.Fatal(e)
			}
			defer grandClose()
			if !childProbe() || !grandProbe() {
				t.Fatal("fixture not live before cancellation")
			}
			start := time.Now()
			switch mode {
			case "cancel":
				cancel()
			case "leader-exit":
				if e := os.WriteFile(filepath.Join(dir, "exit-leader"), nil, 0600); e != nil {
					t.Fatal(e)
				}
			}
			select {
			case got := <-result:
				if mode == "cancel" && !errors.Is(got, context.Canceled) {
					t.Fatalf("cancel: %v", got)
				}
				if mode == "deadline" && !errors.Is(got, context.DeadlineExceeded) {
					t.Fatalf("deadline: %v", got)
				}
				if mode == "leader-exit" && got != nil {
					t.Fatalf("normal leader exit: %v", got)
				}
			case <-time.After(12 * time.Second):
				t.Fatal("owned execution did not return")
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && (childProbe() || grandProbe()) {
				time.Sleep(20 * time.Millisecond)
			}
			if childProbe() || grandProbe() {
				t.Fatal("owned live descendant after bounded cleanup")
			}
			t.Logf("child=%d grandchild=%d no live descendants observed after %v", cp, gp, time.Since(start))
		})
	}
}
func TestVersionProbeParentCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, e := pinnedGenerationToolContext(ctx, t.TempDir(), nil, false)
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
func TestGenerationCleanupErrorNotMaskedByContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	err := runGenerationStep(ctx, func(context.Context, string, ...string) error { cancel(); return errOwnedCleanup }, "", true, "mod", "tidy")
	if !errors.Is(err, errOwnedCleanup) {
		t.Fatal(err)
	}
}
