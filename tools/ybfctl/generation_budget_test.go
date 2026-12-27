package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerationPhaseBudgets(t *testing.T) {
	if generationBudget(false, true) != 5*time.Minute || generationBudget(false, false) != 3*time.Minute {
		t.Fatal("historical budgets changed")
	}
	if generationBudget(true, true) != 20*time.Minute || generationBudget(true, false) != 14*time.Minute {
		t.Fatal("public overall budget")
	}
	for _, tc := range []struct {
		args  []string
		name  string
		limit time.Duration
	}{
		{[]string{"run", ogenTool}, "ogen", 6 * time.Minute},
		{[]string{"run", sqlcTool}, "sqlc", 8 * time.Minute},
		{[]string{"mod", "tidy"}, "module-tidy", 8 * time.Minute},
		{[]string{"mod", "verify"}, "module-verify", 2 * time.Minute},
		{[]string{"test", "-mod=readonly"}, "compile", 6 * time.Minute},
	} {
		phase, limit := generationPhase(tc.args)
		if phase != tc.name || limit != tc.limit {
			t.Fatalf("incorrect phase %s", phase)
		}
		err := runGenerationStep(context.Background(), func(ctx context.Context, _ string, _ ...string) error {
			deadline, ok := ctx.Deadline()
			left := time.Until(deadline)
			if !ok || left <= 0 || left > tc.limit || left < tc.limit-time.Second {
				t.Fatalf("wrong deadline %v", left)
			}
			return nil
		}, "", true, tc.args...)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestGenerationTidyRespectsPrivateAndParentBudget(t *testing.T) {
	for _, public := range []bool{false, true} {
		parent, cancel := context.WithTimeout(context.Background(), time.Minute)
		err := runGenerationStep(parent, func(ctx context.Context, _ string, _ ...string) error {
			got, ok := ctx.Deadline()
			want, _ := parent.Deadline()
			if !ok || !got.Equal(want) {
				t.Fatalf("tidy extended parent budget; public=%v", public)
			}
			if !public && ctx != parent {
				t.Fatal("private tidy acquired a phase timeout")
			}
			return nil
		}, "", public, "mod", "tidy")
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestGenerationContextPrioritizesDeadlineAndCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	err := runGenerationStep(ctx, func(ctx context.Context, _ string, _ ...string) error {
		<-ctx.Done()
		return errors.New("signal: killed confidential data")
	}, "", true, "mod", "tidy")
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "module-tidy") || strings.Contains(err.Error(), "confidential") {
		t.Fatal(err)
	}
	ctx2, stop := context.WithCancel(context.Background())
	err = runGenerationStep(ctx2, func(context.Context, string, ...string) error { stop(); return nil }, "", true, "run", sqlcTool)
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "sqlc") {
		t.Fatal(err)
	}
	invoked := false
	err = runGenerationStep(ctx2, func(context.Context, string, ...string) error { invoked = true; return nil }, "", true, "test", "./...")
	if invoked || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled step ran", err)
	}
}

func TestGenerationClassificationSanitized(t *testing.T) {
	f := func(cause error) error {
		return runGenerationStep(context.Background(), func(context.Context, string, ...string) error { return cause }, "", true, "mod", "verify")
	}
	if err := f(errors.New("sensitive command failed")); err == nil || strings.Contains(err.Error(), "sensitive") || !strings.Contains(err.Error(), "tool failed") {
		t.Fatal(err)
	}
	if err := f(errVerifiedKit); !errors.Is(err, errVerifiedKit) || !strings.Contains(err.Error(), "verified local kit") {
		t.Fatal(err)
	}
}

func TestGenerationCancelledBeforeStaging(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	stop()
	target := t.TempDir()
	_, err := generateBackendWithContext(ctx, backendPlan{}, target, target, func(string) (backendTool, error) { t.Fatal("tool initialized"); return nil, nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	entries, e := os.ReadDir(target)
	if e != nil || len(entries) != 0 {
		t.Fatal("created output")
	}
}

func TestGenerationPublicCancellationCleansStage(t *testing.T) {
	proxy := os.Getenv("UAG_TEST_PUBLIC_KIT")
	root := os.Getenv("UAG_TEST_SECURE_ROOT")
	if proxy == "" || root == "" {
		t.Skip("requires verified public kit and owned native root")
	}
	var r registry
	if err := decode(bytes.NewReader(catalog), &r); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("backend-fixtures/supplier.json")
	if err != nil {
		t.Fatal(err)
	}
	s, p, err := readBackend(r, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := releaseBackendPlan(makeBackendPlan(s, p))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	invoked := false
	_, err = generateBackendWithContext(ctx, plan, root, proxy, func(string) (backendTool, error) {
		return func(context.Context, string, ...string) error {
			invoked = true
			stop()
			return errors.New("simulated interrupted process")
		}, nil
	})
	if !invoked || !errors.Is(err, context.Canceled) {
		t.Fatal("expected cancellation in staging", err)
	}
	if _, err = os.Stat(filepath.Join(root, plan.Destination)); !os.IsNotExist(err) {
		t.Fatal("destination published")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("stage not cleaned", err)
	}
}
