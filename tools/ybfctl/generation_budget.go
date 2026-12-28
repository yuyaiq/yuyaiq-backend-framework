package main

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Public pinned tool bootstrap is separately bounded before generation.
// Runtime phases retain independent ceilings. Historical private mode keeps its original
// three/five minute budget. No unbounded retry or timeout override is accepted.
func publicGeneration(distribution string) bool {
	return distribution == publicRelease || distribution == publicSimulation
}

func generationBudget(public, backend bool) time.Duration {
	if !public {
		if backend {
			return 5 * time.Minute
		}
		return 3 * time.Minute
	}
	if backend {
		return 20 * time.Minute
	}
	return 14 * time.Minute
}

func generationPhase(args []string) (string, time.Duration) {
	if len(args) >= 2 {
		switch {
		case args[0] == "run" && args[1] == ogenTool:
			return "ogen", 6 * time.Minute
		case args[0] == "run" && args[1] == sqlcTool:
			return "sqlc", 8 * time.Minute
		case args[0] == "mod" && args[1] == "tidy":
			return "module-tidy", 8 * time.Minute
		case args[0] == "mod" && args[1] == "verify":
			return "module-verify", 2 * time.Minute
		case args[0] == "test":
			return "compile", 6 * time.Minute
		}
	}
	return "tool", 2 * time.Minute
}

var errVerifiedKit = errors.New("private module missing or invalid in the verified local kit")

func generationStepError(phase string, err error) error {
	switch {
	case errors.Is(err, errOwnedCleanup):
		return fmt.Errorf("generation %s: %w", phase, errOwnedCleanup)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("generation %s: cancelled: %w", phase, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("generation %s: deadline exceeded; check network, Go toolchain and available CPU/memory: %w", phase, context.DeadlineExceeded)
	case errors.Is(err, errVerifiedKit):
		return fmt.Errorf("generation %s: %w", phase, errVerifiedKit)
	default:
		// Do not expose subprocess stdout/stderr, arguments, environment or paths.
		return fmt.Errorf("generation %s: tool failed; verify pinned toolchain and module availability", phase)
	}
}

func runGenerationStep(parent context.Context, tool backendTool, dir string, public bool, args ...string) error {
	phase, budget := generationPhase(args)
	ctx := parent
	if public {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, budget)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return generationStepError(phase, err)
	}
	err := tool(ctx, dir, args...)
	if errors.Is(err, errOwnedCleanup) {
		return generationStepError(phase, err)
	}
	// CommandContext can return ExitError (e.g. signal: killed) when the
	// context expires. Check the context before classifying subprocess errors.
	if cause := ctx.Err(); cause != nil {
		return generationStepError(phase, cause)
	}
	if err != nil {
		return generationStepError(phase, err)
	}
	return nil
}
