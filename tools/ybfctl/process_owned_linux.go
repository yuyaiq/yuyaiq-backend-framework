//go:build linux

package main

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func runOwnedCommand(ctx context.Context, cmd *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	done := make(chan error, 1)
	// Observe exit without reaping the group leader. Its PID cannot be
	// recycled until Wait; all negative-PID signals happen before that.
	go func() {
		var info unix.Siginfo
		for {
			err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			done <- err
			return
		}
	}()
	var cause error
	var observed bool
	select {
	case err := <-done:
		observed = true
		if err != nil {
			// Ownership could not be established through waitid. Never
			// signal a numeric group on this path.
			_ = cmd.Process.Kill()
			go cmd.Wait()
			return errOwnedCleanup
		}
	case <-ctx.Done():
		cause = ctx.Err()
	}
	// The launch created its own group; the unreaped leader anchors its
	// identity. Also terminate residual group members on normal leader exit.
	if err := unix.Kill(-pid, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		_ = cmd.Process.Kill()
		if !observed {
			go func() { <-done; _ = cmd.Wait() }()
		} else {
			go cmd.Wait()
		}
		return errOwnedCleanup
	}
	if !observed {
		timer := time.NewTimer(ownedCleanupBudget)
		defer timer.Stop()
		select {
		case err := <-done:
			if err != nil {
				go cmd.Wait()
				return errOwnedCleanup
			}
		case <-timer.C:
			go func() { <-done; _ = cmd.Wait() }()
			return errOwnedCleanup
		}
	}
	err := cmd.Wait()
	if cause != nil {
		return cause
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
