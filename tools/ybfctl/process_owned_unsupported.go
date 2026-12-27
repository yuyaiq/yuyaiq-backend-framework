//go:build !windows && !linux

package main

import (
	"context"
	"errors"
	"os/exec"
)

func runOwnedCommand(context.Context, *exec.Cmd) error {
	return errors.New("owned process execution unsupported on this platform")
}
