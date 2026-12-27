package main

import (
	"context"
	"errors"
	"os/exec"
	"sync"
	"time"
)

// An owned process is started in an OS containment boundary before it can
// spawn children. Keep the launch, wait and cancellation in a single owner.
var errOwnedCleanup = errors.New("owned subprocess cleanup not confirmed")

const ownedCleanupBudget = 5 * time.Second

// Keep diagnostics bounded and private. Only the exact version probe needs
// stdout; the tool runner inspects stderr for existing kit classifications.
type toolCapture struct {
	mu   sync.Mutex
	data []byte
}

func (b *toolCapture) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const limit = 128 << 10
	n := len(p)
	if n >= limit {
		b.data = append(b.data[:0], p[n-limit:]...)
	} else {
		if drop := len(b.data) + n - limit; drop > 0 {
			copy(b.data, b.data[drop:])
			b.data = b.data[:len(b.data)-drop]
		}
		b.data = append(b.data, p...)
	}
	return n, nil
}
func (b *toolCapture) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.data...)
}
func ownedCommandOutput(ctx context.Context, cmd *exec.Cmd) ([]byte, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var stdout, stderr toolCapture
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = ownedCleanupBudget
	err := runOwnedCommand(ctx, cmd)
	return stdout.bytes(), stderr.bytes(), err
}
