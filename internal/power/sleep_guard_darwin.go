//go:build darwin

package power

import (
	"context"
	"os/exec"
	"sync"
)

// SleepGuard prevents macOS idle system sleep (`caffeinate -i`) while coding agents are actively running,
// while still allowing display sleep to save power.
type SleepGuard struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	cmd    *exec.Cmd
}

func NewSleepGuard() *SleepGuard { return &SleepGuard{} }

func (g *SleepGuard) Acquire() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cmd != nil {
		return
	}
	if _, err := exec.LookPath("caffeinate"); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "caffeinate", "-i")
	if err := cmd.Start(); err != nil {
		cancel()
		return
	}
	g.cancel = cancel
	g.cmd = cmd
}

func (g *SleepGuard) Release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cancel != nil {
		g.cancel()
		g.cancel = nil
	}
	if g.cmd != nil {
		_ = g.cmd.Wait()
		g.cmd = nil
	}
}

func (g *SleepGuard) IsActive() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cmd != nil
}
