package adapter

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// TmuxPane describes a discovered tmux pane running a CLI coding agent.
type TmuxPane struct {
	Target  string // e.g. "work:0.0"
	Session string
	Command string
	Cwd     string
}

// TmuxController wraps `tmux` subcommands for zero-restart session attach & keystroke injection.
type TmuxController struct {
	Target string
}

// NewTmuxController creates a controller targeting a tmux session/window/pane (e.g. "work" or "work:0.0").
func NewTmuxController(target string) *TmuxController {
	return &TmuxController{Target: target}
}

// TmuxAvailable returns true if the `tmux` binary is present on PATH.
func TmuxAvailable() bool {
	_, err := exec.LookPath("tmux")
	return err == nil
}

// ListTmuxPanes enumerates active tmux panes on the local host.
func ListTmuxPanes(ctx context.Context) ([]TmuxPane, error) {
	if !TmuxAvailable() {
		return nil, errors.New("tmux not installed")
	}
	out, err := exec.CommandContext(
		ctx,
		"tmux", "list-panes", "-a",
		"-F", "#{session_name}:#{window_index}.#{pane_index}\t#{session_name}\t#{pane_current_command}\t#{pane_current_path}",
	).Output()
	if err != nil {
		return nil, err
	}
	var panes []TmuxPane
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 4 {
			continue
		}
		panes = append(panes, TmuxPane{
			Target:  parts[0],
			Session: parts[1],
			Command: parts[2],
			Cwd:     parts[3],
		})
	}
	return panes, nil
}

// SendKeys injects text into the tmux pane, optionally pressing Enter.
func (t *TmuxController) SendKeys(ctx context.Context, text string, pressEnter bool) error {
	if !TmuxAvailable() {
		return errors.New("tmux not installed")
	}
	if err := exec.CommandContext(ctx, "tmux", "send-keys", "-t", t.Target, "-l", text).Run(); err != nil {
		return err
	}
	if pressEnter {
		return exec.CommandContext(ctx, "tmux", "send-keys", "-t", t.Target, "Enter").Run()
	}
	return nil
}

// SendLiteralBytes sends raw keystrokes (including Ctrl+C / Esc / arrows) as hex bytes via `tmux send-keys -H`.
func (t *TmuxController) SendLiteralBytes(ctx context.Context, raw []byte) error {
	if !TmuxAvailable() {
		return errors.New("tmux not installed")
	}
	if len(raw) == 0 {
		return nil
	}
	args := []string{"send-keys", "-t", t.Target, "-H"}
	for _, b := range raw {
		args = append(args, hex.EncodeToString([]byte{b}))
	}
	return exec.CommandContext(ctx, "tmux", args...).Run()
}

// CapturePane snapshots recent pane scrollback (with ANSI escape sequences preserved via -e).
func (t *TmuxController) CapturePane(ctx context.Context, lines int) ([]byte, error) {
	if !TmuxAvailable() {
		return nil, errors.New("tmux not installed")
	}
	if lines <= 0 {
		lines = 200
	}
	return exec.CommandContext(
		ctx,
		"tmux", "capture-pane", "-p", "-e", "-t", t.Target,
		"-S", fmt.Sprintf("-%d", lines),
	).Output()
}

// Resize attempts to resize the tmux window for the target pane.
func (t *TmuxController) Resize(ctx context.Context, cols, rows uint16) error {
	if !TmuxAvailable() {
		return nil
	}
	return exec.CommandContext(
		ctx,
		"tmux", "resize-window", "-t", t.Target,
		"-x", fmt.Sprintf("%d", cols),
		"-y", fmt.Sprintf("%d", rows),
	).Run()
}
