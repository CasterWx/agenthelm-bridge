package adapter

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
)

// CodexCLIConfig configures the first-class OpenAI Codex CLI adapter
// (HTTP hooks + PTY/tmux + Codex patch extraction).
type CodexCLIConfig struct {
	SessionID       string
	WorkingDir      string
	GitBranch       string
	Command         []string // Optional: e.g. ["codex"] when spawned directly via `agenthelm run --agent codex`
	TmuxTarget      string   // Optional: tmux attach target
	ApprovalTimeout time.Duration
}

// CodexHookPayload represents a local Codex CLI hook callback (`POST /hooks/codex`).
type CodexHookPayload struct {
	SessionID     string          `json:"session_id"`
	Cwd           string          `json:"cwd"`
	Event         string          `json:"event"` // PreToolUse | PermissionRequest | PostToolUse | Stop | PatchApplied
	ToolName      string          `json:"tool_name"`
	Command       string          `json:"command"`
	Patch         string          `json:"patch"`
	Output        string          `json:"output"`
	Message       string          `json:"message"`
	ToolInput     json.RawMessage `json:"tool_input"`
}

// CodexCLIAdapter combines Codex CLI HTTP hooks with native POSIX PTY / tmux control
// and Codex `*** Update File:` patch parsing.
type CodexCLIAdapter struct {
	*GenericPTYAdapter
	approvalTimeout time.Duration
}

// NewCodexCLIAdapter creates a first-class Codex CLI adapter.
func NewCodexCLIAdapter(cfg CodexCLIConfig, broker *ApprovalBroker) *CodexCLIAdapter {
	timeout := cfg.ApprovalTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	base := NewGenericPTYAdapter(GenericPTYConfig{
		SessionID:  cfg.SessionID,
		AgentKind:  AgentCodexCLI,
		WorkingDir: cfg.WorkingDir,
		GitBranch:  cfg.GitBranch,
		Command:    cfg.Command,
		TmuxTarget: cfg.TmuxTarget,
	}, broker)
	base.summary.Status = "idle"
	base.summary.LatestSummary = "Codex CLI ready"
	return &CodexCLIAdapter{
		GenericPTYAdapter: base,
		approvalTimeout:   timeout,
	}
}

// Start runs in hook-only mode when neither Command nor TmuxTarget is set,
// or launches PTY/tmux streaming when configured.
func (a *CodexCLIAdapter) Start(ctx context.Context, sink EventSink) error {
	if len(a.cfg.Command) == 0 && a.tmux == nil {
		a.mu.Lock()
		a.sink = sink
		a.mu.Unlock()
		if sink != nil {
			sink.OnSessionUpdated(a.Summary())
		}
		return nil
	}
	return a.GenericPTYAdapter.Start(ctx, sink)
}

// HandleHook processes Codex CLI local HTTP hooks (`POST /hooks/codex`).
func (a *CodexCLIAdapter) HandleHook(ctx context.Context, rawBody []byte) (int, any, error) {
	var p CodexHookPayload
	if err := json.Unmarshal(rawBody, &p); err != nil {
		return 400, nil, fmt.Errorf("codex hook decode: %w", err)
	}
	if p.Cwd != "" && a.Summary().WorkingDir == "" {
		a.mu.Lock()
		a.summary.WorkingDir = p.Cwd
		a.summary.RepoName = RepoNameFromDir(p.Cwd)
		a.mu.Unlock()
	}

	switch p.Event {
	case "PermissionRequest", "PreToolUse":
		tool := p.ToolName
		if tool == "" {
			tool = "shell"
		}
		cmd := strings.TrimSpace(p.Command)
		if cmd == "" {
			cmd = extractClaudeCommandPreview(tool, p.ToolInput)
		}
		risk := parser.ClassifyCommand(tool, cmd)
		a.setStatus("waiting_approval", "Codex approval: "+cmd)

		req := protocol.ApprovalRequestedParams{
			ApprovalID:     NewShortID("cdx"),
			SessionID:      a.ID(),
			Seq:            a.seq.Add(1),
			ToolName:       tool,
			CommandPreview: cmd,
			WorkingDir:     a.Summary().WorkingDir,
			RiskLevel:      string(risk.Level),
			RiskReasons:    risk.Reasons,
			ExpiresAtMs:    time.Now().Add(a.approvalTimeout).UnixMilli(),
		}
		outcome := a.broker.RequestAndWait(ctx, req, a.approvalTimeout)
		if outcome.Decision == "allow" || outcome.Decision == "allow_session" {
			a.setStatus("running", "Running: "+cmd)
			return 200, map[string]any{"decision": "allow", "approved": true}, nil
		}
		a.setStatus("running", "Denied: "+cmd)
		return 200, map[string]any{
			"decision": "deny",
			"approved": false,
			"reason":   outcome.FeedbackMessage,
		}, nil

	case "PatchApplied", "PostToolUse":
		if strings.TrimSpace(p.Patch) != "" {
			diffs := parser.ExtractUnifiedDiffs(p.Patch)
			for i := range diffs {
				d := diffs[i]
				a.recordDiffStats(&d)
				a.emitEvent("file_edit", "Edited "+d.FilePath, fmt.Sprintf("+%d -%d lines", d.Additions, d.Deletions), nil, &d)
			}
		} else if strings.TrimSpace(p.Output) != "" {
			body, _ := parser.TruncateOutput(p.Output, 64*1024)
			a.emitEvent("bash_exec", "Codex "+p.ToolName, firstLine(p.Output, "Completed"), &body, nil)
		}
		return 200, map[string]any{"ok": true}, nil

	case "Stop":
		a.setStatus("idle", "Codex turn complete")
		a.emitEvent("turn_done", "Turn Complete", firstLine(p.Message, "Codex CLI finished task."), nil, nil)
		return 200, map[string]any{"ok": true}, nil

	default:
		return 200, map[string]any{"ok": true}, nil
	}
}
