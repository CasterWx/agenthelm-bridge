package adapter

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
)

var deepSeekThinkRegex = regexp.MustCompile(`(?s)<think>(.*?)</think>`)

// DeepSeekHarnessConfig configures the first-class DeepSeek Harness adapter.
// Supports both loopback HTTP hooks (`/hooks/deepseek`) and direct PTY / tmux wrapping.
type DeepSeekHarnessConfig struct {
	SessionID       string
	WorkingDir      string
	GitBranch       string
	Command         []string // Optional: e.g. ["deepseek-harness"] via `agenthelm run --agent deepseek_harness`
	TmuxTarget      string   // Optional: tmux pane target
	ApprovalTimeout time.Duration
}

// DeepSeekHookPayload represents structured events/hooks sent by DeepSeek Harness (`POST /hooks/deepseek`).
type DeepSeekHookPayload struct {
	SessionID string          `json:"session_id"`
	Cwd       string          `json:"cwd"`
	Event     string          `json:"event"` // Thinking | PreToolUse | PermissionRequest | PostToolUse | FileEdit | TurnComplete
	Reasoning string          `json:"reasoning"`
	ToolName  string          `json:"tool_name"`
	Command   string          `json:"command"`
	FilePath  string          `json:"file_path"`
	OldString string          `json:"old_string"`
	NewString string          `json:"new_string"`
	Diff      string          `json:"diff"`
	Output    string          `json:"output"`
	Message   string          `json:"message"`
	ToolInput json.RawMessage `json:"tool_input"`
}

// DeepSeekHarnessAdapter provides first-class DeepSeek Harness integration with
// reasoning (<think>) folding, structured Diff extraction, blocking command approvals,
// and full POSIX PTY / tmux fallback.
type DeepSeekHarnessAdapter struct {
	*GenericPTYAdapter
	approvalTimeout time.Duration
}

// NewDeepSeekHarnessAdapter constructs a first-class DeepSeek Harness adapter.
func NewDeepSeekHarnessAdapter(cfg DeepSeekHarnessConfig, broker *ApprovalBroker) *DeepSeekHarnessAdapter {
	timeout := cfg.ApprovalTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	base := NewGenericPTYAdapter(GenericPTYConfig{
		SessionID:  cfg.SessionID,
		AgentKind:  AgentDeepSeekHarness,
		WorkingDir: cfg.WorkingDir,
		GitBranch:  cfg.GitBranch,
		Command:    cfg.Command,
		TmuxTarget: cfg.TmuxTarget,
	}, broker)
	base.summary.Status = "idle"
	base.summary.LatestSummary = "DeepSeek Harness ready"

	a := &DeepSeekHarnessAdapter{
		GenericPTYAdapter: base,
		approvalTimeout:   timeout,
	}

	// Hook custom DeepSeek <think>...</think> reasoning block extractor on PTY output.
	base.customExtractor = func(cleanChunk string) {
		matches := deepSeekThinkRegex.FindAllStringSubmatch(cleanChunk, -1)
		for _, m := range matches {
			if len(m) == 2 && strings.TrimSpace(m[1]) != "" {
				body, _ := parser.TruncateOutput(strings.TrimSpace(m[1]), 64*1024)
				a.emitEvent("thinking", "DeepSeek Reasoning", firstLine(body, "Thinking..."), &body, nil)
			}
		}
	}
	return a
}

// Start runs in hook-only mode if no Command/TmuxTarget is set, or attaches PTY/tmux.
func (a *DeepSeekHarnessAdapter) Start(ctx context.Context, sink EventSink) error {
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

// HandleHook processes DeepSeek Harness loopback HTTP hook events (`POST /hooks/deepseek`).
func (a *DeepSeekHarnessAdapter) HandleHook(ctx context.Context, rawBody []byte) (int, any, error) {
	var p DeepSeekHookPayload
	if err := json.Unmarshal(rawBody, &p); err != nil {
		return 400, nil, fmt.Errorf("deepseek hook decode: %w", err)
	}
	if p.Cwd != "" && a.Summary().WorkingDir == "" {
		a.mu.Lock()
		a.summary.WorkingDir = p.Cwd
		a.summary.RepoName = RepoNameFromDir(p.Cwd)
		a.mu.Unlock()
	}

	switch p.Event {
	case "Thinking":
		if strings.TrimSpace(p.Reasoning) != "" {
			body, _ := parser.TruncateOutput(p.Reasoning, 64*1024)
			a.emitEvent("thinking", "DeepSeek Reasoning", firstLine(p.Reasoning, "Reasoning..."), &body, nil)
		}
		return 200, map[string]any{"ok": true}, nil

	case "PermissionRequest", "PreToolUse":
		tool := p.ToolName
		if tool == "" {
			tool = "Bash"
		}
		cmd := strings.TrimSpace(p.Command)
		if cmd == "" {
			cmd = extractClaudeCommandPreview(tool, p.ToolInput)
		}
		risk := parser.ClassifyCommand(tool, cmd)
		a.setStatus("waiting_approval", "DeepSeek approval: "+cmd)

		req := protocol.ApprovalRequestedParams{
			ApprovalID:     NewShortID("dsh"),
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
			return 200, map[string]any{"decision": "allow", "allow": true}, nil
		}
		a.setStatus("running", "Denied: "+cmd)
		return 200, map[string]any{
			"decision": "deny",
			"allow":    false,
			"message":  outcome.FeedbackMessage,
		}, nil

	case "FileEdit":
		if strings.TrimSpace(p.Diff) != "" {
			for _, d := range parser.ExtractUnifiedDiffs(p.Diff) {
				dc := d
				a.recordDiffStats(&dc)
				a.emitEvent("file_edit", "Edited "+dc.FilePath, fmt.Sprintf("+%d -%d lines", dc.Additions, dc.Deletions), nil, &dc)
			}
		} else if p.FilePath != "" {
			d := parser.BuildDiffFromEdit(p.FilePath, p.OldString, p.NewString)
			a.recordDiffStats(d)
			a.emitEvent("file_edit", "Edited "+d.FilePath, fmt.Sprintf("+%d -%d lines", d.Additions, d.Deletions), nil, d)
		}
		return 200, map[string]any{"ok": true}, nil

	case "PostToolUse":
		body, _ := parser.TruncateOutput(p.Output, 64*1024)
		a.emitEvent("bash_exec", "DeepSeek "+p.ToolName, firstLine(p.Output, "Completed"), &body, nil)
		return 200, map[string]any{"ok": true}, nil

	case "TurnComplete", "Stop":
		a.setStatus("idle", "DeepSeek Harness idle")
		a.emitEvent("turn_done", "Turn Complete", firstLine(p.Message, "DeepSeek Harness finished turn."), nil, nil)
		return 200, map[string]any{"ok": true}, nil

	default:
		return 200, map[string]any{"ok": true}, nil
	}
}
