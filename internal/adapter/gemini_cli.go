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

// GeminiCLIConfig configures the Gemini CLI hook + PTY adapter.
type GeminiCLIConfig struct {
	SessionID       string
	WorkingDir      string
	GitBranch       string
	Command         []string
	TmuxTarget      string
	ApprovalTimeout time.Duration
}

// GeminiCLIAdapter handles Gemini CLI `BeforeTool`/`AfterTool`/`Notification` hooks and PTY/tmux sessions.
type GeminiCLIAdapter struct {
	*GenericPTYAdapter
	approvalTimeout time.Duration
}

// NewGeminiCLIAdapter creates a Gemini CLI adapter.
func NewGeminiCLIAdapter(cfg GeminiCLIConfig, broker *ApprovalBroker) *GeminiCLIAdapter {
	timeout := cfg.ApprovalTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	base := NewGenericPTYAdapter(GenericPTYConfig{
		SessionID:  cfg.SessionID,
		AgentKind:  AgentGeminiCLI,
		WorkingDir: cfg.WorkingDir,
		GitBranch:  cfg.GitBranch,
		Command:    cfg.Command,
		TmuxTarget: cfg.TmuxTarget,
	}, broker)
	base.summary.Status = "idle"
	base.summary.LatestSummary = "Gemini CLI ready"
	return &GeminiCLIAdapter{
		GenericPTYAdapter: base,
		approvalTimeout:   timeout,
	}
}

func (a *GeminiCLIAdapter) Start(ctx context.Context, sink EventSink) error {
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

func (a *GeminiCLIAdapter) HandleHook(ctx context.Context, rawBody []byte) (int, any, error) {
	var p struct {
		HookEventName string          `json:"hook_event_name"`
		ToolName      string          `json:"tool_name"`
		ToolInput     json.RawMessage `json:"tool_input"`
		Message       string          `json:"message"`
	}
	if err := json.Unmarshal(rawBody, &p); err != nil {
		return 400, nil, fmt.Errorf("gemini hook decode: %w", err)
	}
	switch p.HookEventName {
	case "BeforeTool":
		cmd := extractClaudeCommandPreview(p.ToolName, p.ToolInput)
		risk := parser.ClassifyCommand(p.ToolName, cmd)
		if risk.Level == parser.RiskSafe {
			return 200, map[string]any{"decision": "allow"}, nil
		}
		a.setStatus("waiting_approval", "Gemini approval: "+cmd)
		outcome := a.broker.RequestAndWait(ctx, protocol.ApprovalRequestedParams{
			ApprovalID:     NewShortID("gem"),
			SessionID:      a.ID(),
			Seq:            a.seq.Add(1),
			ToolName:       p.ToolName,
			CommandPreview: cmd,
			WorkingDir:     a.Summary().WorkingDir,
			RiskLevel:      string(risk.Level),
			RiskReasons:    risk.Reasons,
		}, a.approvalTimeout)
		if outcome.Decision == "allow" || outcome.Decision == "allow_session" {
			a.setStatus("running", "Running: "+cmd)
			return 200, map[string]any{"decision": "allow"}, nil
		}
		return 200, map[string]any{"decision": "deny", "reason": outcome.FeedbackMessage}, nil
	case "Notification":
		if strings.TrimSpace(p.Message) != "" {
			a.emitEvent("assistant_msg", "Gemini CLI", firstLine(p.Message, ""), nil, nil)
		}
		return 200, map[string]any{"ok": true}, nil
	default:
		return 200, map[string]any{"ok": true}, nil
	}
}
