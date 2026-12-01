package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
)

// ClaudeCodeConfig configures a Claude Code Hook + JSONL Transcript adapter.
type ClaudeCodeConfig struct {
	SessionID         string
	WorkingDir        string
	GitBranch         string
	TranscriptPath    string
	TmuxTarget        string // Optional tmux target for injecting follow-up prompts
	ApprovalTimeout   time.Duration
	TranscriptPoll    time.Duration
}

// ClaudeCodeHookPayload represents the JSON POST body emitted by Claude Code HTTP hooks.
type ClaudeCodeHookPayload struct {
	SessionID      string          `json:"session_id"`
	TranscriptPath string          `json:"transcript_path"`
	Cwd            string          `json:"cwd"`
	HookEventName  string          `json:"hook_event_name"` // PreToolUse | PermissionRequest | PostToolUse | Notification | Stop
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolResponse   json.RawMessage `json:"tool_response"`
	Message        string          `json:"message"`
	Title          string          `json:"title"`
}

// ClaudeCodeAdapter bridges Claude Code via loopback HTTP hooks, JSONL transcript tailing,
// and optional tmux prompt injection.
type ClaudeCodeAdapter struct {
	cfg    ClaudeCodeConfig
	broker *ApprovalBroker
	tmux   *TmuxController

	mu             sync.Mutex
	sink           EventSink
	summary        protocol.SessionSummary
	transcriptPath string
	transcriptOff  int64
	seq            atomic.Uint64
	cancel               context.CancelFunc
	allowSession         map[string]bool // Tools granted "allow_session"
	lastDispatchedPrompt string
	lastDispatchedAt     time.Time
}

// NewClaudeCodeAdapter constructs a ClaudeCodeAdapter sharing the Bridge's ApprovalBroker.
func NewClaudeCodeAdapter(cfg ClaudeCodeConfig, broker *ApprovalBroker) *ClaudeCodeAdapter {
	if cfg.SessionID == "" {
		cfg.SessionID = NewUUIDv4()
	}
	if cfg.ApprovalTimeout <= 0 {
		cfg.ApprovalTimeout = 10 * time.Minute
	}
	if cfg.TranscriptPoll <= 0 {
		cfg.TranscriptPoll = 250 * time.Millisecond
	}
	if cfg.GitBranch == "" && cfg.WorkingDir != "" {
		cfg.GitBranch = DetectGitBranch(cfg.WorkingDir)
	}
	var branch *string
	if cfg.GitBranch != "" {
		b := cfg.GitBranch
		branch = &b
	}
	a := &ClaudeCodeAdapter{
		cfg:            cfg,
		broker:         broker,
		transcriptPath: cfg.TranscriptPath,
		allowSession:   make(map[string]bool),
		summary: protocol.SessionSummary{
			SessionID:     cfg.SessionID,
			RepoName:      RepoNameFromDir(cfg.WorkingDir),
			WorkingDir:    cfg.WorkingDir,
			GitBranch:     branch,
			AgentKind:     string(AgentClaudeCode),
			Status:        "idle",
			LatestSummary: "Listening for Claude Code hooks",
			UpdatedAtMs:   time.Now().UnixMilli(),
		},
	}
	if cfg.TmuxTarget != "" {
		a.tmux = NewTmuxController(cfg.TmuxTarget)
	}
	return a
}

func (a *ClaudeCodeAdapter) ID() string      { return a.cfg.SessionID }
func (a *ClaudeCodeAdapter) Kind() AgentKind { return AgentClaudeCode }

func (a *ClaudeCodeAdapter) Summary() protocol.SessionSummary {
	a.mu.Lock()
	defer a.mu.Unlock()
	cp := a.summary
	cp.LatestSeq = a.seq.Load()
	return cp
}

// Start begins incremental JSONL transcript tailing.
func (a *ClaudeCodeAdapter) Start(ctx context.Context, sink EventSink) error {
	a.mu.Lock()
	a.sink = sink
	childCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	a.mu.Unlock()

	if sink != nil {
		sink.OnSessionUpdated(a.Summary())
	}
	go a.tailLoop(childCtx)
	return nil
}

// HandleHook processes a Claude Code HTTP Hook callback (`POST /hooks/claude`).
// For `PermissionRequest` (and `PreToolUse` when tool requires approval), it blocks
// until mobile resolves or times out, returning Claude Code's exact hookSpecificOutput JSON.
func (a *ClaudeCodeAdapter) HandleHook(ctx context.Context, rawBody []byte) (int, any, error) {
	var p ClaudeCodeHookPayload
	if err := json.Unmarshal(rawBody, &p); err != nil {
		return 400, nil, fmt.Errorf("claude hook decode: %w", err)
	}

	a.mu.Lock()
	if p.Cwd != "" && a.summary.WorkingDir == "" {
		a.summary.WorkingDir = p.Cwd
		a.summary.RepoName = RepoNameFromDir(p.Cwd)
	}
	if p.TranscriptPath != "" && a.transcriptPath == "" {
		a.transcriptPath = p.TranscriptPath
	}
	sink := a.sink
	a.mu.Unlock()

	switch p.HookEventName {
	case "PermissionRequest", "PreToolUse":
		cmdPreview := extractClaudeCommandPreview(p.ToolName, p.ToolInput)
		risk := parser.ClassifyCommand(p.ToolName, cmdPreview)

		// Fast-path read-only tools on PreToolUse (still gate PermissionRequest explicitly).
		if p.HookEventName == "PreToolUse" && risk.Level == parser.RiskSafe {
			a.emitEvent("tool_read", p.ToolName, cmdPreview, nil, nil)
			return 200, map[string]any{
				"hookSpecificOutput": map[string]any{
					"hookEventName":      "PreToolUse",
					"permissionDecision": "allow",
				},
			}, nil
		}

		// Respect session-level allow for non-destructive commands.
		a.mu.Lock()
		sessionAllowed := a.allowSession[p.ToolName]
		a.mu.Unlock()
		if sessionAllowed && risk.Level != parser.RiskDestructive {
			return 200, claudeAllowResponse(p.HookEventName), nil
		}

		a.setStatus("waiting_approval", fmt.Sprintf("Approval needed: %s %s", p.ToolName, cmdPreview))
		req := protocol.ApprovalRequestedParams{
			ApprovalID:     NewShortID("appr"),
			SessionID:      a.cfg.SessionID,
			Seq:            a.seq.Add(1),
			ToolName:       p.ToolName,
			CommandPreview: cmdPreview,
			WorkingDir:     a.Summary().WorkingDir,
			RiskLevel:      string(risk.Level),
			RiskReasons:    risk.Reasons,
			ExpiresAtMs:    time.Now().Add(a.cfg.ApprovalTimeout).UnixMilli(),
		}

		outcome := a.broker.RequestAndWait(ctx, req, a.cfg.ApprovalTimeout)
		if outcome.Decision == "allow_session" && risk.Level != parser.RiskDestructive {
			a.mu.Lock()
			a.allowSession[p.ToolName] = true
			a.mu.Unlock()
		}

		if outcome.Decision == "allow" || outcome.Decision == "allow_session" {
			a.setStatus("running", fmt.Sprintf("Running %s", p.ToolName))
			return 200, claudeAllowResponse(p.HookEventName), nil
		}

		reason := outcome.FeedbackMessage
		if reason == "" {
			if outcome.Decision == "timeout" {
				reason = "Approval timed out on AgentHelm mobile client"
			} else {
				reason = "Denied by user via AgentHelm"
			}
		}
		a.setStatus("running", "Denied: "+cmdPreview)
		return 200, claudeDenyResponse(p.HookEventName, reason), nil

	case "PostToolUse":
		a.handlePostToolUse(p)
		return 200, map[string]any{"continue": true}, nil

	case "Notification":
		title := p.Title
		if title == "" {
			title = "Claude Code"
		}
		body, _ := parser.TruncateOutput(strings.TrimSpace(p.Message), 64*1024)
		a.emitEvent("assistant_msg", title, firstLine(p.Message, ""), &body, nil)
		return 200, map[string]any{"continue": true}, nil

	case "Stop":
		a.setStatus("idle", "Turn complete")
		a.emitEvent("turn_done", "Turn Complete", "Claude Code finished the current turn.", nil, nil)
		if sink != nil {
			sink.OnSessionUpdated(a.Summary())
		}
		return 200, map[string]any{"continue": true}, nil

	default:
		return 200, map[string]any{"continue": true}, nil
	}
}

func claudeAllowResponse(hookEvent string) map[string]any {
	if hookEvent == "PermissionRequest" {
		return map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName": "PermissionRequest",
				"decision": map[string]any{
					"behavior": "allow",
				},
			},
		}
	}
	return map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":      "PreToolUse",
			"permissionDecision": "allow",
		},
	}
}

func claudeDenyResponse(hookEvent, reason string) map[string]any {
	if hookEvent == "PermissionRequest" {
		return map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName": "PermissionRequest",
				"decision": map[string]any{
					"behavior": "deny",
					"message":  reason,
				},
			},
		}
	}
	return map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "deny",
			"permissionDecisionReason": reason,
		},
	}
}

func (a *ClaudeCodeAdapter) handlePostToolUse(p ClaudeCodeHookPayload) {
	toolLower := strings.ToLower(p.ToolName)
	switch toolLower {
	case "edit", "write", "multiedit":
		var input struct {
			FilePath  string `json:"file_path"`
			OldString string `json:"old_string"`
			NewString string `json:"new_string"`
			Content   string `json:"content"`
		}
		_ = json.Unmarshal(p.ToolInput, &input)
		newText := input.NewString
		if newText == "" && input.Content != "" {
			newText = input.Content
		}
		diff := parser.BuildDiffFromEdit(input.FilePath, input.OldString, newText)
		a.recordDiffStats(diff)
		a.emitEvent(
			"file_edit",
			"Edited "+input.FilePath,
			fmt.Sprintf("+%d -%d lines", diff.Additions, diff.Deletions),
			nil,
			diff,
		)
	case "bash":
		cmd := extractClaudeCommandPreview(p.ToolName, p.ToolInput)
		respText := extractCleanToolResponse(p.ToolResponse)
		truncatedText, _ := parser.TruncateOutput(respText, 64*1024)
		a.emitEvent("bash_exec", cmd, firstLine(truncatedText, "Completed"), &truncatedText, nil)
	default:
		preview := extractClaudeCommandPreview(p.ToolName, p.ToolInput)
		a.emitEvent("tool_read", p.ToolName, preview, nil, nil)
	}
}

func extractClaudeCommandPreview(toolName string, raw json.RawMessage) string {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return toolName
	}
	for _, key := range []string{"command", "file_path", "path", "pattern", "query"} {
		if v, ok := m[key].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return toolName
}

// tailLoop incrementally reads newly appended JSONL entries from Claude Code's session transcript.
func (a *ClaudeCodeAdapter) tailLoop(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.TranscriptPoll)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.drainTranscript()
		}
	}
}

func (a *ClaudeCodeAdapter) drainTranscript() {
	a.mu.Lock()
	path := a.transcriptPath
	off := a.transcriptOff
	a.mu.Unlock()
	if path == "" {
		return
	}

	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	if off > 0 {
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return
		}
	}

	reader := bufio.NewReader(f)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 && strings.HasSuffix(line, "\n") {
			off += int64(len(line))
			a.parseTranscriptLine(strings.TrimSpace(line))
		}
		if err != nil {
			break
		}
	}

	a.mu.Lock()
	a.transcriptOff = off
	a.mu.Unlock()
}

func (a *ClaudeCodeAdapter) parseTranscriptLine(line string) {
	if line == "" {
		return
	}
	var entry struct {
		Type             string `json:"type"`
		IsSidechain      bool   `json:"isSidechain"`
		IsCompactSummary bool   `json:"isCompactSummary"`
		Message          struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		return
	}
	if entry.IsSidechain || entry.IsCompactSummary {
		return
	}
	if entry.Type != "user" && entry.Type != "assistant" {
		return
	}

	// Handle plain string content (e.g. Claude Code user messages: {"role":"user","content":"你好"})
	var plainContent string
	if err := json.Unmarshal(entry.Message.Content, &plainContent); err == nil {
		txt := strings.TrimSpace(plainContent)
		if txt == "" || isInternalSystemPrompt(txt) {
			return
		}
		if entry.Message.Role == "user" || entry.Type == "user" {
			if a.consumeDispatchedDuplicate(txt) {
				return
			}
			body, _ := parser.TruncateOutput(txt, 16*1024)
			a.emitEvent("user_msg", "User", firstLine(txt, txt), &body, nil)
		} else {
			body, _ := parser.TruncateOutput(txt, 64*1024)
			a.emitEvent("assistant_msg", "Claude Code", firstLine(txt, ""), &body, nil)
		}
		return
	}

	var blocks []json.RawMessage
	if err := json.Unmarshal(entry.Message.Content, &blocks); err != nil {
		return
	}
	for _, rawBlock := range blocks {
		var blk struct {
			Type     string          `json:"type"`
			Thinking string          `json:"thinking"`
			Text     string          `json:"text"`
			Name     string          `json:"name"`
			Input    json.RawMessage `json:"input"`
		}
		if err := json.Unmarshal(rawBlock, &blk); err != nil {
			continue
		}
		switch blk.Type {
		case "thinking":
			if strings.TrimSpace(blk.Thinking) != "" {
				body, _ := parser.TruncateOutput(strings.TrimSpace(blk.Thinking), 64*1024)
				a.emitEvent("thinking", "Thinking", firstLine(blk.Thinking, "Reasoning..."), &body, nil)
			}
		case "text":
			txt := strings.TrimSpace(blk.Text)
			if txt != "" && !isInternalSystemPrompt(txt) {
				kind := "assistant_msg"
				title := "Claude Code"
				if entry.Message.Role == "user" {
					if a.consumeDispatchedDuplicate(txt) {
						continue
					}
					kind = "user_msg"
					title = "User"
				}
				body, _ := parser.TruncateOutput(txt, 64*1024)
				a.emitEvent(kind, title, firstLine(txt, ""), &body, nil)
			}
		case "tool_use":
			switch strings.ToLower(blk.Name) {
			case "edit", "write", "multiedit":
				var in struct {
					FilePath  string `json:"file_path"`
					OldString string `json:"old_string"`
					NewString string `json:"new_string"`
					Content   string `json:"content"`
				}
				_ = json.Unmarshal(blk.Input, &in)
				nt := in.NewString
				if nt == "" {
					nt = in.Content
				}
				diff := parser.BuildDiffFromEdit(in.FilePath, in.OldString, nt)
				a.recordDiffStats(diff)
				a.emitEvent("file_edit", "Edited "+in.FilePath, fmt.Sprintf("+%d -%d", diff.Additions, diff.Deletions), nil, diff)
			case "bash":
				cmd := extractClaudeCommandPreview(blk.Name, blk.Input)
				a.emitEvent("bash_exec", cmd, cmd, nil, nil)
			default:
				if title, summary, body, ok := parseAskUserQuestionPayload(blk.Name, blk.Input); ok {
					a.emitEvent("question", title, summary, &body, nil)
					a.setStatus("waiting_approval", summary)
				} else if title, summary, body, ok := parsePlanChecklistPayload(blk.Name, blk.Input); ok {
					a.emitEvent("plan", title, summary, &body, nil)
				} else {
					preview := extractClaudeCommandPreview(blk.Name, blk.Input)
					a.emitEvent("tool_read", blk.Name, preview, nil, nil)
				}
			}
		}
	}
}

func (a *ClaudeCodeAdapter) recordDispatchedPrompt(text string) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return
	}
	a.mu.Lock()
	a.lastDispatchedPrompt = trimmed
	a.lastDispatchedAt = time.Now()
	a.mu.Unlock()
}

func (a *ClaudeCodeAdapter) consumeDispatchedDuplicate(text string) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lastDispatchedPrompt != "" && time.Since(a.lastDispatchedAt) < 45*time.Second && a.lastDispatchedPrompt == trimmed {
		a.lastDispatchedPrompt = ""
		return true
	}
	return false
}

func (a *ClaudeCodeAdapter) SendPrompt(ctx context.Context, text string) error {
	if a.tmux == nil {
		return fmt.Errorf("claude_code hook-only session cannot accept remote prompts (launch with `agenthelm claude` or tmux)")
	}
	if err := a.tmux.SendKeys(ctx, text, true); err != nil {
		return err
	}
	a.recordDispatchedPrompt(text)
	a.emitEvent("user_msg", "Dispatched", text, nil, nil)
	a.setStatus("running", firstLine(text, "Running task"))
	return nil
}

func (a *ClaudeCodeAdapter) ResolveApproval(_ context.Context, params protocol.ApprovalResolveParams) error {
	return a.broker.Resolve(params, "ios_client")
}

func (a *ClaudeCodeAdapter) WritePTY(data []byte) error {
	if a.tmux != nil {
		return a.tmux.SendLiteralBytes(context.Background(), data)
	}
	return nil
}

func (a *ClaudeCodeAdapter) ResizePTY(cols, rows uint16) error {
	if a.tmux != nil {
		return a.tmux.Resize(context.Background(), cols, rows)
	}
	return nil
}

func (a *ClaudeCodeAdapter) Close() error {
	a.mu.Lock()
	if a.cancel != nil {
		a.cancel()
	}
	a.mu.Unlock()
	return nil
}

func (a *ClaudeCodeAdapter) setStatus(status, summary string) {
	a.mu.Lock()
	a.summary.Status = status
	a.summary.LatestSummary = summary
	a.summary.UpdatedAtMs = time.Now().UnixMilli()
	a.summary.LatestSeq = a.seq.Load()
	s := a.summary
	sink := a.sink
	a.mu.Unlock()
	if sink != nil {
		sink.OnSessionUpdated(s)
	}
}

func (a *ClaudeCodeAdapter) recordDiffStats(d *protocol.DiffFile) {
	if d == nil {
		return
	}
	a.mu.Lock()
	a.summary.TotalAdditions += d.Additions
	a.summary.TotalDeletions += d.Deletions
	a.summary.ModifiedFileCount++
	a.mu.Unlock()
}

func (a *ClaudeCodeAdapter) emitEvent(kind, title, summary string, body *string, diff *protocol.DiffFile) {
	seq := a.seq.Add(1)
	ev := protocol.TimelineEventParams{
		SessionID:       a.cfg.SessionID,
		Seq:             seq,
		TimestampMs:     time.Now().UnixMilli(),
		Kind:            kind,
		Title:           title,
		Summary:         summary,
		CollapsibleBody: body,
		Diff:            diff,
	}
	a.mu.Lock()
	a.summary.LatestSeq = seq
	a.summary.LatestSummary = summary
	a.summary.UpdatedAtMs = ev.TimestampMs
	sink := a.sink
	a.mu.Unlock()
	if sink != nil {
		sink.OnTimelineEvent(ev)
	}
}

func firstLine(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	runes := []rune(s)
	if len(runes) > 100 {
		return string(runes[:97]) + "..."
	}
	return s
}

func isInternalSystemPrompt(s string) bool {
	trimmed := strings.TrimSpace(s)
	return strings.HasPrefix(trimmed, "<system-reminder>") ||
		strings.HasPrefix(trimmed, "<command-message>") ||
		strings.HasPrefix(trimmed, "<local-command-") ||
		strings.HasPrefix(trimmed, "# AGENTS.md instructions") ||
		strings.HasPrefix(trimmed, "<skills_instructions>") ||
		strings.HasPrefix(trimmed, "<turn_aborted>") ||
		strings.HasPrefix(trimmed, "This session is being continued from a previous conversation")
}

func extractCleanToolResponse(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	// If it's a JSON string, unquote cleanly
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	// If it's a structured Claude tool_response object {stdout, stderr, output, content}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		var parts []string
		for _, k := range []string{"stdout", "output", "content", "stderr"} {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				parts = append(parts, strings.TrimSpace(v))
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "\n")
		}
	}
	return trimmed
}
