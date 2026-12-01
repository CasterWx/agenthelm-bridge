package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
)

// GenericPTYConfig configures a universal PTY / tmux adapter covering Aider,
// DeepSeek Harness, Codex CLI, Gemini CLI, or any arbitrary terminal coding agent.
type GenericPTYConfig struct {
	SessionID         string
	AgentKind         AgentKind
	WorkingDir        string
	GitBranch         string
	Command           []string // Spawned inside a real POSIX PTY when non-empty
	Env               []string // Optional extra environment variables
	TmuxTarget        string   // Attached via tmux when Command is empty
	InitialCols       uint16
	InitialRows       uint16
	PromptSilenceWait time.Duration // Silence duration after a [y/N] prompt before escalating approval
	LocalOutput       io.Writer     // Optional local stdout mirror for dual-control interactive CLI
	Model             string
	PermissionMode    string
	Effort            string
}

// GenericPTYAdapter manages a native POSIX PTY child process (or tmux pane) with
// 16ms raw frame coalescing and streaming ANSI semantic extraction (Diff + interactive approvals).
type GenericPTYAdapter struct {
	cfg    GenericPTYConfig
	broker *ApprovalBroker
	tmux   *TmuxController

	mu              sync.Mutex
	sink            EventSink
	summary         protocol.SessionSummary
	ptmx            *os.File
	cmd             *exec.Cmd
	coalescer       *protocol.PTYCoalescer
	seq             atomic.Uint64
	ctx             context.Context
	cancel          context.CancelFunc
	doneCh          chan struct{}
	doneOnce        sync.Once
	cleanAccum           strings.Builder
	silenceTimer         *time.Timer
	idleTimer            *time.Timer
	activePromptID       string
	lastPromptLine       string
	lastEmittedLine      string
	lastDispatchedPrompt string
	lastDispatchedAt     time.Time
	lastAssistantAt      time.Time
	customExtractor      func(cleanChunk string) // Optional agent-specific semantic hook (e.g. DeepSeek <think>)
}

// NewGenericPTYAdapter creates a new universal POSIX PTY / tmux adapter.
func NewGenericPTYAdapter(cfg GenericPTYConfig, broker *ApprovalBroker) *GenericPTYAdapter {
	if cfg.SessionID == "" {
		cfg.SessionID = NewUUIDv4()
	}
	if cfg.AgentKind == "" {
		cfg.AgentKind = AgentGenericPTY
	}
	if cfg.InitialCols == 0 {
		cfg.InitialCols = 120
	}
	if cfg.InitialRows == 0 {
		cfg.InitialRows = 40
	}
	if cfg.PromptSilenceWait <= 0 {
		cfg.PromptSilenceWait = 120 * time.Millisecond
	}
	if cfg.GitBranch == "" && cfg.WorkingDir != "" {
		cfg.GitBranch = DetectGitBranch(cfg.WorkingDir)
	}
	var branch *string
	if cfg.GitBranch != "" {
		b := cfg.GitBranch
		branch = &b
	}
	a := &GenericPTYAdapter{
		cfg:    cfg,
		broker: broker,
		doneCh: make(chan struct{}),
		summary: protocol.SessionSummary{
			SessionID:     cfg.SessionID,
			RepoName:      RepoNameFromDir(cfg.WorkingDir),
			WorkingDir:    cfg.WorkingDir,
			GitBranch:     branch,
			AgentKind:     string(cfg.AgentKind),
			Status:        "idle",
			LatestSummary: fmt.Sprintf("实时终端已就绪 (%s)", cfg.AgentKind),
			UpdatedAtMs:   time.Now().UnixMilli(),
			HasPTY:         len(cfg.Command) > 0 || cfg.TmuxTarget != "",
			PTYCols:        cfg.InitialCols,
			PTYRows:        cfg.InitialRows,
			Model:          cfg.Model,
			PermissionMode: cfg.PermissionMode,
			Effort:         cfg.Effort,
		},
	}
	if cfg.TmuxTarget != "" {
		a.tmux = NewTmuxController(cfg.TmuxTarget)
	}
	return a
}

func (a *GenericPTYAdapter) ID() string      { return a.cfg.SessionID }
func (a *GenericPTYAdapter) Kind() AgentKind { return a.cfg.AgentKind }

func (a *GenericPTYAdapter) Summary() protocol.SessionSummary {
	a.mu.Lock()
	defer a.mu.Unlock()
	cp := a.summary
	cp.LatestSeq = a.seq.Load()
	return cp
}

// Start launches the child command in a real POSIX PTY (or attaches to tmux) and starts streaming.
func (a *GenericPTYAdapter) Start(ctx context.Context, sink EventSink) error {
	a.mu.Lock()
	a.sink = sink
	childCtx, cancel := context.WithCancel(ctx)
	a.ctx = childCtx
	a.cancel = cancel
	a.coalescer = protocol.NewPTYCoalescer(16*time.Millisecond, 32*1024, func(batch []byte) {
		a.mu.Lock()
		s := a.sink
		a.mu.Unlock()
		if s != nil {
			s.OnPTYOutput(a.cfg.SessionID, batch)
		}
		a.processSemanticChunk(batch)
	})
	a.mu.Unlock()

	if len(a.cfg.Command) > 0 {
		cmd := exec.CommandContext(childCtx, a.cfg.Command[0], a.cfg.Command[1:]...)
		if a.cfg.WorkingDir != "" {
			cmd.Dir = a.cfg.WorkingDir
		}
		cmd.Env = append(os.Environ(), "TERM=xterm-256color")
		cmd.Env = append(cmd.Env, a.cfg.Env...)

		ptmx, err := startCommandInPTY(cmd, a.cfg.InitialCols, a.cfg.InitialRows)
		if err != nil {
			cancel()
			return fmt.Errorf("generic_pty start: %w", err)
		}
		a.mu.Lock()
		a.ptmx = ptmx
		a.cmd = cmd
		a.mu.Unlock()

		if sink != nil {
			sink.OnSessionUpdated(a.Summary())
		}
		a.startTranscriptTailer(childCtx)
		go a.readPTYLoop(childCtx, ptmx, cmd)
		return nil
	}

	if a.tmux != nil {
		if sink != nil {
			sink.OnSessionUpdated(a.Summary())
		}
		go a.pollTmuxLoop(childCtx)
		return nil
	}

	cancel()
	return errors.New("generic_pty: either Command or TmuxTarget must be provided")
}

// Done returns a channel that closes when the child PTY process exits.
func (a *GenericPTYAdapter) Done() <-chan struct{} { return a.doneCh }

func (a *GenericPTYAdapter) readPTYLoop(ctx context.Context, ptmx *os.File, cmd *exec.Cmd) {
	defer func() {
		a.mu.Lock()
		c := a.coalescer
		a.mu.Unlock()
		if c != nil {
			c.Flush()
		}
		_ = cmd.Wait()
		a.setStatus("idle", "Process exited")
		a.emitEvent("turn_done", "Process Finished", "Terminal command exited.", nil, nil)
		a.doneOnce.Do(func() { close(a.doneCh) })
	}()

	buf := make([]byte, 8192)
	for {
		n, err := ptmx.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			if a.cfg.LocalOutput != nil {
				_, _ = a.cfg.LocalOutput.Write(chunk)
			}
			a.mu.Lock()
			c := a.coalescer
			a.mu.Unlock()
			if c != nil {
				c.Push(chunk)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return
			}
			return
		}
	}
}

func (a *GenericPTYAdapter) pollTmuxLoop(ctx context.Context) {
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	var prev string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			raw, err := a.tmux.CapturePane(ctx, 200)
			if err != nil {
				continue
			}
			cur := string(raw)
			if cur == prev {
				continue
			}
			delta := cur
			if prev != "" && strings.HasPrefix(cur, prev) {
				delta = cur[len(prev):]
			}
			prev = cur
			if len(delta) > 0 {
				a.mu.Lock()
				c := a.coalescer
				a.mu.Unlock()
				if c != nil {
					c.Push([]byte(delta))
				}
			}
		}
	}
}

func (a *GenericPTYAdapter) processSemanticChunk(raw []byte) {
	clean := parser.StripANSI(string(raw))
	if strings.TrimSpace(clean) == "" {
		return
	}

	a.mu.Lock()
	// Keep rolling 32KB semantic window for multi-chunk diffs and prompts.
	if a.cleanAccum.Len() > 32*1024 {
		kept := a.cleanAccum.String()
		a.cleanAccum.Reset()
		a.cleanAccum.WriteString(kept[len(kept)-8192:])
	}
	a.cleanAccum.WriteString(clean)
	accum := a.cleanAccum.String()
	custom := a.customExtractor
	a.mu.Unlock()

	if custom != nil {
		custom(clean)
	}

	// 1. Extract unified diffs / Codex patches when present
	if strings.Contains(accum, "@@") && (strings.Contains(accum, "diff --git ") || strings.Contains(accum, "+++ ") || strings.Contains(accum, "*** Update File: ")) {
		diffs := parser.ExtractUnifiedDiffs(accum)
		if len(diffs) > 0 {
			for i := range diffs {
				d := diffs[i]
				a.recordDiffStats(&d)
				a.emitEvent(
					"file_edit",
					"Edited "+d.FilePath,
					fmt.Sprintf("+%d -%d lines", d.Additions, d.Deletions),
					nil,
					&d,
				)
			}
			a.mu.Lock()
			a.cleanAccum.Reset()
			a.mu.Unlock()
			return
		}
	}

	// 2. Detect interactive approval prompt or idle return-to-prompt after output silence
	a.mu.Lock()
	if a.silenceTimer != nil {
		a.silenceTimer.Stop()
	}
	wait := a.cfg.PromptSilenceWait
	a.silenceTimer = time.AfterFunc(wait, func() {
		a.inspectTrailingOutput()
	})
	if a.idleTimer != nil {
		a.idleTimer.Stop()
	}
	a.idleTimer = time.AfterFunc(2800*time.Millisecond, func() {
		a.checkReturnToIdle()
	})
	a.mu.Unlock()
}

// checkReturnToIdle transitions a PTY session from "running" back to "idle" once output
// has settled for ~2.8s and either an assistant message was recently emitted or the TUI
// shows an interactive input prompt (e.g. Claude Code ❯, Codex ›, Gemini >, or shell prompt).
func (a *GenericPTYAdapter) checkReturnToIdle() {
	a.mu.Lock()
	status := a.summary.Status
	hasApproval := a.activePromptID != ""
	accum := a.cleanAccum.String()
	lastAsst := a.lastAssistantAt
	lastDisp := a.lastDispatchedAt
	a.mu.Unlock()

	if status != "running" || hasApproval {
		return
	}
	// If an assistant reply was emitted after the last user prompt and PTY has gone silent, mark idle immediately.
	if !lastAsst.IsZero() && (lastDisp.IsZero() || !lastAsst.Before(lastDisp)) {
		a.setStatus("idle", "Ready for input")
		return
	}
	// Check tail of cleaned PTY output for interactive prompt indicators
	tail := accum
	if len(tail) > 1200 {
		tail = tail[len(tail)-1200:]
	}
	low := strings.ToLower(tail)
	// Do NOT mark idle if TUI explicitly indicates active generation/execution
	if strings.Contains(low, "esc to interrupt") || strings.Contains(low, "ctrl+c to interrupt") {
		// Re-check once more if still quiet later
		return
	}
	if strings.Contains(tail, "❯") ||
		strings.Contains(tail, "› ") ||
		strings.Contains(low, "? for shortcuts") ||
		strings.Contains(low, "shift+tab to cycle") ||
		strings.Contains(low, "context left") ||
		strings.Contains(low, "type your message") ||
		strings.HasSuffix(strings.TrimSpace(tail), ">") ||
		strings.HasSuffix(strings.TrimSpace(tail), "$") {
		a.setStatus("idle", "Ready for input")
	}
}

func (a *GenericPTYAdapter) inspectTrailingOutput() {
	a.mu.Lock()
	accum := a.cleanAccum.String()
	prevPrompt := a.lastPromptLine
	hasActive := a.activePromptID != ""
	a.mu.Unlock()

	if !hasActive {
		if detected, ok := parser.DetectApprovalPrompt(accum); ok && detected.PromptLine != prevPrompt {
			a.escalateApproval(detected)
			return
		}
	}
	// Do NOT dump raw TUI chrome/menus/status bars as noisy semantic bubbles;
	// live terminal output is rendered faithfully by the 2D VT100 emulator, while
	// the semantic stream stays reserved for Diffs, Approvals, <think>, and prompts.
}

func extractReadableSnippet(clean string) string {
	var kept []string
	for _, rawLine := range strings.Split(clean, "\n") {
		line := strings.TrimSpace(rawLine)
		if len(line) < 3 {
			continue
		}
		// Skip pure box-drawing / separator / spinner chrome lines
		trimmedBox := strings.Trim(line, "─━═│┃╭╮╰╯┌┐└┘├┤┬┴┼▀▄█░▒▓·•⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ -_=~")
		if len(trimmedBox) < 2 {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		return ""
	}
	if len(kept) > 12 {
		kept = kept[len(kept)-12:]
	}
	return strings.Join(kept, "\n")
}

func (a *GenericPTYAdapter) escalateApproval(detected *parser.DetectedPrompt) {
	apprID := NewShortID("pty")
	a.mu.Lock()
	a.activePromptID = apprID
	a.lastPromptLine = detected.PromptLine
	adapterCtx := a.ctx
	a.mu.Unlock()
	if adapterCtx == nil {
		adapterCtx = context.Background()
	}
	a.setStatus("waiting_approval", "Waiting approval: "+detected.CommandPreview)

	req := protocol.ApprovalRequestedParams{
		ApprovalID:     apprID,
		SessionID:      a.cfg.SessionID,
		Seq:            a.seq.Add(1),
		ToolName:       detected.ToolName,
		CommandPreview: detected.CommandPreview,
		WorkingDir:     a.Summary().WorkingDir,
		RiskLevel:      string(detected.Risk.Level),
		RiskReasons:    detected.Risk.Reasons,
		ExpiresAtMs:    time.Now().Add(10 * time.Minute).UnixMilli(),
	}

	// Wait asynchronously scoped to adapterCtx so closing the session never leaks a goroutine
	// or injects a delayed `n\r` 10 minutes later!
	go func() {
		outcome := a.broker.RequestAndWait(adapterCtx, req, 10*time.Minute)
		a.mu.Lock()
		if a.activePromptID == apprID {
			a.activePromptID = ""
		}
		a.cleanAccum.Reset()
		a.mu.Unlock()

		// If the session context was cancelled (session exited/stopped), do NOT write keystrokes.
		if adapterCtx.Err() != nil {
			return
		}

		useInkMenu := detected.IsNumberedMenu || a.cfg.AgentKind == AgentClaudeCode
		if outcome.Decision == "allow_session" {
			if useInkMenu {
				_ = a.WritePTY([]byte("2"))
			} else {
				_ = a.WritePTY([]byte("y\r"))
			}
			a.setStatus("running", "Approved session: "+detected.CommandPreview)
		} else if outcome.Decision == "allow" {
			if useInkMenu {
				_ = a.WritePTY([]byte("1"))
			} else {
				_ = a.WritePTY([]byte("y\r"))
			}
			a.setStatus("running", "Approved: "+detected.CommandPreview)
		} else {
			if useInkMenu {
				_ = a.WritePTY([]byte("\x1b"))
			} else {
				_ = a.WritePTY([]byte("n\r"))
			}
			a.setStatus("running", "Denied: "+detected.CommandPreview)
		}
	}()
}

func (a *GenericPTYAdapter) recordDispatchedPrompt(text string) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return
	}
	a.mu.Lock()
	a.lastDispatchedPrompt = trimmed
	a.lastDispatchedAt = time.Now()
	a.lastAssistantAt = time.Time{}
	a.mu.Unlock()
}

func (a *GenericPTYAdapter) consumeDispatchedDuplicate(text string) bool {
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

func (a *GenericPTYAdapter) SendPrompt(ctx context.Context, text string) error {
	// Verify we have an active PTY or tmux target BEFORE mutating status or emitting user_msg,
	// so hook-only or exited sessions never get stuck in "running".
	a.mu.Lock()
	hasTarget := a.ptmx != nil || a.tmux != nil
	a.mu.Unlock()
	if !hasTarget {
		return errors.New("generic_pty: no active PTY or tmux target")
	}

	if a.tmux != nil {
		if err := a.tmux.SendKeys(ctx, text, true); err != nil {
			return err
		}
		a.recordDispatchedPrompt(text)
		a.emitEvent("user_msg", "Dispatched", text, nil, nil)
		a.setStatus("running", firstLine(text, "Running task"))
		return nil
	}
	// Write prompt text and Enter separately with a brief pause so full-screen TUIs
	// (Claude Code Ink, Codex ratatui/crossterm) submit instead of treating \r as paste.
	if err := a.WritePTY([]byte(text)); err != nil {
		return err
	}
	time.Sleep(40 * time.Millisecond)
	if err := a.WritePTY([]byte("\r")); err != nil {
		return err
	}
	a.recordDispatchedPrompt(text)
	a.emitEvent("user_msg", "Dispatched", text, nil, nil)
	a.setStatus("running", firstLine(text, "Running task"))
	return nil
}

func (a *GenericPTYAdapter) ResolveApproval(_ context.Context, params protocol.ApprovalResolveParams) error {
	return a.broker.Resolve(params, "ios_client")
}

// ConfigureSession applies live in-session settings (model switch, permission cycle, effort, slash commands).
func (a *GenericPTYAdapter) ConfigureSession(ctx context.Context, model, permMode, effort, slashAction string) error {
	if slashAction != "" {
		if !strings.HasPrefix(slashAction, "/") {
			slashAction = "/" + slashAction
		}
		return a.SendPrompt(ctx, slashAction)
	}
	if model != "" {
		if a.cfg.AgentKind == AgentClaudeCode || a.cfg.AgentKind == AgentCodexCLI || a.cfg.AgentKind == AgentGeminiCLI {
			a.mu.Lock()
			a.summary.Model = model
			a.mu.Unlock()
			if model != "default" {
				return a.SendPrompt(ctx, "/model "+model)
			}
		}
	}
	if permMode != "" {
		// Claude Code cycles permission modes live via Shift+Tab (\x1b[Z)
		if a.cfg.AgentKind == AgentClaudeCode {
			if permMode != "cycle" {
				a.mu.Lock()
				a.summary.PermissionMode = permMode
				a.mu.Unlock()
			}
			return a.WritePTY([]byte("\x1b[Z"))
		}
	}
	if effort != "" {
		if a.cfg.AgentKind == AgentClaudeCode {
			a.mu.Lock()
			a.summary.Effort = effort
			a.mu.Unlock()
			return a.SendPrompt(ctx, "/effort "+effort)
		}
	}
	return nil
}

// AnswerQuestion drives an interactive AskUserQuestion / ExitPlanMode menu in PTY mode cleanly.
// For Claude Code single-select menus, sending the 1-based option digit selects the option immediately.
func (a *GenericPTYAdapter) AnswerQuestion(ctx context.Context, optionIndex int, answerText string) error {
	trimmed := strings.TrimSpace(answerText)
	if a.cfg.AgentKind == AgentClaudeCode && optionIndex > 0 && optionIndex <= 9 {
		a.recordDispatchedPrompt(trimmed)
		if trimmed != "" {
			a.emitEvent("user_msg", "Dispatched", trimmed, nil, nil)
		}
		a.setStatus("running", firstLine(trimmed, "Selected option"))
		digit := fmt.Sprintf("%d", optionIndex)
		if err := a.WritePTY([]byte(digit)); err != nil {
			return err
		}
		time.Sleep(60 * time.Millisecond)
		return a.WritePTY([]byte("\r"))
	}
	if trimmed == "" {
		return nil
	}
	return a.SendPrompt(ctx, trimmed)
}

func (a *GenericPTYAdapter) WritePTY(data []byte) error {
	a.mu.Lock()
	ptmx := a.ptmx
	tmux := a.tmux
	a.mu.Unlock()
	if ptmx != nil {
		_, err := ptmx.Write(data)
		return err
	}
	if tmux != nil {
		return tmux.SendLiteralBytes(context.Background(), data)
	}
	return errors.New("generic_pty: no active PTY or tmux target")
}

func (a *GenericPTYAdapter) ResizePTY(cols, rows uint16) error {
	a.mu.Lock()
	ptmx := a.ptmx
	tmux := a.tmux
	if cols > 0 && rows > 0 {
		a.summary.PTYCols = cols
		a.summary.PTYRows = rows
	}
	a.mu.Unlock()
	if ptmx != nil {
		return setPTYSize(ptmx, cols, rows)
	}
	if tmux != nil {
		return tmux.Resize(context.Background(), cols, rows)
	}
	return nil
}

func (a *GenericPTYAdapter) Close() error {
	a.mu.Lock()
	if a.silenceTimer != nil {
		a.silenceTimer.Stop()
	}
	if a.idleTimer != nil {
		a.idleTimer.Stop()
	}
	if a.coalescer != nil {
		a.coalescer.Close()
	}
	if a.cancel != nil {
		a.cancel()
	}
	ptmx := a.ptmx
	a.mu.Unlock()
	if ptmx != nil {
		return ptmx.Close()
	}
	return nil
}

func (a *GenericPTYAdapter) setStatus(status, summary string) {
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

func (a *GenericPTYAdapter) recordDiffStats(d *protocol.DiffFile) {
	if d == nil {
		return
	}
	a.mu.Lock()
	a.summary.TotalAdditions += d.Additions
	a.summary.TotalDeletions += d.Deletions
	a.summary.ModifiedFileCount++
	a.mu.Unlock()
}

func (a *GenericPTYAdapter) emitEvent(kind, title, summary string, body *string, diff *protocol.DiffFile) {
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
