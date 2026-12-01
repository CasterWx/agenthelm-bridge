package adapter

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
)

// startTranscriptTailer watches real-time structured JSONL session logs written by
// Claude Code (~/.claude/projects/<encoded-cwd>/*.jsonl) or Codex CLI (~/.codex/sessions/...)
// when launched in PTY mode (`agenthelm claude` / `agenthelm codex`), feeding clean structured
// Markdown messages, Thinking blocks, Tool Reads, and File Edit Diffs directly into the Semantic Stream!
func (a *GenericPTYAdapter) startTranscriptTailer(ctx context.Context) {
	if a.cfg.AgentKind != AgentClaudeCode && a.cfg.AgentKind != AgentCodexCLI {
		return
	}
	startedAt := time.Now().Add(-2 * time.Second)
	// Extract explicit resumed session/thread ID from Command args if present (e.g. `claude --resume <id>` or `codex resume <id>`)
	pinnedSessionHint := extractResumedSessionID(a.cfg.Command)
	go func() {
		ticker := time.NewTicker(400 * time.Millisecond)
		defer ticker.Stop()

		var trackedPath string
		var offset int64
		seenUserMsgs := make(map[string]time.Time)

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if trackedPath == "" {
					if candidate := findNewestTranscript(a.cfg.AgentKind, a.cfg.WorkingDir, startedAt, pinnedSessionHint); candidate != "" {
						trackedPath = candidate
						// If resuming an existing historical transcript, start tailing from its current EOF
						// so we don't replay old historical AskUserQuestions or double-count past diffs.
						if pinnedSessionHint != "" {
							if st, err := os.Stat(trackedPath); err == nil {
								offset = st.Size()
							}
						} else {
							offset = 0
						}
					}
				}
				if trackedPath == "" {
					continue
				}
				nextOff := a.drainExternalTranscript(trackedPath, offset, seenUserMsgs)
				offset = nextOff
			}
		}
	}()
}

func extractResumedSessionID(cmd []string) string {
	for i := 0; i < len(cmd)-1; i++ {
		if cmd[i] == "--resume" || cmd[i] == "resume" {
			val := strings.TrimSpace(cmd[i+1])
			if val != "" && !strings.HasPrefix(val, "-") {
				return val
			}
		}
	}
	return ""
}

func codexRolloutMatchesCWD(path, expectedCWD string) bool {
	if strings.TrimSpace(expectedCWD) == "" {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	// Check first 5 lines for session_meta.payload.cwd
	cleanExpected := filepath.Clean(expectedCWD)
	for i := 0; i < 5; i++ {
		line, err := reader.ReadString('\n')
		if len(line) > 0 && strings.Contains(line, `"session_meta"`) {
			var meta struct {
				Payload struct {
					CWD string `json:"cwd"`
				} `json:"payload"`
			}
			if json.Unmarshal([]byte(strings.TrimSpace(line)), &meta) == nil && meta.Payload.CWD != "" {
				return filepath.Clean(meta.Payload.CWD) == cleanExpected
			}
		}
		if err != nil {
			break
		}
	}
	return false
}

func findNewestTranscript(kind AgentKind, workingDir string, after time.Time, sessionHint string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}

	var pattern string
	switch kind {
	case AgentClaudeCode:
		encoded := encodeClaudeProjectDir(workingDir)
		pattern = filepath.Join(home, ".claude", "projects", encoded, "*.jsonl")
	case AgentCodexCLI:
		now := time.Now()
		pattern = filepath.Join(home, ".codex", "sessions",
			fmt.Sprintf("%04d", now.Year()),
			fmt.Sprintf("%02d", now.Month()),
			fmt.Sprintf("%02d", now.Day()),
			"rollout-*.jsonl")
	default:
		return ""
	}

	matches, err := filepath.Glob(pattern)
	if (err != nil || len(matches) == 0) && kind == AgentClaudeCode {
		matches, _ = filepath.Glob(filepath.Join(home, ".claude", "projects", "*", "*.jsonl"))
	}
	if len(matches) == 0 && kind == AgentCodexCLI && sessionHint != "" {
		// Resumed Codex sessions may live in an earlier day's folder
		matches, _ = filepath.Glob(filepath.Join(home, ".codex", "sessions", "*", "*", "*", "*"+sessionHint+"*.jsonl"))
	}
	if len(matches) == 0 {
		return ""
	}
	var bestPath string
	var bestMod time.Time
	for _, m := range matches {
		if sessionHint != "" && !strings.Contains(filepath.Base(m), sessionHint) {
			continue
		}
		st, err := os.Stat(m)
		if err != nil || st.IsDir() {
			continue
		}
		if sessionHint == "" && !st.ModTime().After(after) {
			continue
		}
		if kind == AgentCodexCLI && sessionHint == "" && !codexRolloutMatchesCWD(m, workingDir) {
			continue
		}
		if st.ModTime().After(bestMod) {
			bestMod = st.ModTime()
			bestPath = m
		}
	}
	return bestPath
}

func encodeClaudeProjectDir(dir string) string {
	clean := filepath.Clean(dir)
	r := strings.NewReplacer("/", "-", "_", "-", " ", "-", ".", "-")
	return r.Replace(clean)
}

func (a *GenericPTYAdapter) drainExternalTranscript(path string, offset int64, seenUser map[string]time.Time) int64 {
	f, err := os.Open(path)
	if err != nil {
		return offset
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return offset
		}
	}
	reader := bufio.NewReader(f)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 && strings.HasSuffix(line, "\n") {
			offset += int64(len(line))
			trimmed := strings.TrimSpace(line)
			if a.cfg.AgentKind == AgentClaudeCode {
				a.parseClaudeJSONLLine(trimmed, seenUser)
			} else if a.cfg.AgentKind == AgentCodexCLI {
				a.parseCodexJSONLLine(trimmed, seenUser)
			}
		}
		if err != nil {
			break
		}
	}
	return offset
}

func (a *GenericPTYAdapter) parseClaudeJSONLLine(line string, seenUser map[string]time.Time) {
	if line == "" {
		return
	}
	var entry struct {
		Type             string `json:"type"`
		IsSidechain      bool   `json:"isSidechain"`
		IsCompactSummary bool   `json:"isCompactSummary"`
		Message          struct {
			Role       string          `json:"role"`
			Model      string          `json:"model"`
			StopReason string          `json:"stop_reason"`
			Content    json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		return
	}
	if m := strings.TrimSpace(entry.Message.Model); m != "" {
		a.mu.Lock()
		a.summary.Model = m
		a.mu.Unlock()
	}
	if entry.IsSidechain || entry.IsCompactSummary {
		return
	}
	if entry.Type != "user" && entry.Type != "assistant" {
		return
	}

	var plain string
	if err := json.Unmarshal(entry.Message.Content, &plain); err == nil {
		txt := strings.TrimSpace(plain)
		if txt == "" || isInternalSystemPrompt(txt) {
			return
		}
		if entry.Type == "user" || entry.Message.Role == "user" {
			if a.consumeDispatchedDuplicate(txt) {
				seenUser[txt] = time.Now()
				return
			}
			if prev, ok := seenUser[txt]; ok && time.Since(prev) < 5*time.Second {
				return
			}
			seenUser[txt] = time.Now()
			body, _ := parser.TruncateOutput(txt, 16*1024)
			a.emitEvent("user_msg", "User", firstLine(txt, txt), &body, nil)
			a.setStatus("running", firstLine(txt, "Running"))
		} else {
			body, _ := parser.TruncateOutput(txt, 64*1024)
			a.emitEvent("assistant_msg", "Claude Code", firstLine(txt, ""), &body, nil)
			a.mu.Lock()
			a.lastAssistantAt = time.Now()
			a.mu.Unlock()
			a.setStatus("idle", firstLine(txt, "Claude Code ready"))
		}
		return
	}

	var blocks []json.RawMessage
	if err := json.Unmarshal(entry.Message.Content, &blocks); err != nil {
		return
	}
	sawToolUse := false
	lastAssistantText := ""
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
			if t := strings.TrimSpace(blk.Thinking); t != "" {
				body, _ := parser.TruncateOutput(t, 64*1024)
				a.emitEvent("thinking", "Thinking", firstLine(t, "Reasoning..."), &body, nil)
			}
		case "text":
			if t := strings.TrimSpace(blk.Text); t != "" && !isInternalSystemPrompt(t) {
				kind := "assistant_msg"
				title := "Claude Code"
				if entry.Message.Role == "user" {
					if a.consumeDispatchedDuplicate(t) {
						seenUser[t] = time.Now()
						continue
					}
					if prev, ok := seenUser[t]; ok && time.Since(prev) < 5*time.Second {
						continue
					}
					seenUser[t] = time.Now()
					kind = "user_msg"
					title = "User"
					a.setStatus("running", firstLine(t, "Running"))
				} else {
					lastAssistantText = t
					a.mu.Lock()
					a.lastAssistantAt = time.Now()
					a.mu.Unlock()
				}
				body, _ := parser.TruncateOutput(t, 64*1024)
				a.emitEvent(kind, title, firstLine(t, ""), &body, nil)
			}
		case "tool_use":
			sawToolUse = true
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
	// Mark Claude Code turn idle when stop_reason indicates completion or plain assistant text finished without tool_use
	if (entry.Type == "assistant" || entry.Message.Role == "assistant") && !sawToolUse {
		sr := entry.Message.StopReason
		if sr == "end_turn" || sr == "stop_sequence" || sr == "max_tokens" || lastAssistantText != "" {
			a.setStatus("idle", firstLine(lastAssistantText, "Claude Code ready"))
		}
	}
}

func (a *GenericPTYAdapter) parseCodexJSONLLine(line string, seenUser map[string]time.Time) {
	if line == "" {
		return
	}
	var entry struct {
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		return
	}

	switch entry.Type {
	case "turn_context":
		var tc struct {
			Model string `json:"model"`
		}
		if json.Unmarshal(entry.Payload, &tc) == nil && strings.TrimSpace(tc.Model) != "" {
			a.mu.Lock()
			a.summary.Model = strings.TrimSpace(tc.Model)
			a.mu.Unlock()
		}
		return

	case "event_msg":
		var ev struct {
			Type           string `json:"type"`
			ThreadSettings struct {
				Model string `json:"model"`
			} `json:"thread_settings"`
		}
		if json.Unmarshal(entry.Payload, &ev) == nil {
			if ev.Type == "thread_settings_applied" && strings.TrimSpace(ev.ThreadSettings.Model) != "" {
				a.mu.Lock()
				a.summary.Model = strings.TrimSpace(ev.ThreadSettings.Model)
				a.mu.Unlock()
			} else if ev.Type == "task_started" || ev.Type == "turn_started" {
				a.setStatus("running", "Codex working...")
			} else if ev.Type == "task_complete" || ev.Type == "turn_complete" || ev.Type == "turn_aborted" {
				a.emitEvent("turn_done", "Completed", "Codex turn finished", nil, nil)
				a.setStatus("idle", "Codex CLI ready")
			}
		}
		return

	case "response_item":
		// handled below
	default:
		return
	}

	var p struct {
		Type      string `json:"type"`
		Role      string `json:"role"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
		Input     string `json:"input"`
		Content   []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Summary []struct {
			Text string `json:"text"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(entry.Payload, &p); err != nil {
		return
	}

	switch p.Type {
	case "message":
		if p.Role != "user" && p.Role != "assistant" {
			return
		}
		var parts []string
		for _, c := range p.Content {
			if t := strings.TrimSpace(c.Text); t != "" {
				parts = append(parts, t)
			}
		}
		full := strings.TrimSpace(strings.Join(parts, "\n\n"))
		if full == "" || isInternalSystemPrompt(full) ||
			strings.HasPrefix(full, "<environment_context>") ||
			strings.HasPrefix(full, "# AGENTS.md instructions") ||
			strings.HasPrefix(full, "<skills_instructions>") {
			return
		}
		if p.Role == "user" {
			if a.consumeDispatchedDuplicate(full) {
				seenUser[full] = time.Now()
				return
			}
			if prev, ok := seenUser[full]; ok && time.Since(prev) < 5*time.Second {
				return
			}
			seenUser[full] = time.Now()
			body, _ := parser.TruncateOutput(full, 16*1024)
			a.emitEvent("user_msg", "User", firstLine(full, full), &body, nil)
			a.setStatus("running", firstLine(full, "Running"))
		} else {
			body, _ := parser.TruncateOutput(full, 64*1024)
			a.emitEvent("assistant_msg", "Codex CLI", firstLine(full, ""), &body, nil)
			a.mu.Lock()
			a.lastAssistantAt = time.Now()
			a.mu.Unlock()
		}

	case "reasoning":
		var parts []string
		for _, s := range p.Summary {
			if t := strings.TrimSpace(s.Text); t != "" {
				parts = append(parts, t)
			}
		}
		if full := strings.TrimSpace(strings.Join(parts, "\n")); full != "" {
			body, _ := parser.TruncateOutput(full, 32*1024)
			a.emitEvent("thinking", "Reasoning", firstLine(full, "Reasoning..."), &body, nil)
		}

	case "function_call", "custom_tool_call":
		if p.Name == "" {
			return
		}
		rawArgs := p.Arguments
		if rawArgs == "" {
			rawArgs = p.Input
		}
		if title, summary, body, ok := parseAskUserQuestionPayload(p.Name, json.RawMessage(rawArgs)); ok {
			a.emitEvent("question", title, summary, &body, nil)
			a.setStatus("waiting_approval", summary)
			return
		}
		if title, summary, body, ok := parsePlanChecklistPayload(p.Name, json.RawMessage(rawArgs)); ok {
			a.emitEvent("plan", title, summary, &body, nil)
			return
		}
		if strings.ToLower(p.Name) == "apply_patch" && strings.TrimSpace(rawArgs) != "" {
			diffs := parser.ExtractUnifiedDiffs(rawArgs)
			if len(diffs) > 0 {
				for _, d := range diffs {
					dc := d
					a.recordDiffStats(&dc)
					a.emitEvent("file_edit", "Edited "+dc.FilePath, fmt.Sprintf("+%d -%d", dc.Additions, dc.Deletions), nil, &dc)
				}
				return
			}
		}
		var args map[string]any
		_ = json.Unmarshal([]byte(rawArgs), &args)
		if cmd, ok := args["cmd"].(string); ok && strings.TrimSpace(cmd) != "" {
			a.emitEvent("bash_exec", strings.TrimSpace(cmd), firstLine(cmd, cmd), nil, nil)
		} else if cmd, ok := args["command"].(string); ok && strings.TrimSpace(cmd) != "" {
			a.emitEvent("bash_exec", strings.TrimSpace(cmd), firstLine(cmd, cmd), nil, nil)
		} else if p.Name == "exec" && strings.TrimSpace(p.Input) != "" {
			body, _ := parser.TruncateOutput(strings.TrimSpace(p.Input), 16*1024)
			a.emitEvent("bash_exec", firstLine(p.Input, "exec"), firstLine(p.Input, "exec"), &body, nil)
		} else {
			preview := p.Name
			if fp, ok := args["path"].(string); ok && fp != "" {
				preview = fp
			}
			a.emitEvent("tool_read", p.Name, preview, nil, nil)
		}
	}
}

// suppress unused import if needed
var _ protocol.DiffFile
