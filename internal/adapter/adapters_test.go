package adapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agenthelm/bridge/internal/protocol"
)

type captureSink struct {
	mu        sync.Mutex
	sessions  []protocol.SessionSummary
	events    []protocol.TimelineEventParams
	approvals []protocol.ApprovalRequestedParams
	resolved  []protocol.ApprovalResolvedSyncParams
	ptyData   []byte
	apprCh    chan protocol.ApprovalRequestedParams
	eventCh   chan protocol.TimelineEventParams
}

func newCaptureSink() *captureSink {
	return &captureSink{
		apprCh:  make(chan protocol.ApprovalRequestedParams, 16),
		eventCh: make(chan protocol.TimelineEventParams, 64),
	}
}

func (c *captureSink) OnSessionUpdated(s protocol.SessionSummary) {
	c.mu.Lock()
	c.sessions = append(c.sessions, s)
	c.mu.Unlock()
}

func (c *captureSink) OnTimelineEvent(ev protocol.TimelineEventParams) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
	select {
	case c.eventCh <- ev:
	default:
	}
}

func (c *captureSink) OnApprovalRequested(req protocol.ApprovalRequestedParams) {
	c.mu.Lock()
	c.approvals = append(c.approvals, req)
	c.mu.Unlock()
	select {
	case c.apprCh <- req:
	default:
	}
}

func (c *captureSink) OnApprovalResolved(syncEv protocol.ApprovalResolvedSyncParams) {
	c.mu.Lock()
	c.resolved = append(c.resolved, syncEv)
	c.mu.Unlock()
}

func (c *captureSink) OnPTYOutput(_ string, raw []byte) {
	c.mu.Lock()
	c.ptyData = append(c.ptyData, raw...)
	c.mu.Unlock()
}

func TestClaudeCodeAdapterHookAndTranscript(t *testing.T) {
	tmpDir := t.TempDir()
	transcript := filepath.Join(tmpDir, "session.jsonl")
	if err := os.WriteFile(transcript, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	sink := newCaptureSink()
	broker := NewApprovalBroker(sink)
	ad := NewClaudeCodeAdapter(ClaudeCodeConfig{
		WorkingDir:      tmpDir,
		TranscriptPath:  transcript,
		ApprovalTimeout: 5 * time.Second,
		TranscriptPoll:  30 * time.Millisecond,
	}, broker)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ad.Start(ctx, sink); err != nil {
		t.Fatal(err)
	}
	defer ad.Close()

	// 1. Safe PreToolUse (Read) should fast-path allow without blocking
	safeBody := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"src/auth/jwt.go"}}`)
	code, resp, err := ad.HandleHook(ctx, safeBody)
	if err != nil || code != 200 {
		t.Fatalf("safe PreToolUse failed: code=%d err=%v", code, err)
	}
	respJSON, _ := json.Marshal(resp)
	if !strings.Contains(string(respJSON), `"permissionDecision":"allow"`) {
		t.Fatalf("expected immediate allow, got %s", respJSON)
	}

	// 2. Destructive PermissionRequest must block until mobile approves WITH biometric_verified=true
	doneCh := make(chan any, 1)
	go func() {
		body := []byte(`{"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"psql $DATABASE_URL -c \"ALTER TABLE users DROP COLUMN legacy_token;\""}}`)
		_, r, _ := ad.HandleHook(ctx, body)
		doneCh <- r
	}()

	var req protocol.ApprovalRequestedParams
	select {
	case req = <-sink.apprCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for approval.requested")
	}
	if req.RiskLevel != "destructive" {
		t.Fatalf("expected destructive risk, got %s", req.RiskLevel)
	}

	// Attempting allow WITHOUT Face ID must return ErrBiometricRequired
	err = broker.Resolve(protocol.ApprovalResolveParams{
		ApprovalID:        req.ApprovalID,
		Decision:          "allow",
		BiometricVerified: false,
	}, "ios_client")
	if !errors.Is(err, ErrBiometricRequired) {
		t.Fatalf("expected ErrBiometricRequired, got %v", err)
	}

	// Now approve WITH Face ID
	if err := broker.Resolve(protocol.ApprovalResolveParams{
		ApprovalID:        req.ApprovalID,
		Decision:          "allow",
		BiometricVerified: true,
	}, "ios_client"); err != nil {
		t.Fatalf("biometric resolve failed: %v", err)
	}

	select {
	case hookResp := <-doneCh:
		b, _ := json.Marshal(hookResp)
		if !strings.Contains(string(b), `"behavior":"allow"`) {
			t.Fatalf("expected PermissionRequest behavior=allow, got %s", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("hook did not unblock after approval")
	}

	// 3. Incremental JSONL transcript tailing
	line := `{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"Checking JWT clock skew"},{"type":"tool_use","name":"Edit","input":{"file_path":"src/auth/jwt.go","old_string":"return old()","new_string":"return newV2()"}}]}}` + "\n"
	f, err := os.OpenFile(transcript, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(line)
	_ = f.Close()

	deadline := time.After(2 * time.Second)
	sawThinking, sawEdit := false, false
	for !(sawThinking && sawEdit) {
		select {
		case ev := <-sink.eventCh:
			if ev.Kind == "thinking" {
				sawThinking = true
			}
			if ev.Kind == "file_edit" && ev.Diff != nil && ev.Diff.FilePath == "src/auth/jwt.go" {
				sawEdit = true
			}
		case <-deadline:
			t.Fatalf("transcript tail timed out: sawThinking=%v sawEdit=%v", sawThinking, sawEdit)
		}
	}
}

func TestOpenCodeAdapterSSEAndREST(t *testing.T) {
	var permMu sync.Mutex
	gotPermDecision := ""
	gotPrompt := ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/event":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, "data: {\"type\":\"message.part.updated\",\"properties\":{\"part\":{\"type\":\"reasoning\",\"text\":\"Tracing OAuth refresh\",\"sessionID\":\"oc-sess-1\"}}}\n\n")
			flusher.Flush()
			fmt.Fprint(w, "data: {\"type\":\"permission.requested\",\"properties\":{\"id\":\"perm-7\",\"sessionID\":\"oc-sess-1\",\"type\":\"Bash\",\"command\":\"rm -rf ./dist\"}}\n\n")
			flusher.Flush()
			fmt.Fprint(w, "data: {\"type\":\"session.idle\",\"properties\":{\"sessionID\":\"oc-sess-1\"}}\n\n")
			flusher.Flush()
			<-r.Context().Done()

		case strings.HasPrefix(r.URL.Path, "/session/oc-sess-1/permissions/perm-7"):
			var body struct {
				Response string `json:"response"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			permMu.Lock()
			gotPermDecision = body.Response
			permMu.Unlock()
			w.WriteHeader(http.StatusOK)

		case r.URL.Path == "/session/oc-sess-1/message":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			b, _ := json.Marshal(body)
			permMu.Lock()
			gotPrompt = string(b)
			permMu.Unlock()
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	sink := newCaptureSink()
	broker := NewApprovalBroker(sink)
	ad := NewOpenCodeAdapter(OpenCodeConfig{
		BaseURL:    srv.URL,
		WorkingDir: "/tmp/opencode-repo",
	}, broker)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ad.Start(ctx, sink); err != nil {
		t.Fatal(err)
	}
	defer ad.Close()

	var appr protocol.ApprovalRequestedParams
	select {
	case appr = <-sink.apprCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OpenCode permission SSE")
	}
	if appr.RiskLevel != "destructive" {
		t.Fatalf("expected destructive risk for rm -rf, got %s", appr.RiskLevel)
	}

	// Must enforce biometric gate
	if err := ad.ResolveApproval(ctx, protocol.ApprovalResolveParams{
		ApprovalID:        appr.ApprovalID,
		Decision:          "allow",
		BiometricVerified: false,
	}); !errors.Is(err, ErrBiometricRequired) {
		t.Fatalf("expected ErrBiometricRequired, got %v", err)
	}

	// Approve with biometric verified -> REST POST response="once"
	if err := ad.ResolveApproval(ctx, protocol.ApprovalResolveParams{
		ApprovalID:        appr.ApprovalID,
		Decision:          "allow",
		BiometricVerified: true,
	}); err != nil {
		t.Fatalf("ResolveApproval failed: %v", err)
	}
	permMu.Lock()
	dec := gotPermDecision
	permMu.Unlock()
	if dec != "once" {
		t.Fatalf("expected OpenCode REST permission response=once, got %q", dec)
	}

	// Send follow-up prompt via REST
	if err := ad.SendPrompt(ctx, "Add unit tests for OAuth"); err != nil {
		t.Fatalf("SendPrompt failed: %v", err)
	}
	permMu.Lock()
	pr := gotPrompt
	permMu.Unlock()
	if !strings.Contains(pr, "Add unit tests for OAuth") {
		t.Fatalf("OpenCode REST prompt mismatch: %s", pr)
	}
}

func TestGenericPTYRealProcessDiffAndApproval(t *testing.T) {
	sink := newCaptureSink()
	broker := NewApprovalBroker(sink)

	// Run a real POSIX shell script inside our pure-Go POSIX PTY:
	// 1) Prints a unified diff
	// 2) Prints a destructive command + [y/N] prompt and waits for input
	// 3) Echoes CONFIRMED_BY_PTY when mobile approves and Bridge writes `y\r` into PTY!
	script := `
printf 'diff --git a/app.go b/app.go\n--- a/app.go\n+++ b/app.go\n@@ -1,1 +1,2 @@\n package main\n+const v = 2\n'
sleep 0.08
printf '$ rm -rf /tmp/stale_cache\nDo you want to proceed? [y/N] '
read ans
if [ "$ans" = "y" ]; then
  printf '\nCONFIRMED_BY_PTY\n'
else
  printf '\nDENIED_BY_PTY\n'
fi
`
	ad := NewGenericPTYAdapter(GenericPTYConfig{
		AgentKind:         AgentAider,
		WorkingDir:        t.TempDir(),
		Command:           []string{"/bin/sh", "-c", script},
		PromptSilenceWait: 80 * time.Millisecond,
	}, broker)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ad.Start(ctx, sink); err != nil {
		t.Fatalf("GenericPTY Start failed: %v", err)
	}
	defer ad.Close()

	// Exercise real TIOCSWINSZ resize ioctl
	if err := ad.ResizePTY(132, 44); err != nil {
		t.Fatalf("ResizePTY failed: %v", err)
	}

	// Wait for destructive interactive prompt escalation
	var appr protocol.ApprovalRequestedParams
	select {
	case appr = <-sink.apprCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for PTY [y/N] prompt detection")
	}
	if appr.RiskLevel != "destructive" {
		t.Fatalf("expected destructive risk for rm -rf, got %s", appr.RiskLevel)
	}

	// Approve with Face ID verified -> injects `y\r` into live PTY
	if err := ad.ResolveApproval(ctx, protocol.ApprovalResolveParams{
		ApprovalID:        appr.ApprovalID,
		Decision:          "allow",
		BiometricVerified: true,
	}); err != nil {
		t.Fatalf("PTY approval resolve failed: %v", err)
	}

	// Wait for process completion and check both Diff event and CONFIRMED_BY_PTY raw output
	deadline := time.After(3 * time.Second)
	sawDiff := false
	sawTurnDone := false
	for !sawTurnDone {
		select {
		case ev := <-sink.eventCh:
			if ev.Kind == "file_edit" && ev.Diff != nil && ev.Diff.FilePath == "app.go" {
				sawDiff = true
			}
			if ev.Kind == "turn_done" {
				sawTurnDone = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for PTY exit; sawDiff=%v", sawDiff)
		}
	}
	if !sawDiff {
		t.Fatalf("expected Unified Diff to be extracted from live PTY output")
	}
	sink.mu.Lock()
	ptyOut := string(sink.ptyData)
	sink.mu.Unlock()
	if !strings.Contains(ptyOut, "CONFIRMED_BY_PTY") {
		t.Fatalf("expected child PTY to receive 'y' and print CONFIRMED_BY_PTY, got:\n%s", ptyOut)
	}
}

func TestCodexCLIAndDeepSeekHarnessAdapters(t *testing.T) {
	sink := newCaptureSink()
	broker := NewApprovalBroker(sink)
	ctx := context.Background()

	// 1. Codex CLI adapter: Codex *** Update File patch + blocking PermissionRequest
	codex := NewCodexCLIAdapter(CodexCLIConfig{
		WorkingDir:      "/tmp/codex-repo",
		ApprovalTimeout: 3 * time.Second,
	}, broker)
	_ = codex.Start(ctx, sink)
	defer codex.Close()

	if codex.Kind() != AgentCodexCLI {
		t.Fatalf("expected codex_cli kind, got %s", codex.Kind())
	}

	patchPayload, _ := json.Marshal(CodexHookPayload{
		Event: "PatchApplied",
		Patch: "*** Begin Patch\n*** Update File: main.swift\n@@ -1,1 +1,2 @@\n import Foundation\n+let ready = true\n*** End Patch\n",
	})
	if code, _, err := codex.HandleHook(ctx, patchPayload); err != nil || code != 200 {
		t.Fatalf("codex patch hook failed: %d %v", code, err)
	}

	// 2. DeepSeek Harness adapter: Thinking + FileEdit + Destructive PermissionRequest
	dsh := NewDeepSeekHarnessAdapter(DeepSeekHarnessConfig{
		WorkingDir:      "/tmp/deepseek-repo",
		ApprovalTimeout: 3 * time.Second,
	}, broker)
	_ = dsh.Start(ctx, sink)
	defer dsh.Close()

	if dsh.Kind() != AgentDeepSeekHarness {
		t.Fatalf("expected deepseek_harness kind, got %s", dsh.Kind())
	}

	thinkBody, _ := json.Marshal(DeepSeekHookPayload{
		Event:     "Thinking",
		Reasoning: "Evaluating index migration safety before touching production tables.",
	})
	if code, _, err := dsh.HandleHook(ctx, thinkBody); err != nil || code != 200 {
		t.Fatalf("deepseek thinking hook failed: %d %v", code, err)
	}

	editBody, _ := json.Marshal(DeepSeekHookPayload{
		Event:     "FileEdit",
		FilePath:  "db/migrate.sql",
		OldString: "SELECT 1;",
		NewString: "CREATE INDEX CONCURRENTLY idx_users_email ON users(email);",
	})
	if code, _, err := dsh.HandleHook(ctx, editBody); err != nil || code != 200 {
		t.Fatalf("deepseek file edit hook failed: %d %v", code, err)
	}

	// Trigger blocking destructive permission on DeepSeek Harness
	dshDone := make(chan any, 1)
	go func() {
		permBody, _ := json.Marshal(DeepSeekHookPayload{
			Event:    "PermissionRequest",
			ToolName: "Bash",
			Command:  "git push origin main --force",
		})
		_, r, _ := dsh.HandleHook(ctx, permBody)
		dshDone <- r
	}()

	var appr protocol.ApprovalRequestedParams
	select {
	case appr = <-sink.apprCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DeepSeek Harness approval")
	}
	if appr.RiskLevel != "destructive" {
		t.Fatalf("expected destructive risk, got %s", appr.RiskLevel)
	}

	// Deny with feedback message
	fb := "Never force push main; open a feature branch instead."
	if err := broker.Resolve(protocol.ApprovalResolveParams{
		ApprovalID:        appr.ApprovalID,
		Decision:          "deny",
		FeedbackMessage:   &fb,
		BiometricVerified: false,
	}, "ios_client"); err != nil {
		t.Fatalf("deny failed: %v", err)
	}

	select {
	case r := <-dshDone:
		b, _ := json.Marshal(r)
		if !strings.Contains(string(b), `"decision":"deny"`) || !strings.Contains(string(b), "feature branch") {
			t.Fatalf("expected deny with feedback, got %s", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DeepSeek Harness hook did not unblock after deny")
	}
}
