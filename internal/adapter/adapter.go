package adapter

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
)

// AgentKind enumerates all first-class supported coding agents.
type AgentKind string

const (
	AgentClaudeCode      AgentKind = "claude_code"
	AgentDeepSeekHarness AgentKind = "deepseek_harness"
	AgentCodexCLI        AgentKind = "codex_cli"
	AgentOpenCode        AgentKind = "opencode"
	AgentGeminiCLI       AgentKind = "gemini_cli"
	AgentAider           AgentKind = "aider"
	AgentGenericPTY      AgentKind = "generic_pty"
)

// ParseAgentKind normalizes CLI flags/aliases into a canonical AgentKind.
func ParseAgentKind(raw string) AgentKind {
	switch raw {
	case "claude", "claude-code", "claude_code":
		return AgentClaudeCode
	case "deepseek", "deepseek-harness", "deepseek_harness", "dsharness":
		return AgentDeepSeekHarness
	case "codex", "codex-cli", "codex_cli":
		return AgentCodexCLI
	case "opencode", "open-code":
		return AgentOpenCode
	case "gemini", "gemini-cli", "gemini_cli":
		return AgentGeminiCLI
	case "aider":
		return AgentAider
	default:
		return AgentGenericPTY
	}
}

// EventSink receives normalized events from any AgentAdapter.
type EventSink interface {
	OnSessionUpdated(summary protocol.SessionSummary)
	OnTimelineEvent(ev protocol.TimelineEventParams)
	OnApprovalRequested(req protocol.ApprovalRequestedParams)
	OnApprovalResolved(sync protocol.ApprovalResolvedSyncParams)
	OnPTYOutput(sessionID string, raw []byte)
}

// AgentAdapter is the unified interface implemented by ClaudeCode, OpenCode,
// CodexCLI, DeepSeekHarness, GeminiCLI, and GenericPTY adapters.
type AgentAdapter interface {
	ID() string
	Kind() AgentKind
	Summary() protocol.SessionSummary
	Start(ctx context.Context, sink EventSink) error
	SendPrompt(ctx context.Context, text string) error
	ResolveApproval(ctx context.Context, params protocol.ApprovalResolveParams) error
	WritePTY(data []byte) error
	ResizePTY(cols, rows uint16) error
	Close() error
}

// ErrBiometricRequired is returned when a destructive approval lacks biometric_verified=true.
var ErrBiometricRequired = errors.New("destructive command requires biometric_verified=true")

// ErrApprovalNotFound is returned when an approval ID is unknown or already resolved.
var ErrApprovalNotFound = errors.New("approval not found or already resolved")

// PendingApprovalEntry tracks an in-flight blocking approval waiting for mobile/desktop decision.
type PendingApprovalEntry struct {
	Request protocol.ApprovalRequestedParams
	Ch      chan ApprovalOutcome
}

// ApprovalOutcome represents the final decision delivered to a blocked Hook or PTY waiter.
type ApprovalOutcome struct {
	Decision          string // "allow" | "deny" | "allow_session" | "timeout"
	FeedbackMessage   string
	BiometricVerified bool
	ResolvedBy        string // "ios_client" | "watch_client" | "desktop_terminal" | "timeout"
}

// ApprovalBroker coordinates blocking permission requests across all adapters and clients.
type ApprovalBroker struct {
	mu      sync.Mutex
	pending map[string]*PendingApprovalEntry
	sink    EventSink
}

// NewApprovalBroker creates a broker forwarding lifecycle events to sink.
func NewApprovalBroker(sink EventSink) *ApprovalBroker {
	return &ApprovalBroker{
		pending: make(map[string]*PendingApprovalEntry),
		sink:    sink,
	}
}

// SetSink updates the downstream EventSink.
func (b *ApprovalBroker) SetSink(sink EventSink) {
	b.mu.Lock()
	b.sink = sink
	b.mu.Unlock()
}

// RequestAndWait registers an approval request, emits approval.requested to clients,
// and blocks until Resolve() is called, ctx is cancelled, or timeout elapses.
func (b *ApprovalBroker) RequestAndWait(ctx context.Context, req protocol.ApprovalRequestedParams, timeout time.Duration) ApprovalOutcome {
	if req.ApprovalID == "" {
		req.ApprovalID = NewShortID("appr")
	}
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	if req.ExpiresAtMs == 0 {
		req.ExpiresAtMs = time.Now().Add(timeout).UnixMilli()
	}

	// Enforce server-side risk grading (never trust weaker incoming classification).
	assessed := parser.ClassifyCommand(req.ToolName, req.CommandPreview)
	if riskRank(string(assessed.Level)) > riskRank(req.RiskLevel) {
		req.RiskLevel = string(assessed.Level)
	}
	if len(req.RiskReasons) == 0 {
		req.RiskReasons = assessed.Reasons
	}

	entry := &PendingApprovalEntry{
		Request: req,
		Ch:      make(chan ApprovalOutcome, 1),
	}

	b.mu.Lock()
	b.pending[req.ApprovalID] = entry
	sink := b.sink
	b.mu.Unlock()

	if sink != nil {
		sink.OnApprovalRequested(req)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case out := <-entry.Ch:
		return out
	case <-ctx.Done():
		b.Cancel(req.ApprovalID, "desktop_terminal", "deny")
		return ApprovalOutcome{Decision: "deny", ResolvedBy: "desktop_terminal"}
	case <-timer.C:
		b.Cancel(req.ApprovalID, "timeout", "timeout")
		return ApprovalOutcome{Decision: "timeout", ResolvedBy: "timeout"}
	}
}

// Resolve settles a pending approval from iOS/watchOS, enforcing Face ID for destructive commands.
func (b *ApprovalBroker) Resolve(params protocol.ApprovalResolveParams, resolvedBy string) error {
	b.mu.Lock()
	entry, ok := b.pending[params.ApprovalID]
	if !ok {
		b.mu.Unlock()
		return ErrApprovalNotFound
	}

	// Independent destructive check + biometric_verified enforcement
	assessed := parser.ClassifyCommand(entry.Request.ToolName, entry.Request.CommandPreview)
	isDestructive := entry.Request.RiskLevel == string(parser.RiskDestructive) || assessed.Level == parser.RiskDestructive
	if isDestructive && (params.Decision == "allow" || params.Decision == "allow_session") && !params.BiometricVerified {
		b.mu.Unlock()
		return ErrBiometricRequired
	}

	delete(b.pending, params.ApprovalID)
	sink := b.sink
	b.mu.Unlock()

	if resolvedBy == "" {
		resolvedBy = "ios_client"
	}
	fb := ""
	if params.FeedbackMessage != nil {
		fb = *params.FeedbackMessage
	}

	if sink != nil {
		sink.OnApprovalResolved(protocol.ApprovalResolvedSyncParams{
			ApprovalID: params.ApprovalID,
			SessionID:  entry.Request.SessionID,
			Decision:   params.Decision,
			ResolvedBy: resolvedBy,
		})
	}

	select {
	case entry.Ch <- ApprovalOutcome{
		Decision:          params.Decision,
		FeedbackMessage:   fb,
		BiometricVerified: params.BiometricVerified,
		ResolvedBy:        resolvedBy,
	}:
	default:
	}
	return nil
}

// Cancel removes a pending approval (e.g. user resolved directly in desktop terminal) and notifies mobile.
func (b *ApprovalBroker) Cancel(approvalID, resolvedBy, decision string) {
	b.mu.Lock()
	entry, ok := b.pending[approvalID]
	if ok {
		delete(b.pending, approvalID)
	}
	sink := b.sink
	b.mu.Unlock()

	if !ok {
		return
	}
	if sink != nil {
		sink.OnApprovalResolved(protocol.ApprovalResolvedSyncParams{
			ApprovalID: approvalID,
			SessionID:  entry.Request.SessionID,
			Decision:   decision,
			ResolvedBy: resolvedBy,
		})
	}
	select {
	case entry.Ch <- ApprovalOutcome{Decision: decision, ResolvedBy: resolvedBy}:
	default:
	}
}

// PendingForSession lists active approval IDs for a session.
func (b *ApprovalBroker) PendingForSession(sessionID string) []protocol.ApprovalRequestedParams {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []protocol.ApprovalRequestedParams
	for _, e := range b.pending {
		if sessionID == "" || e.Request.SessionID == sessionID {
			out = append(out, e.Request)
		}
	}
	return out
}

func riskRank(level string) int {
	switch level {
	case string(parser.RiskDestructive):
		return 2
	case string(parser.RiskCaution):
		return 1
	default:
		return 0
	}
}

// NewUUIDv4 generates a random RFC 4122 UUID v4 string without external deps.
func NewUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0F) | 0x40
	b[8] = (b[8] & 0x3F) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// NewShortID generates a short prefixed ID like "appr-a1b2c3d4".
func NewShortID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}

// RepoNameFromDir returns the base directory name as a friendly repo label.
func RepoNameFromDir(dir string) string {
	if dir == "" {
		return "workspace"
	}
	base := filepath.Base(dir)
	if base == "." || base == "/" || base == "" {
		return "workspace"
	}
	return base
}

// DetectGitBranch returns the active git branch for dir (best-effort, 150ms timeout).
func DetectGitBranch(dir string) string {
	if dir == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--abbrev-ref", "HEAD").Output()
	if err != nil {
		return ""
	}
	branch := strings.TrimSpace(string(out))
	if branch == "" || branch == "HEAD" {
		return ""
	}
	return branch
}
