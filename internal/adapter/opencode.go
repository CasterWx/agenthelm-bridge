package adapter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
)

// OpenCodeConfig configures a native OpenCode REST + SSE adapter.
type OpenCodeConfig struct {
	SessionID         string // Local AgentHelm UUID
	OpenCodeSessionID string // Upstream OpenCode session ID
	BaseURL           string // e.g. "http://127.0.0.1:4096"
	WorkingDir        string
	GitBranch         string
	HTTPClient        *http.Client
}

// OpenCodeAdapter connects directly to `opencode serve` REST API + `/event` SSE stream.
type OpenCodeAdapter struct {
	cfg    OpenCodeConfig
	broker *ApprovalBroker
	client *http.Client

	mu       sync.Mutex
	sink     EventSink
	summary  protocol.SessionSummary
	seq      atomic.Uint64
	cancel   context.CancelFunc
	permMap  map[string]openCodePermRef // approval_id -> upstream permission ref
}

type openCodePermRef struct {
	SessionID    string
	PermissionID string
	RiskLevel    parser.RiskLevel
}

// NewOpenCodeAdapter creates a new OpenCode REST + SSE adapter.
func NewOpenCodeAdapter(cfg OpenCodeConfig, broker *ApprovalBroker) *OpenCodeAdapter {
	if cfg.SessionID == "" {
		cfg.SessionID = NewUUIDv4()
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://127.0.0.1:4096"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 0} // SSE requires no overall read timeout
	}
	var branch *string
	if cfg.GitBranch != "" {
		b := cfg.GitBranch
		branch = &b
	}
	return &OpenCodeAdapter{
		cfg:     cfg,
		broker:  broker,
		client:  httpClient,
		permMap: make(map[string]openCodePermRef),
		summary: protocol.SessionSummary{
			SessionID:     cfg.SessionID,
			RepoName:      RepoNameFromDir(cfg.WorkingDir),
			WorkingDir:    cfg.WorkingDir,
			GitBranch:     branch,
			AgentKind:     string(AgentOpenCode),
			Status:        "idle",
			LatestSummary: "Connected to OpenCode SSE",
			UpdatedAtMs:   time.Now().UnixMilli(),
		},
	}
}

func (a *OpenCodeAdapter) ID() string      { return a.cfg.SessionID }
func (a *OpenCodeAdapter) Kind() AgentKind { return AgentOpenCode }

func (a *OpenCodeAdapter) Summary() protocol.SessionSummary {
	a.mu.Lock()
	defer a.mu.Unlock()
	cp := a.summary
	cp.LatestSeq = a.seq.Load()
	return cp
}

// Start connects to OpenCode's `/event` SSE stream (falling back to `/global/event`) and loops with reconnect.
func (a *OpenCodeAdapter) Start(ctx context.Context, sink EventSink) error {
	a.mu.Lock()
	a.sink = sink
	childCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	a.mu.Unlock()

	if sink != nil {
		sink.OnSessionUpdated(a.Summary())
	}
	go a.sseLoop(childCtx)
	return nil
}

func (a *OpenCodeAdapter) sseLoop(ctx context.Context) {
	backoff := 200 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		err := a.consumeSSEOnce(ctx, "/event")
		if err != nil && ctx.Err() == nil {
			_ = a.consumeSSEOnce(ctx, "/global/event")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 5*time.Second {
				backoff *= 2
			}
		}
	}
}

func (a *OpenCodeAdapter) consumeSSEOnce(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("opencode sse %s status %d", path, resp.StatusCode)
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var dataLines []string
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if len(dataLines) > 0 {
				a.handleSSEData(strings.Join(dataLines, "\n"))
				dataLines = nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if len(dataLines) > 0 {
		a.handleSSEData(strings.Join(dataLines, "\n"))
	}
	return sc.Err()
}

func (a *OpenCodeAdapter) handleSSEData(raw string) {
	var ev struct {
		Type       string          `json:"type"`
		Properties json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal([]byte(raw), &ev); err != nil {
		return
	}

	switch ev.Type {
	case "message.part.updated":
		var p struct {
			Part struct {
				Type      string `json:"type"` // reasoning | text | tool | patch
				Text      string `json:"text"`
				Tool      string `json:"tool"`
				Diff      string `json:"diff"`
				FilePath  string `json:"file_path"`
				SessionID string `json:"sessionID"`
			} `json:"part"`
		}
		if err := json.Unmarshal(ev.Properties, &p); err != nil {
			return
		}
		if p.Part.SessionID != "" && a.cfg.OpenCodeSessionID == "" {
			a.mu.Lock()
			a.cfg.OpenCodeSessionID = p.Part.SessionID
			a.mu.Unlock()
		}
		switch p.Part.Type {
		case "reasoning":
			body, _ := parser.TruncateOutput(p.Part.Text, 64*1024)
			a.emitEvent("thinking", "OpenCode Thinking", firstLine(p.Part.Text, "Reasoning..."), &body, nil)
		case "patch", "diff":
			diffs := parser.ExtractUnifiedDiffs(p.Part.Diff)
			if len(diffs) > 0 {
				for i := range diffs {
					d := diffs[i]
					a.emitEvent("file_edit", "Edited "+d.FilePath, fmt.Sprintf("+%d -%d lines", d.Additions, d.Deletions), nil, &d)
				}
			}
		case "tool":
			a.emitEvent("bash_exec", "Tool "+p.Part.Tool, firstLine(p.Part.Text, p.Part.Tool), nil, nil)
		default:
			if strings.TrimSpace(p.Part.Text) != "" {
				body, _ := parser.TruncateOutput(p.Part.Text, 64*1024)
				a.emitEvent("assistant_msg", "OpenCode", firstLine(p.Part.Text, ""), &body, nil)
			}
		}

	case "permission.updated", "permission.requested":
		var p struct {
			ID        string `json:"id"`
			SessionID string `json:"sessionID"`
			Title     string `json:"title"`
			Type      string `json:"type"`
			Pattern   string `json:"pattern"`
			Command   string `json:"command"`
		}
		if err := json.Unmarshal(ev.Properties, &p); err != nil || p.ID == "" {
			return
		}
		cmd := p.Command
		if cmd == "" {
			cmd = p.Title
		}
		if cmd == "" {
			cmd = p.Pattern
		}
		tool := p.Type
		if tool == "" {
			tool = "Bash"
		}
		risk := parser.ClassifyCommand(tool, cmd)
		apprID := "oc-" + p.ID

		a.mu.Lock()
		if p.SessionID != "" && a.cfg.OpenCodeSessionID == "" {
			a.cfg.OpenCodeSessionID = p.SessionID
		}
		a.permMap[apprID] = openCodePermRef{
			SessionID:    p.SessionID,
			PermissionID: p.ID,
			RiskLevel:    risk.Level,
		}
		a.summary.Status = "waiting_approval"
		a.summary.LatestSummary = "Approval needed: " + cmd
		sink := a.sink
		a.mu.Unlock()

		if sink != nil {
			sink.OnApprovalRequested(protocol.ApprovalRequestedParams{
				ApprovalID:     apprID,
				SessionID:      a.cfg.SessionID,
				Seq:            a.seq.Add(1),
				ToolName:       tool,
				CommandPreview: cmd,
				WorkingDir:     a.Summary().WorkingDir,
				RiskLevel:      string(risk.Level),
				RiskReasons:    risk.Reasons,
				ExpiresAtMs:    time.Now().Add(10 * time.Minute).UnixMilli(),
			})
			sink.OnSessionUpdated(a.Summary())
		}

	case "session.idle":
		a.mu.Lock()
		a.summary.Status = "idle"
		a.summary.LatestSummary = "Idle"
		sink := a.sink
		a.mu.Unlock()
		a.emitEvent("turn_done", "Turn Complete", "OpenCode session is now idle.", nil, nil)
		if sink != nil {
			sink.OnSessionUpdated(a.Summary())
		}
	}
}

// SendPrompt dispatches a user prompt to OpenCode via REST `POST /session/{id}/message`.
func (a *OpenCodeAdapter) SendPrompt(ctx context.Context, text string) error {
	a.mu.Lock()
	ocSess := a.cfg.OpenCodeSessionID
	a.mu.Unlock()
	if ocSess == "" {
		ocSess = "default"
	}
	payload, _ := json.Marshal(map[string]any{
		"parts": []map[string]any{
			{"type": "text", "text": text},
		},
	})
	url := fmt.Sprintf("%s/session/%s/message", a.cfg.BaseURL, ocSess)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("opencode send prompt status %d", resp.StatusCode)
	}
	a.emitEvent("user_msg", "Dispatched", text, nil, nil)
	return nil
}

// ResolveApproval forwards the mobile decision to OpenCode's REST permission endpoint,
// enforcing biometric_verified == true for destructive commands.
func (a *OpenCodeAdapter) ResolveApproval(ctx context.Context, params protocol.ApprovalResolveParams) error {
	a.mu.Lock()
	ref, ok := a.permMap[params.ApprovalID]
	if !ok {
		a.mu.Unlock()
		return ErrApprovalNotFound
	}
	if ref.RiskLevel == parser.RiskDestructive &&
		(params.Decision == "allow" || params.Decision == "allow_session") &&
		!params.BiometricVerified {
		a.mu.Unlock()
		return ErrBiometricRequired
	}
	delete(a.permMap, params.ApprovalID)
	sink := a.sink
	a.mu.Unlock()

	responseVal := "reject"
	switch params.Decision {
	case "allow":
		responseVal = "once"
	case "allow_session":
		responseVal = "always"
	}
	body, _ := json.Marshal(map[string]any{
		"response": responseVal,
	})
	ocSess := ref.SessionID
	if ocSess == "" {
		ocSess = a.cfg.OpenCodeSessionID
	}
	url := fmt.Sprintf("%s/session/%s/permissions/%s", a.cfg.BaseURL, ocSess, ref.PermissionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("opencode resolve permission status %d", resp.StatusCode)
	}

	if sink != nil {
		sink.OnApprovalResolved(protocol.ApprovalResolvedSyncParams{
			ApprovalID: params.ApprovalID,
			SessionID:  a.cfg.SessionID,
			Decision:   params.Decision,
			ResolvedBy: "ios_client",
		})
	}
	return nil
}

func (a *OpenCodeAdapter) WritePTY(_ []byte) error       { return nil }
func (a *OpenCodeAdapter) ResizePTY(_, _ uint16) error   { return nil }

func (a *OpenCodeAdapter) Close() error {
	a.mu.Lock()
	if a.cancel != nil {
		a.cancel()
	}
	a.mu.Unlock()
	return nil
}

func (a *OpenCodeAdapter) emitEvent(kind, title, summary string, body *string, diff *protocol.DiffFile) {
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
