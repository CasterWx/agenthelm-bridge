package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// HookHandler handles a single decoded HTTP hook POST from a local coding agent
// (Claude Code, Codex CLI, DeepSeek Harness, Gemini CLI) and returns a JSON response payload.
type HookHandler func(ctx context.Context, rawBody []byte) (statusCode int, respBody any, err error)

// HookHTTPServer binds STRICTLY to 127.0.0.1 to accept local agent HTTP hooks
// without ever exposing hook endpoints to the LAN or internet.
type HookHTTPServer struct {
	addr       string
	listener   net.Listener
	httpServer *http.Server
	handlers   map[string]HookHandler
}

// NewHookHTTPServer creates a loopback-only HTTP hook server.
// addr must be loopback (e.g. "127.0.0.1:0" or "127.0.0.1:7891").
func NewHookHTTPServer(addr string) (*HookHTTPServer, error) {
	if addr == "" {
		addr = "127.0.0.1:7891"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("hook_http: invalid listen address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("hook_http: refusing non-loopback bind address; hooks must bind strictly to 127.0.0.1")
	}

	return &HookHTTPServer{
		addr:     addr,
		handlers: make(map[string]HookHandler),
	}, nil
}

// Register binds a local path (e.g. "/hooks/claude", "/hooks/codex", "/hooks/deepseek", "/hooks/gemini").
func (s *HookHTTPServer) Register(path string, h HookHandler) {
	s.handlers[path] = h
}

// Start begins listening on 127.0.0.1 and returns the actual bound address (e.g. "127.0.0.1:54321").
func (s *HookHTTPServer) Start() (string, error) {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return "", err
	}
	s.listener = ln

	mux := http.NewServeMux()
	for path, handler := range s.handlers {
		p := path
		h := handler
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			// Extra defense-in-depth: reject any non-loopback remote peer.
			remoteHost, _, _ := net.SplitHostPort(r.RemoteAddr)
			if ip := net.ParseIP(remoteHost); ip != nil && !ip.IsLoopback() {
				http.Error(w, "loopback only", http.StatusForbidden)
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
			if err != nil {
				http.Error(w, "failed to read body", http.StatusBadRequest)
				return
			}
			code, respObj, err := h(r.Context(), body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if code == 0 {
				code = http.StatusOK
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			if respObj != nil {
				_ = json.NewEncoder(w).Encode(respObj)
			} else {
				_, _ = w.Write([]byte(`{}`))
			}
		})
	}
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"loopback_only":true}`))
	})

	s.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = s.httpServer.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// Close shuts down the local hook HTTP server.
func (s *HookHTTPServer) Close() error {
	if s.httpServer == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.httpServer.Shutdown(ctx)
}

// ClaudeHookSettingsSnippet returns the JSON snippet merged into `~/.claude/settings.json`.
func ClaudeHookSettingsSnippet(hookBaseURL string) map[string]any {
	url := strings.TrimRight(hookBaseURL, "/") + "/hooks/claude"
	entry := []map[string]any{
		{
			"hooks": []map[string]any{
				{
					"type":    "http",
					"url":     url,
					"timeout": 600,
				},
			},
		},
	}
	return map[string]any{
		"hooks": map[string]any{
			"PreToolUse":        entry,
			"PermissionRequest": entry,
			"PostToolUse":       entry,
			"Notification":      entry,
			"Stop":              entry,
		},
	}
}
