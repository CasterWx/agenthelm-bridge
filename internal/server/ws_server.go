package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agenthelm/bridge/internal/adapter"
	"github.com/agenthelm/bridge/internal/config"
	ahcrypto "github.com/agenthelm/bridge/internal/crypto"
	"github.com/agenthelm/bridge/internal/discovery"
	"github.com/agenthelm/bridge/internal/power"
	"github.com/agenthelm/bridge/internal/protocol"
	"github.com/agenthelm/bridge/internal/push"
	"github.com/agenthelm/bridge/internal/store"
)

// BridgeOptions configures the production AgentHelm BridgeServer.
type BridgeOptions struct {
	ListenAddr            string // e.g. ":7890" or "127.0.0.1:0"
	HookAddr              string // strictly loopback, e.g. "127.0.0.1:7891" or "127.0.0.1:0"
	HostID                string
	HostName              string
	WorkingDir            string // Default project directory for remote session.spawn
	StaticKey             *ahcrypto.StaticKeyPair
	AuthorizedClientsPath string // Optional path to persist paired mobile device keys
	EnableMDNS            bool
	PreventSleep          bool
	RelayURL              string
	TokenTTL              time.Duration
}

// BridgeInfo describes the live endpoints and pairing URI of a running BridgeServer.
type BridgeInfo struct {
	HostID       string   `json:"host_id"`
	HostName     string   `json:"host_name"`
	ListenAddr   string   `json:"listen_addr"`
	WSURL        string   `json:"ws_url"`
	HookAddr     string   `json:"hook_addr"`
	HookBaseURL  string   `json:"hook_base_url"`
	PublicKeyB64 string   `json:"public_key_b64"`
	PairingToken string   `json:"pairing_token"`
	PairingURI   string   `json:"pairing_uri"`
	Endpoints    []string `json:"endpoints"`
}

// BridgeServer orchestrates multiple AgentAdapters behind Noise_XX E2EE WebSocket,
// loopback-only Hook HTTP endpoints, Bonjour mDNS, ring-buffer replay, and zero-knowledge wake push.
type BridgeServer struct {
	opts       BridgeOptions
	staticKey  *ahcrypto.StaticKeyPair
	gate       *ahcrypto.PairingGate
	token      string
	broker     *adapter.ApprovalBroker
	hookServer *HookHTTPServer
	relay      *push.RelayClient
	sleepGuard *power.SleepGuard
	mdns       *discovery.MDNSAdvertiser
	endpoints  []string
	listenPort int

	listener   net.Listener
	httpServer *http.Server
	ctx        context.Context
	cancel     context.CancelFunc

	mu       sync.Mutex
	adapters map[string]adapter.AgentAdapter
	rings    map[string]*store.SessionRingBuffer
	clients  map[*bridgeClient]struct{}
}

type bridgeClient struct {
	ws            *WSConn
	tr            *ahcrypto.NoiseTransport
	pubKeyB64     string
	authorized    bool
	writeMu       sync.Mutex
	subscribed    map[string]bool
	includeRawPTY map[string]bool
}

func (c *bridgeClient) sendPlainFrame(inner []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	ct, err := c.tr.EncryptFrame(inner)
	if err != nil {
		return err
	}
	if err := c.ws.WriteBinary(ct); err != nil {
		// Once EncryptFrame has advanced the Noise counter, a write failure means the
		// transport stream is permanently out of sync; close the socket so it is evicted promptly.
		_ = c.ws.Close()
		return err
	}
	return nil
}

func (s *BridgeServer) isClientAuthorized(cc *bridgeClient) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cc.authorized
}

func (s *BridgeServer) setClientAuthorized(cc *bridgeClient, v bool) {
	s.mu.Lock()
	cc.authorized = v
	s.mu.Unlock()
}

// NewBridgeServer initializes a production multi-adapter BridgeServer.
func NewBridgeServer(opts BridgeOptions) (*BridgeServer, error) {
	if opts.ListenAddr == "" {
		opts.ListenAddr = ":7890"
	}
	if opts.HookAddr == "" {
		opts.HookAddr = "127.0.0.1:7891"
	}
	if opts.HostID == "" {
		opts.HostID = adapter.NewUUIDv4()
	}
	if opts.HostName == "" {
		opts.HostName = "AgentHelm Host"
	}
	if opts.TokenTTL == 0 {
		opts.TokenTTL = 10 * time.Minute
	}
	kp := opts.StaticKey
	if kp == nil {
		var err error
		kp, err = ahcrypto.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
	}
	tok, err := ahcrypto.GenerateOneTimeToken()
	if err != nil {
		return nil, err
	}
	hookSrv, err := NewHookHTTPServer(opts.HookAddr)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	gate := ahcrypto.NewPairingGate(tok, opts.TokenTTL)
	if opts.AuthorizedClientsPath != "" {
		gate.EnablePersistence(opts.AuthorizedClientsPath)
	}
	s := &BridgeServer{
		opts:       opts,
		staticKey:  kp,
		gate:       gate,
		token:      tok,
		hookServer: hookSrv,
		relay:      push.NewRelayClient(opts.RelayURL),
		sleepGuard: power.NewSleepGuard(),
		ctx:        ctx,
		cancel:     cancel,
		adapters:   make(map[string]adapter.AgentAdapter),
		rings:      make(map[string]*store.SessionRingBuffer),
		clients:    make(map[*bridgeClient]struct{}),
	}
	s.broker = adapter.NewApprovalBroker(s)
	return s, nil
}

// Broker returns the shared ApprovalBroker for attaching adapters.
func (s *BridgeServer) Broker() *adapter.ApprovalBroker { return s.broker }

// HookServer returns the loopback-only HookHTTPServer for registering agent hooks.
func (s *BridgeServer) HookServer() *HookHTTPServer { return s.hookServer }

// HasPairedClients returns true if at least one mobile device is already authorized.
func (s *BridgeServer) HasPairedClients() bool { return s.gate.AuthorizedCount() > 0 }

// RegisterAdapter registers and starts an AgentAdapter inside the bridge.
func (s *BridgeServer) RegisterAdapter(a adapter.AgentAdapter) error {
	s.mu.Lock()
	s.adapters[a.ID()] = a
	if _, ok := s.rings[a.ID()]; !ok {
		s.rings[a.ID()] = store.NewSessionRingBuffer(store.DefaultMaxEvents, store.DefaultMaxPTYBytes)
	}
	s.mu.Unlock()
	if err := a.Start(s.ctx, s); err != nil {
		return err
	}
	s.broadcastSessionList()
	return nil
}

// StopAdapter cleanly closes and unregisters a session adapter, then updates connected clients.
func (s *BridgeServer) StopAdapter(sessionID string) error {
	s.mu.Lock()
	a, ok := s.adapters[sessionID]
	if ok {
		delete(s.adapters, sessionID)
		delete(s.rings, sessionID)
	}
	s.mu.Unlock()
	if !ok {
		return errors.New("session not found")
	}
	_ = a.Close()
	s.broadcastSessionList()
	return nil
}

// Start opens both the Noise_XX WebSocket listener and the 127.0.0.1 Hook HTTP server.
func (s *BridgeServer) Start() (BridgeInfo, error) {
	hookBound, err := s.hookServer.Start()
	if err != nil {
		return BridgeInfo{}, err
	}
	ln, err := net.Listen("tcp", s.opts.ListenAddr)
	if err != nil {
		_ = s.hookServer.Close()
		return BridgeInfo{}, err
	}
	s.listener = ln
	tcpAddr := ln.Addr().(*net.TCPAddr)

	var eps []string
	if strings.HasPrefix(s.opts.ListenAddr, "127.0.0.1") || strings.HasPrefix(s.opts.ListenAddr, "localhost") {
		eps = []string{fmt.Sprintf("127.0.0.1:%d", tcpAddr.Port)}
	} else {
		eps = discovery.DetectEndpoints(tcpAddr.Port).All()
	}

	if s.opts.EnableMDNS {
		adv, err := discovery.StartBonjour(s.ctx, s.opts.HostName, s.opts.HostID, tcpAddr.Port)
		if err == nil {
			s.mdns = adv
		}
	}
	if s.opts.PreventSleep {
		s.sleepGuard.Acquire()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", s.handleWS)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"protocol":"Noise_XX_25519_ChaChaPoly_SHA256"}`))
	})
	s.httpServer = &http.Server{Handler: mux}
	go func() { _ = s.httpServer.Serve(ln) }()

	uri := ahcrypto.BuildPairingURI(ahcrypto.PairingPayload{
		Version:      1,
		HostID:       s.opts.HostID,
		HostName:     s.opts.HostName,
		PublicKey:    s.staticKey.Public,
		OneTimeToken: s.token,
		Endpoints:    eps,
	})

	// Register loopback-only admin endpoint so standalone `agenthelm pair` can mint a live QR while daemon runs
	s.mu.Lock()
	s.endpoints = eps
	s.listenPort = tcpAddr.Port
	s.mu.Unlock()

	return BridgeInfo{
		HostID:       s.opts.HostID,
		HostName:     s.opts.HostName,
		ListenAddr:   ln.Addr().String(),
		WSURL:        fmt.Sprintf("ws://%s/ws", ln.Addr().String()),
		HookAddr:     hookBound,
		HookBaseURL:  "http://" + hookBound,
		PublicKeyB64: base64.RawURLEncoding.EncodeToString(s.staticKey.Public[:]),
		PairingToken: s.token,
		PairingURI:   uri,
		Endpoints:    eps,
	}, nil
}

// HandleAdminPair mints a fresh one-time pairing token & QR URI on loopback-only `POST /admin/pair`.
func (s *BridgeServer) HandleAdminPair(_ context.Context, _ []byte) (int, any, error) {
	tok, err := s.gate.RotateToken(15 * time.Minute)
	if err != nil {
		return 500, nil, err
	}
	s.mu.Lock()
	port := s.listenPort
	cachedEps := append([]string(nil), s.endpoints...)
	s.mu.Unlock()

	// Dynamically re-detect live LAN & Tailscale endpoints so `agenthelm pair` is immune
	// to DHCP IP changes or early LaunchAgent boot before Wi-Fi initialized.
	var eps []string
	if port > 0 && !strings.HasPrefix(s.opts.ListenAddr, "127.0.0.1") && !strings.HasPrefix(s.opts.ListenAddr, "localhost") {
		eps = discovery.DetectEndpoints(port).All()
		if len(eps) > 0 {
			s.mu.Lock()
			s.endpoints = eps
			s.mu.Unlock()
		}
	}
	if len(eps) == 0 {
		eps = cachedEps
	}
	uri := ahcrypto.BuildPairingURI(ahcrypto.PairingPayload{
		Version:      1,
		HostID:       s.opts.HostID,
		HostName:     s.opts.HostName,
		PublicKey:    s.staticKey.Public,
		OneTimeToken: tok,
		Endpoints:    eps,
	})
	return 200, BridgeInfo{
		HostID:       s.opts.HostID,
		HostName:     s.opts.HostName,
		PublicKeyB64: base64.RawURLEncoding.EncodeToString(s.staticKey.Public[:]),
		PairingToken: tok,
		PairingURI:   uri,
		Endpoints:    eps,
	}, nil
}

// Close stops all adapters, active WebSocket clients, servers, Bonjour advertisement, and sleep guard.
func (s *BridgeServer) Close() error {
	s.cancel()
	s.sleepGuard.Release()
	if s.mdns != nil {
		s.mdns.Close()
	}
	s.mu.Lock()
	adapters := make([]adapter.AgentAdapter, 0, len(s.adapters))
	for _, a := range s.adapters {
		adapters = append(adapters, a)
	}
	clients := make([]*bridgeClient, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()
	for _, c := range clients {
		_ = c.ws.Close()
	}
	for _, a := range adapters {
		_ = a.Close()
	}
	_ = s.hookServer.Close()
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return s.httpServer.Shutdown(ctx)
	}
	return nil
}

// MARK: - adapter.EventSink implementation

func (s *BridgeServer) OnSessionUpdated(_ protocol.SessionSummary) {
	s.broadcastSessionList()
}

func (s *BridgeServer) OnTimelineEvent(ev protocol.TimelineEventParams) {
	pBytes, _ := json.Marshal(ev)
	notif, _ := json.Marshal(protocol.JSONRPCMessage{
		JSONRPC: "2.0",
		Method:  "event.timeline",
		Params:  pBytes,
	})
	s.mu.Lock()
	ring := s.getOrCreateRingLocked(ev.SessionID)
	ring.AppendEvent(ev.Seq, notif)
	s.mu.Unlock()
	s.broadcastToSubscribers(ev.SessionID, protocol.EncodeControlJSON(notif))

	if ev.Kind == "turn_done" && s.activeAuthorizedClients() == 0 {
		go func() {
			_ = s.relay.NotifyWake(context.Background(), "done", push.WakePayload{
				HostName: s.opts.HostName,
				Session:  s.sessionRepoName(ev.SessionID),
				Risk:     "safe",
				Title:    ev.Title,
				Preview:  ev.Summary,
			})
		}()
	}
}

func (s *BridgeServer) OnApprovalRequested(req protocol.ApprovalRequestedParams) {
	pBytes, _ := json.Marshal(req)
	notif, _ := json.Marshal(protocol.JSONRPCMessage{
		JSONRPC: "2.0",
		Method:  "approval.requested",
		Params:  pBytes,
	})
	s.mu.Lock()
	ring := s.getOrCreateRingLocked(req.SessionID)
	ring.AppendEvent(req.Seq, notif)
	s.mu.Unlock()
	s.broadcastToAllAuthorized(protocol.EncodeControlJSON(notif))

	if s.activeAuthorizedClients() == 0 {
		go func() {
			_ = s.relay.NotifyWake(context.Background(), "approval", push.WakePayload{
				HostName:   s.opts.HostName,
				Session:    s.sessionRepoName(req.SessionID),
				Risk:       req.RiskLevel,
				Title:      fmt.Sprintf("Approval Needed · %s", req.ToolName),
				Preview:    req.CommandPreview,
				ApprovalID: req.ApprovalID,
			})
		}()
	}
}

func (s *BridgeServer) OnApprovalResolved(syncEv protocol.ApprovalResolvedSyncParams) {
	frame, err := protocol.NewNotificationFrame("approval.resolved_sync", syncEv)
	if err != nil {
		return
	}
	s.broadcastToAllAuthorized(frame)
}

func (s *BridgeServer) OnPTYOutput(sessionID string, raw []byte) {
	uid, err := protocol.ParseUUID(sessionID)
	if err != nil {
		return
	}
	s.mu.Lock()
	ring := s.getOrCreateRingLocked(sessionID)
	seq := ring.LatestSeq() + 1
	ring.AppendPTY(seq, raw)
	var targets []*bridgeClient
	for c := range s.clients {
		if c.authorized && c.subscribed[sessionID] && c.includeRawPTY[sessionID] {
			targets = append(targets, c)
		}
	}
	s.mu.Unlock()

	inner := protocol.EncodePTYOutput(uid, seq, raw)
	for _, c := range targets {
		_ = c.sendPlainFrame(inner)
	}
}

// MARK: - WebSocket + Noise_XX Transport

func (s *BridgeServer) handleWS(w http.ResponseWriter, r *http.Request) {
	ws, err := UpgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer ws.Close()

	hs, err := ahcrypto.NewNoiseHandshake(ahcrypto.NoiseConfig{
		Initiator: false,
		StaticKey: s.staticKey,
	})
	if err != nil {
		return
	}

	m1, err := ws.ReadBinaryWithLimit(4096, 10*time.Second)
	if err != nil {
		return
	}
	if _, _, err := hs.ReadMessage(m1); err != nil {
		return
	}
	m2, _, err := hs.WriteMessage(nil)
	if err != nil {
		return
	}
	if err := ws.WriteBinary(m2); err != nil {
		return
	}
	m3, err := ws.ReadBinaryWithLimit(4096, 10*time.Second)
	if err != nil {
		return
	}
	_, tr, err := hs.ReadMessage(m3)
	if err != nil {
		return
	}

	pub := tr.RemoteStaticPublicKey()
	cc := &bridgeClient{
		ws:            ws,
		tr:            tr,
		pubKeyB64:     base64.StdEncoding.EncodeToString(pub[:]),
		authorized:    s.gate.IsAuthorized(pub),
		subscribed:    make(map[string]bool),
		includeRawPTY: make(map[string]bool),
	}

	// Evict any older half-open socket from the exact same device static key so reconnecting
	// clients don't leave ghost sessions behind.
	var stale []*bridgeClient
	s.mu.Lock()
	for existing := range s.clients {
		if existing.pubKeyB64 == cc.pubKeyB64 {
			stale = append(stale, existing)
			delete(s.clients, existing)
		}
	}
	s.clients[cc] = struct{}{}
	s.mu.Unlock()
	for _, old := range stale {
		_ = old.ws.Close()
	}
	defer func() {
		s.mu.Lock()
		delete(s.clients, cc)
		s.mu.Unlock()
	}()

	// Proactively push current session roster + any pending approvals immediately for returning paired devices.
	if s.isClientAuthorized(cc) {
		s.sendSessionListTo(cc)
		s.sendPendingApprovalsTo(cc)
	}

	for {
		// 45s idle read deadline (refreshed automatically on WebSocket Ping/Pong);
		// iOS pings every 12s, so half-open dead sockets are reaped cleanly within 45s.
		ct, err := ws.ReadBinaryWithLimit(16*1024*1024, 45*time.Second)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return
			}
			return
		}
		pt, err := tr.DecryptFrame(ct)
		if err != nil {
			return
		}
		frame, err := protocol.DecodeFrame(pt)
		if err != nil {
			continue
		}
		s.handleFrame(cc, frame)
	}
}

func (s *BridgeServer) handleFrame(cc *bridgeClient, f *protocol.Frame) {
	switch f.Type {
	case protocol.FrameControlJSONRPC:
		var msg protocol.JSONRPCMessage
		if err := json.Unmarshal(f.JSONPayload, &msg); err != nil {
			return
		}
		s.handleRPC(cc, &msg)

	case protocol.FramePTYInputRaw:
		if !s.isClientAuthorized(cc) {
			return
		}
		if a := s.getAdapter(protocol.FormatUUID(f.SessionID)); a != nil {
			_ = a.WritePTY(f.PTYData)
		}

	case protocol.FramePTYResize:
		if !s.isClientAuthorized(cc) {
			return
		}
		if a := s.getAdapter(protocol.FormatUUID(f.SessionID)); a != nil {
			_ = a.ResizePTY(f.Cols, f.Rows)
		}
	}
}

func (s *BridgeServer) handleRPC(cc *bridgeClient, msg *protocol.JSONRPCMessage) {
	if msg.Method == "system.ping" {
		payload := map[string]any{
			"pong":         true,
			"server_ts_ms": time.Now().UnixMilli(),
		}
		if s.isClientAuthorized(cc) {
			payload["telemetry"] = s.hostTelemetryWithSleep()
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, payload)
		_ = cc.sendPlainFrame(resp)
		return
	}

	if msg.Method == "pair.claim" {
		var p protocol.PairClaimParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid pair.claim params")
			_ = cc.sendPlainFrame(f)
			return
		}
		if err := s.gate.Claim(p.PairingToken, cc.tr.RemoteStaticPublicKey(), p.DeviceName, p.Platform); err != nil {
			// If this device public key is already authorized, allow idempotent re-claim cleanly.
			if !s.isClientAuthorized(cc) {
				f, _ := protocol.NewErrorFrame(msg.ID, 4001, err.Error())
				_ = cc.sendPlainFrame(f)
				return
			}
		}
		s.setClientAuthorized(cc, true)
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"paired":          true,
			"host_id":         s.opts.HostID,
			"host_name":       s.opts.HostName,
			"sas_fingerprint": ahcrypto.ComputeSASFingerprint(cc.tr.HandshakeHash()),
		})
		_ = cc.sendPlainFrame(resp)
		s.sendSessionListTo(cc)
		s.sendPendingApprovalsTo(cc)
		return
	}

	if !s.isClientAuthorized(cc) {
		f, _ := protocol.NewErrorFrame(msg.ID, 4003, "unauthorized client public key")
		_ = cc.sendPlainFrame(f)
		return
	}

	switch msg.Method {
	case "session.list":
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"host_id":                s.opts.HostID,
			"host_name":              s.opts.HostName,
			"sessions":               s.listSessionSummaries(),
			"available_agents":       s.availableAgentKinds(),
			"harnesses":              config.DetectInstalledAgents(),
			"claude_hooks_installed": s.isClaudeHooksInstalled(),
			"codex_threads":          listCodexDesktopThreads(260),
			"recent_projects":        s.discoverWorkspaceProjects(),
			"telemetry":              s.hostTelemetryWithSleep(),
		})
		_ = cc.sendPlainFrame(resp)

	case "workspace.git_status":
		var p struct {
			WorkingDir string `json:"working_dir"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		dir := strings.TrimSpace(p.WorkingDir)
		if dir == "" {
			dir = s.opts.WorkingDir
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"git_status": collectGitWorkspaceStatus(dir),
		})
		_ = cc.sendPlainFrame(resp)

	case "workspace.git_diff":
		var p struct {
			WorkingDir string `json:"working_dir"`
			FilePath   string `json:"file_path"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		dir := strings.TrimSpace(p.WorkingDir)
		if dir == "" {
			dir = s.opts.WorkingDir
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"file_path": p.FilePath,
			"diff":      collectGitFileDiff(dir, p.FilePath),
		})
		_ = cc.sendPlainFrame(resp)

	case "session.spawn":
		var p struct {
			AgentKind      string `json:"agent_kind"`
			WorkingDir     string `json:"working_dir"`
			Model          string `json:"model"`
			PermissionMode string `json:"permission_mode"`
			Effort         string `json:"effort"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.AgentKind) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid session.spawn params")
			_ = cc.sendPlainFrame(f)
			return
		}
		summary, err := s.spawnInstalledAgent(p.AgentKind, p.WorkingDir, p.Model, p.PermissionMode, p.Effort)
		if err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 5002, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"spawned": true,
			"session": summary,
		})
		_ = cc.sendPlainFrame(resp)

	case "session.configure":
		var p struct {
			SessionID      string `json:"session_id"`
			Model          string `json:"model"`
			PermissionMode string `json:"permission_mode"`
			Effort         string `json:"effort"`
			SlashAction    string `json:"slash_action"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.SessionID) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid session.configure params")
			_ = cc.sendPlainFrame(f)
			return
		}
		a := s.getAdapter(p.SessionID)
		if a == nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 4004, "session not found")
			_ = cc.sendPlainFrame(f)
			return
		}
		slashAction := strings.TrimSpace(p.SlashAction)
		if slashAction != "" && !strings.HasPrefix(slashAction, "/") {
			slashAction = "/" + slashAction
		}
		if ptyAd, ok := a.(*adapter.GenericPTYAdapter); ok {
			_ = ptyAd.ConfigureSession(s.ctx, strings.TrimSpace(p.Model), strings.TrimSpace(p.PermissionMode), strings.TrimSpace(p.Effort), slashAction)
		} else if slashAction != "" {
			_ = a.SendPrompt(s.ctx, slashAction)
		}
		s.broadcastSessionList()
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"configured": true,
			"session":    a.Summary(),
		})
		_ = cc.sendPlainFrame(resp)

	case "session.answer_question":
		var p struct {
			SessionID   string `json:"session_id"`
			OptionIndex int    `json:"option_index"`
			AnswerText  string `json:"answer_text"`
			Answer      string `json:"answer"` // backwards-compatible alias
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.SessionID) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid session.answer_question params")
			_ = cc.sendPlainFrame(f)
			return
		}
		answerText := strings.TrimSpace(p.AnswerText)
		if answerText == "" {
			answerText = strings.TrimSpace(p.Answer)
		}
		a := s.getAdapter(p.SessionID)
		if a == nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 4004, "session not found")
			_ = cc.sendPlainFrame(f)
			return
		}
		if ptyAd, ok := a.(*adapter.GenericPTYAdapter); ok {
			_ = ptyAd.AnswerQuestion(s.ctx, p.OptionIndex, answerText)
		} else if answerText != "" {
			_ = a.SendPrompt(s.ctx, answerText)
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{"answered": true})
		_ = cc.sendPlainFrame(resp)

	case "session.stop":
		var p struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.SessionID) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid session.stop params")
			_ = cc.sendPlainFrame(f)
			return
		}
		if err := s.StopAdapter(p.SessionID); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 4004, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"stopped":    true,
			"session_id": p.SessionID,
		})
		_ = cc.sendPlainFrame(resp)

	case "session.subscribe":
		var p protocol.SessionSubscribeParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid session.subscribe params")
			_ = cc.sendPlainFrame(f)
			return
		}
		s.mu.Lock()
		cc.subscribed[p.SessionID] = true
		cc.includeRawPTY[p.SessionID] = p.IncludeRawPTY
		ring := s.getOrCreateRingLocked(p.SessionID)
		replay := ring.ReplayFrom(p.LastSeenSeq, p.IncludeRawPTY)
		s.mu.Unlock()

		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"subscribed":      true,
			"session_id":      p.SessionID,
			"replayed_events": len(replay.Events),
			"latest_seq":      replay.LatestSeq,
		})
		_ = cc.sendPlainFrame(resp)

		if replay.NeedsReset {
			resetFrame, _ := protocol.NewNotificationFrame("session.snapshot_reset", map[string]any{
				"session_id":             p.SessionID,
				"earliest_available_seq": replay.EarliestAvailable,
				"latest_seq":             replay.LatestSeq,
				"reason":                 "cursor_evicted_from_ring",
			})
			_ = cc.sendPlainFrame(resetFrame)
		}
		for _, ev := range replay.Events {
			_ = cc.sendPlainFrame(protocol.EncodeControlJSON(ev.Payload))
		}
		if p.IncludeRawPTY {
			if uid, err := protocol.ParseUUID(p.SessionID); err == nil {
				for _, ch := range replay.PTYChunks {
					_ = cc.sendPlainFrame(protocol.EncodePTYOutput(uid, ch.Seq, ch.Data))
				}
			}
		}

	case "prompt.send":
		var p protocol.PromptSendParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid prompt.send params")
			_ = cc.sendPlainFrame(f)
			return
		}
		a := s.getAdapter(p.SessionID)
		if a == nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 4004, "session not found")
			_ = cc.sendPlainFrame(f)
			return
		}
		if err := a.SendPrompt(s.ctx, p.Text); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 5001, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{"accepted": true})
		_ = cc.sendPlainFrame(resp)

	case "approval.resolve":
		var p protocol.ApprovalResolveParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid approval.resolve params")
			_ = cc.sendPlainFrame(f)
			return
		}
		err := s.resolveApprovalAcrossAdapters(p)
		if err != nil {
			code := 4004
			if errors.Is(err, adapter.ErrBiometricRequired) {
				code = 4030
			}
			f, _ := protocol.NewErrorFrame(msg.ID, code, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"resolved":    true,
			"approval_id": p.ApprovalID,
			"decision":    p.Decision,
		})
		_ = cc.sendPlainFrame(resp)

	case "push.register_tokens":
		var p protocol.PushRegisterTokensParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid push.register_tokens params")
			_ = cc.sendPlainFrame(f)
			return
		}
		apnsTok, laTok := "", ""
		if p.APNSDeviceToken != nil {
			apnsTok = *p.APNSDeviceToken
		}
		if p.LiveActivityPushToStartToken != nil {
			laTok = *p.LiveActivityPushToStartToken
		}
		s.relay.RegisterDevice(cc.pubKeyB64, push.DevicePushTokens{
			APNSDeviceToken:              apnsTok,
			LiveActivityPushToStartToken: laTok,
			APNSEnv:                      p.APNSEnv,
			Enabled:                      p.Enabled,
			PushEncKey:                   ahcrypto.DerivePushEncKey(cc.tr.HandshakeHash()),
		})
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{"registered": true})
		_ = cc.sendPlainFrame(resp)

	case "workspace.ports":
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"ports": collectListeningPorts(),
		})
		_ = cc.sendPlainFrame(resp)

	case "workspace.tree":
		var p struct {
			WorkingDir string `json:"working_dir"`
			RelPath    string `json:"rel_path"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		dir := strings.TrimSpace(p.WorkingDir)
		if dir == "" {
			dir = s.opts.WorkingDir
		}
		tree, err := listWorkspaceTree(dir, p.RelPath)
		if err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 4004, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"tree": tree,
		})
		_ = cc.sendPlainFrame(resp)

	case "workspace.read_file":
		var p struct {
			WorkingDir string `json:"working_dir"`
			RelPath    string `json:"rel_path"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.RelPath) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid workspace.read_file params")
			_ = cc.sendPlainFrame(f)
			return
		}
		dir := strings.TrimSpace(p.WorkingDir)
		if dir == "" {
			dir = s.opts.WorkingDir
		}
		fileContent, err := readWorkspaceFile(dir, p.RelPath)
		if err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 4004, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"file": fileContent,
		})
		_ = cc.sendPlainFrame(resp)

	case "system.clipboard_get":
		text, err := getMacClipboard()
		if err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 5003, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"clipboard_text": text,
		})
		_ = cc.sendPlainFrame(resp)

	case "system.clipboard_set":
		var p struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid system.clipboard_set params")
			_ = cc.sendPlainFrame(f)
			return
		}
		if err := setMacClipboard(p.Text); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 5003, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"clipboard_set": true,
		})
		_ = cc.sendPlainFrame(resp)

	case "system.keep_awake":
		var p struct {
			Enabled *bool `json:"enabled"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		if p.Enabled != nil {
			if *p.Enabled {
				s.sleepGuard.Acquire()
			} else {
				s.sleepGuard.Release()
			}
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"keep_awake": s.sleepGuard.IsActive(),
			"telemetry":  s.hostTelemetryWithSleep(),
		})
		_ = cc.sendPlainFrame(resp)

	case "system.monitor":
		snap := collectSystemMonitor(s.hostTelemetryWithSleep())
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"monitor": snap,
		})
		_ = cc.sendPlainFrame(resp)

	case "system.usage":
		var p struct {
			WindowDays  int `json:"window_days"`
			WindowHours int `json:"window_hours"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		hours := p.WindowHours
		if hours <= 0 {
			days := p.WindowDays
			if days <= 0 {
				days = 7
			}
			hours = days * 24
		}
		reqID := msg.ID
		go func() {
			usage := collectTokenUsageHours(hours)
			resp, _ := protocol.NewResponseFrame(reqID, map[string]any{
				"usage": usage,
			})
			_ = cc.sendPlainFrame(resp)
		}()

	case "session.broadcast":
		var p struct {
			SessionIDs []string `json:"session_ids"`
			Text       string   `json:"text"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		text := strings.TrimSpace(p.Text)
		if text == "" || len(p.SessionIDs) == 0 {
			errResp, _ := protocol.NewErrorFrame(msg.ID, -32602, "session_ids and text are required")
			_ = cc.sendPlainFrame(errResp)
			return
		}
		dispatched := 0
		for _, sid := range p.SessionIDs {
			s.mu.Lock()
			ad := s.adapters[sid]
			s.mu.Unlock()
			if ad == nil {
				continue
			}
			if err := ad.SendPrompt(context.Background(), text); err == nil {
				dispatched++
			}
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"dispatched_count": dispatched,
		})
		_ = cc.sendPlainFrame(resp)

	case "codex.threads":
		var p struct {
			Source string `json:"source"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		reqID := msg.ID
		src := strings.TrimSpace(p.Source)
		lim := p.Limit
		if lim <= 0 {
			lim = 260
		}
		go func() {
			threads := listLocalThreadsBySource(src, lim)
			resp, _ := protocol.NewResponseFrame(reqID, map[string]any{
				"source":        src,
				"codex_threads": threads,
			})
			_ = cc.sendPlainFrame(resp)
		}()

	case "codex.thread_messages":
		var p struct {
			ThreadID     string `json:"thread_id"`
			Limit        int    `json:"limit"`
			Before       int    `json:"before"`
			IncludeTools bool   `json:"include_tools"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.ThreadID) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "thread_id is required")
			_ = cc.sendPlainFrame(f)
			return
		}
		reqID := msg.ID
		tid := strings.TrimSpace(p.ThreadID)
		lim := p.Limit
		if lim <= 0 {
			lim = 40
		}
		before := p.Before
		incTools := p.IncludeTools
		go func() {
			page, err := readCodexDesktopThreadMessagesPage(tid, lim, before, incTools)
			if err != nil {
				f, _ := protocol.NewErrorFrame(reqID, 5008, err.Error())
				_ = cc.sendPlainFrame(f)
				return
			}
			resp, _ := protocol.NewResponseFrame(reqID, map[string]any{
				"thread_id":      tid,
				"codex_messages": page.Messages,
				"total_count":    page.TotalCount,
				"start_index":    page.StartIndex,
				"has_more":       page.HasMore,
				"working_dir":    page.WorkingDir,
				"changed_files":  page.ChangedFiles,
				"is_older_page":  before > 0,
			})
			_ = cc.sendPlainFrame(resp)
		}()

	case "workspace.read_image":
		var p struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.Path) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "path is required")
			_ = cc.sendPlainFrame(f)
			return
		}
		reqID := msg.ID
		imgPath := strings.TrimSpace(p.Path)
		go func() {
			b64, mime, err := readWorkspaceImage(imgPath)
			if err != nil {
				f, _ := protocol.NewErrorFrame(reqID, 5009, err.Error())
				_ = cc.sendPlainFrame(f)
				return
			}
			resp, _ := protocol.NewResponseFrame(reqID, map[string]any{
				"path":        imgPath,
				"mime":        mime,
				"data_base64": b64,
			})
			_ = cc.sendPlainFrame(resp)
		}()

	case "codex.queue_message":
		var p struct {
			ThreadID string `json:"thread_id"`
			Message  string `json:"message"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.ThreadID) == "" || strings.TrimSpace(p.Message) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "thread_id and message are required")
			_ = cc.sendPlainFrame(f)
			return
		}
		reqID := msg.ID
		tid := strings.TrimSpace(p.ThreadID)
		body := strings.TrimSpace(p.Message)
		go func() {
			out, err := queueCodexDesktopMessage(s.ctx, tid, body)
			if err != nil {
				f, _ := protocol.NewErrorFrame(reqID, 5006, err.Error())
				_ = cc.sendPlainFrame(f)
				return
			}
			resp, _ := protocol.NewResponseFrame(reqID, map[string]any{
				"codex_queued": true,
				"thread_id":    tid,
				"output":       out,
			})
			_ = cc.sendPlainFrame(resp)
		}()

	case "codex.resume_thread":
		var p struct {
			ThreadID   string `json:"thread_id"`
			WorkingDir string `json:"working_dir"`
			Model      string `json:"model"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.ThreadID) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "thread_id is required")
			_ = cc.sendPlainFrame(f)
			return
		}
		summary, err := s.resumeCodexDesktopThread(p.ThreadID, p.WorkingDir, p.Model)
		if err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 5007, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"spawned": true,
			"session": summary,
		})
		_ = cc.sendPlainFrame(resp)

	case "workspace.upload_image":
		var p struct {
			DataBase64 string `json:"data_base64"`
			Ext        string `json:"ext"`
			SessionID  string `json:"session_id"`
			Prompt     string `json:"prompt"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.DataBase64) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid workspace.upload_image params")
			_ = cc.sendPlainFrame(f)
			return
		}
		savedPath, err := saveUploadedImage(p.DataBase64, p.Ext)
		if err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 5004, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		dispatched := false
		if sid := strings.TrimSpace(p.SessionID); sid != "" {
			if a := s.getAdapter(sid); a != nil {
				promptText := strings.TrimSpace(p.Prompt)
				if promptText == "" {
					promptText = fmt.Sprintf("请查看我刚从手机传来的图片 %s 并结合当前项目进行分析。", savedPath)
				} else {
					promptText = fmt.Sprintf("%s\n图片路径: %s", promptText, savedPath)
				}
				_ = a.SendPrompt(s.ctx, promptText)
				dispatched = true
			}
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"local_path": savedPath,
			"dispatched": dispatched,
		})
		_ = cc.sendPlainFrame(resp)

	case "workspace.git_checkpoint":
		var p struct {
			WorkingDir string `json:"working_dir"`
		}
		_ = json.Unmarshal(msg.Params, &p)
		dir := strings.TrimSpace(p.WorkingDir)
		if dir == "" {
			dir = s.opts.WorkingDir
		}
		sha, err := createGitCheckpoint(dir)
		if err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 5005, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"checkpoint_sha": sha,
		})
		_ = cc.sendPlainFrame(resp)

	case "workspace.git_revert":
		var p struct {
			WorkingDir string `json:"working_dir"`
			FilePath   string `json:"file_path"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.FilePath) == "" {
			f, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid workspace.git_revert params")
			_ = cc.sendPlainFrame(f)
			return
		}
		dir := strings.TrimSpace(p.WorkingDir)
		if dir == "" {
			dir = s.opts.WorkingDir
		}
		if err := revertGitFile(dir, p.FilePath); err != nil {
			f, _ := protocol.NewErrorFrame(msg.ID, 5006, err.Error())
			_ = cc.sendPlainFrame(f)
			return
		}
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"reverted":   true,
			"file_path":  p.FilePath,
			"git_status": collectGitWorkspaceStatus(dir),
		})
		_ = cc.sendPlainFrame(resp)

	default:
		f, _ := protocol.NewErrorFrame(msg.ID, -32601, "method not found: "+msg.Method)
		_ = cc.sendPlainFrame(f)
	}
}

func (s *BridgeServer) resolveApprovalAcrossAdapters(p protocol.ApprovalResolveParams) error {
	// Try shared ApprovalBroker first (handles Claude Code, Codex, DeepSeek Harness, Gemini, GenericPTY).
	if err := s.broker.Resolve(p, "ios_client"); err == nil {
		return nil
	} else if errors.Is(err, adapter.ErrBiometricRequired) {
		return err
	}

	// Fallback to adapter-managed approvals (e.g. OpenCode REST permission API).
	s.mu.Lock()
	list := make([]adapter.AgentAdapter, 0, len(s.adapters))
	for _, a := range s.adapters {
		list = append(list, a)
	}
	s.mu.Unlock()

	for _, a := range list {
		err := a.ResolveApproval(s.ctx, p)
		if err == nil {
			return nil
		}
		if errors.Is(err, adapter.ErrBiometricRequired) {
			return err
		}
	}
	return adapter.ErrApprovalNotFound
}

func (s *BridgeServer) getAdapter(sessionID string) adapter.AgentAdapter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adapters[sessionID]
}

func (s *BridgeServer) getOrCreateRingLocked(sessionID string) *store.SessionRingBuffer {
	ring, ok := s.rings[sessionID]
	if !ok {
		ring = store.NewSessionRingBuffer(store.DefaultMaxEvents, store.DefaultMaxPTYBytes)
		s.rings[sessionID] = ring
	}
	return ring
}

func (s *BridgeServer) listSessionSummaries() []protocol.SessionSummary {
	s.mu.Lock()
	list := make([]adapter.AgentAdapter, 0, len(s.adapters))
	for _, a := range s.adapters {
		list = append(list, a)
	}
	s.mu.Unlock()
	out := make([]protocol.SessionSummary, 0, len(list))
	for _, a := range list {
		out = append(out, a.Summary())
	}
	return out
}

func (s *BridgeServer) sessionRepoName(sessionID string) string {
	if a := s.getAdapter(sessionID); a != nil {
		return a.Summary().RepoName
	}
	return "session"
}

func (s *BridgeServer) activeAuthorizedClients() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for c := range s.clients {
		if c.authorized {
			n++
		}
	}
	return n
}

func (s *BridgeServer) hostTelemetryWithSleep() HostTelemetry {
	t := collectHostTelemetry()
	if s.sleepGuard != nil {
		t.KeepAwake = s.sleepGuard.IsActive()
	}
	return t
}

func (s *BridgeServer) availableAgentKinds() []string {
	var out []string
	for _, ag := range config.DetectInstalledAgents() {
		if ag.Installed {
			out = append(out, ag.Key)
		}
	}
	return out
}

type workspaceProject struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

func (s *BridgeServer) discoverWorkspaceProjects() []workspaceProject {
	base := strings.TrimSpace(s.opts.WorkingDir)
	if base == "" {
		if wd, err := os.Getwd(); err == nil {
			base = wd
		}
	}
	if base == "" {
		return nil
	}
	projects := []workspaceProject{{
		Name: adapter.RepoNameFromDir(base),
		Path: base,
	}}
	entries, err := os.ReadDir(base)
	if err != nil {
		return projects
	}
	var children []workspaceProject
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == "node_modules" || name == "DerivedData" || name == "build" || name == "dist" {
			continue
		}
		full := filepath.Join(base, name)
		children = append(children, workspaceProject{Name: name, Path: full})
	}
	sort.Slice(children, func(i, j int) bool { return children[i].Name < children[j].Name })
	if len(children) > 11 {
		children = children[:11]
	}
	return append(projects, children...)
}

func (s *BridgeServer) isClaudeHooksInstalled() bool {
	if p, err := config.DefaultClaudeSettingsPath(); err == nil {
		return config.HasClaudeHooks(p)
	}
	return false
}

func (s *BridgeServer) spawnInstalledAgent(rawKind, workingDir, model, permMode, effort string) (protocol.SessionSummary, error) {
	kind := adapter.ParseAgentKind(rawKind)
	var binaryPath string
	for _, ag := range config.DetectInstalledAgents() {
		if ag.Installed && ag.Key == string(kind) {
			binaryPath = ag.Path
			if binaryPath == "" {
				binaryPath = ag.Binary
			}
			break
		}
	}
	if binaryPath == "" {
		return protocol.SessionSummary{}, fmt.Errorf("agent %s is not installed on this workstation", kind)
	}
	dir := strings.TrimSpace(workingDir)
	if dir == "" {
		dir = s.opts.WorkingDir
	}
	if dir != "" {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			dir = s.opts.WorkingDir
		}
	}

	m := strings.TrimSpace(model)
	pm := strings.TrimSpace(permMode)
	ef := strings.TrimSpace(effort)
	if strings.HasPrefix(m, "-") {
		return protocol.SessionSummary{}, errors.New("invalid model name")
	}
	if strings.HasPrefix(ef, "-") {
		return protocol.SessionSummary{}, errors.New("invalid effort level")
	}
	cmdArgs := []string{binaryPath}
	var envExtra []string

	switch kind {
	case adapter.AgentClaudeCode:
		if m != "" && m != "default" {
			cmdArgs = append(cmdArgs, "--model", m)
		}
		switch pm {
		case "acceptEdits":
			cmdArgs = append(cmdArgs, "--permission-mode", "acceptEdits")
		case "plan":
			cmdArgs = append(cmdArgs, "--permission-mode", "plan")
		case "bypass":
			cmdArgs = append(cmdArgs, "--dangerously-skip-permissions")
		}
		if ef != "" && ef != "medium" {
			cmdArgs = append(cmdArgs, "--effort", ef)
		}
	case adapter.AgentCodexCLI:
		if m != "" && m != "default" {
			cmdArgs = append(cmdArgs, "-m", m)
		}
		switch pm {
		case "acceptEdits":
			cmdArgs = append(cmdArgs, "--approve-for-me")
		case "plan":
			cmdArgs = append(cmdArgs, "--sandbox", "read-only")
		case "bypass":
			cmdArgs = append(cmdArgs, "--dangerously-bypass-approvals-and-sandbox")
		}
		if ef != "" {
			cmdArgs = append(cmdArgs, "-c", "model_reasoning_effort="+ef)
		}
	case adapter.AgentGeminiCLI:
		if m != "" && m != "default" {
			cmdArgs = append(cmdArgs, "-m", m)
		}
		if pm == "bypass" {
			cmdArgs = append(cmdArgs, "--yolo")
		}
	case adapter.AgentDeepSeekHarness:
		if m != "" && m != "default" {
			cmdArgs = append(cmdArgs, "--model", m)
		}
		if ef != "" {
			envExtra = append(envExtra, "DEEPSEEK_REASONING_EFFORT="+ef)
		}
	}

	ptyAd := adapter.NewGenericPTYAdapter(adapter.GenericPTYConfig{
		AgentKind:      kind,
		WorkingDir:     dir,
		Command:        cmdArgs,
		Env:            envExtra,
		InitialCols:    80,
		InitialRows:    36,
		Model:          m,
		PermissionMode: pm,
		Effort:         ef,
	}, s.broker)
	if err := s.RegisterAdapter(ptyAd); err != nil {
		return protocol.SessionSummary{}, err
	}
	return ptyAd.Summary(), nil
}

func (s *BridgeServer) resumeCodexDesktopThread(threadID, workingDir, model string) (protocol.SessionSummary, error) {
	tid := strings.TrimSpace(threadID)
	dir := strings.TrimSpace(workingDir)
	if dir == "" {
		dir = s.opts.WorkingDir
	}
	if dir != "" {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			dir = s.opts.WorkingDir
		}
	}

	var kind adapter.AgentKind
	var cmdArgs []string
	if strings.HasPrefix(tid, "-") {
		return protocol.SessionSummary{}, errors.New("invalid thread_id")
	}
	if strings.HasPrefix(tid, "session-") || strings.HasPrefix(tid, "dsh:") {
		return protocol.SessionSummary{}, errors.New("DeepSeek Harness sessions are read-only locally; start a new terminal session in this project instead")
	}
	if strings.HasPrefix(tid, "claude:") {
		rawID := strings.TrimPrefix(tid, "claude:")
		if rawID == "" || strings.HasPrefix(rawID, "-") {
			return protocol.SessionSummary{}, errors.New("invalid claude session id")
		}
		claudeBin, _ := exec.LookPath("claude")
		if claudeBin == "" {
			for _, ag := range config.DetectInstalledAgents() {
				if ag.Key == "claude_code" && ag.Installed && ag.Path != "" {
					claudeBin = ag.Path
					break
				}
			}
		}
		if claudeBin == "" {
			return protocol.SessionSummary{}, errors.New("claude CLI binary not found on this workstation")
		}
		kind = adapter.AgentClaudeCode
		cmdArgs = []string{claudeBin, "--resume", rawID}
	} else {
		bin := resolveCodexBinary()
		if bin == "" {
			return protocol.SessionSummary{}, errors.New("codex CLI binary not found on this workstation")
		}
		kind = adapter.AgentCodexCLI
		cmdArgs = []string{bin, "resume", tid}
	}

	ptyAd := adapter.NewGenericPTYAdapter(adapter.GenericPTYConfig{
		AgentKind:   kind,
		WorkingDir:  dir,
		Command:     cmdArgs,
		InitialCols: 80,
		InitialRows: 36,
		Model:       strings.TrimSpace(model),
	}, s.broker)
	if err := s.RegisterAdapter(ptyAd); err != nil {
		return protocol.SessionSummary{}, err
	}
	return ptyAd.Summary(), nil
}

func (s *BridgeServer) sendSessionListTo(cc *bridgeClient) {
	frame, err := protocol.NewNotificationFrame("session.list_updated", map[string]any{
		"host_id":                s.opts.HostID,
		"host_name":              s.opts.HostName,
		"sessions":               s.listSessionSummaries(),
		"available_agents":       s.availableAgentKinds(),
		"harnesses":              config.DetectInstalledAgents(),
		"claude_hooks_installed": s.isClaudeHooksInstalled(),
		"codex_threads":          listCodexDesktopThreads(260),
		"recent_projects":        s.discoverWorkspaceProjects(),
		"telemetry":              s.hostTelemetryWithSleep(),
	})
	if err != nil {
		return
	}
	_ = cc.sendPlainFrame(frame)
}

func (s *BridgeServer) sendPendingApprovalsTo(cc *bridgeClient) {
	for _, req := range s.broker.PendingForSession("") {
		frame, err := protocol.NewNotificationFrame("approval.requested", req)
		if err != nil {
			continue
		}
		_ = cc.sendPlainFrame(frame)
	}
}

func (s *BridgeServer) broadcastSessionList() {
	// Deliberately omit `codex_threads` on incremental session-status broadcasts so
	// frequent status updates never overwrite the full 260-thread local catalog on iOS.
	frame, err := protocol.NewNotificationFrame("session.list_updated", map[string]any{
		"host_id":                s.opts.HostID,
		"host_name":              s.opts.HostName,
		"sessions":               s.listSessionSummaries(),
		"available_agents":       s.availableAgentKinds(),
		"harnesses":              config.DetectInstalledAgents(),
		"claude_hooks_installed": s.isClaudeHooksInstalled(),
		"recent_projects":        s.discoverWorkspaceProjects(),
	})
	if err != nil {
		return
	}
	s.broadcastToAllAuthorized(frame)
}

func (s *BridgeServer) broadcastToSubscribers(sessionID string, inner []byte) {
	s.mu.Lock()
	var targets []*bridgeClient
	for c := range s.clients {
		if c.authorized && c.subscribed[sessionID] {
			targets = append(targets, c)
		}
	}
	s.mu.Unlock()
	for _, c := range targets {
		_ = c.sendPlainFrame(inner)
	}
}

func (s *BridgeServer) broadcastToAllAuthorized(inner []byte) {
	s.mu.Lock()
	var targets []*bridgeClient
	for c := range s.clients {
		if c.authorized {
			targets = append(targets, c)
		}
	}
	s.mu.Unlock()
	for _, c := range targets {
		_ = c.sendPlainFrame(inner)
	}
}
