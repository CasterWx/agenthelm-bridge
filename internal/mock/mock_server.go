package mock

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	ahcrypto "github.com/agenthelm/bridge/internal/crypto"
	"github.com/agenthelm/bridge/internal/discovery"
	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
	"github.com/agenthelm/bridge/internal/server"
	"github.com/agenthelm/bridge/internal/store"
)

// ReplayEntry mirrors a single line in protocol/fixtures/demo_session_replay.jsonl.
type ReplayEntry struct {
	DelayMs   int             `json:"delay_ms"`
	Type      string          `json:"type"`
	SessionID string          `json:"session_id,omitempty"`
	Seq       uint64          `json:"seq,omitempty"`
	ANSI      string          `json:"ansi,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// Options configures the mock Bridge server.
type Options struct {
	Addr        string
	HostID      string
	HostName    string
	FixturePath string
	Fast        bool // If true, skips fixture delays for automated tests
	EnableMDNS  bool
	StaticKey   *ahcrypto.StaticKeyPair
	TokenTTL    time.Duration
}

// ReadyInfo contains runtime connection details for CLI output or automated tests.
type ReadyInfo struct {
	HostID       string   `json:"host_id"`
	HostName     string   `json:"host_name"`
	ListenAddr   string   `json:"listen_addr"`
	WSURL        string   `json:"ws_url"`
	PublicKeyB64 string   `json:"public_key_b64"`
	PairingToken string   `json:"pairing_token"`
	PairingURI   string   `json:"pairing_uri"`
	Endpoints    []string `json:"endpoints"`
}

type pendingApprovalState struct {
	Params protocol.ApprovalRequestedParams
	Ch     chan protocol.ApprovalResolveParams
}

// Server is a full-fidelity mock AgentHelm Bridge speaking Noise_XX over WebSocket.
type Server struct {
	opts       Options
	staticKey  *ahcrypto.StaticKeyPair
	gate       *ahcrypto.PairingGate
	token      string
	entries    []ReplayEntry
	listener   net.Listener
	httpServer *http.Server
	mdns       *discovery.MDNSAdvertiser

	mu            sync.Mutex
	sessions      []protocol.SessionSummary
	rings         map[string]*store.SessionRingBuffer
	approvals     map[string]*pendingApprovalState
	lastPTYResize map[string][2]uint16
	lastPTYInput  map[string][]byte
	clients       map[*clientConn]struct{}
	replayStarted bool
	replayCtx     context.Context
	replayCancel  context.CancelFunc
}

type clientConn struct {
	ws            *server.WSConn
	tr            *ahcrypto.NoiseTransport
	authorized    bool
	writeMu       sync.Mutex
	includeRawPTY map[string]bool
	subscribed    map[string]bool
}

func (c *clientConn) sendPlainFrame(inner []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	ct, err := c.tr.EncryptFrame(inner)
	if err != nil {
		return err
	}
	return c.ws.WriteBinary(ct)
}

// NewServer initializes a mock Bridge server.
func NewServer(opts Options) (*Server, error) {
	if opts.Addr == "" {
		opts.Addr = "127.0.0.1:0"
	}
	if opts.HostID == "" {
		opts.HostID = "11111111-2222-4333-8444-555555555555"
	}
	if opts.HostName == "" {
		opts.HostName = "Mac Studio (Mock)"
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

	entries, err := loadFixture(opts.FixturePath)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		opts:          opts,
		staticKey:     kp,
		gate:          ahcrypto.NewPairingGate(tok, opts.TokenTTL),
		token:         tok,
		entries:       entries,
		rings:         make(map[string]*store.SessionRingBuffer),
		approvals:     make(map[string]*pendingApprovalState),
		lastPTYResize: make(map[string][2]uint16),
		lastPTYInput:  make(map[string][]byte),
		clients:       make(map[*clientConn]struct{}),
		replayCtx:     ctx,
		replayCancel:  cancel,
	}
	s.extractInitialSessions()
	return s, nil
}

func loadFixture(path string) ([]ReplayEntry, error) {
	if path == "" {
		return defaultInlineFixture(), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []ReplayEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e ReplayEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("mock fixture parse error: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, sc.Err()
}

func defaultInlineFixture() []ReplayEntry {
	return []ReplayEntry{
		{
			DelayMs: 0,
			Type:    "session.list_updated",
			Payload: json.RawMessage(`{"jsonrpc":"2.0","method":"session.list_updated","params":{"host_id":"11111111-2222-4333-8444-555555555555","host_name":"Mac Studio (Mock)","sessions":[{"session_id":"550e8400-e29b-41d4-a716-446655440000","repo_name":"api-server","working_dir":"/Users/dev/projects/api-server","git_branch":"feat/jwt-v2","agent_kind":"claude_code","status":"running","latest_seq":0,"total_additions":0,"total_deletions":0,"modified_file_count":0,"latest_summary":"Ready","updated_at_ms":1795867200000}]}}`),
		},
	}
}

func (s *Server) extractInitialSessions() {
	for _, e := range s.entries {
		if e.Type == "session.list_updated" && len(e.Payload) > 0 {
			var msg struct {
				Params struct {
					Sessions []protocol.SessionSummary `json:"sessions"`
				} `json:"params"`
			}
			if err := json.Unmarshal(e.Payload, &msg); err == nil {
				s.sessions = msg.Params.Sessions
				for _, sess := range s.sessions {
					s.rings[sess.SessionID] = store.NewSessionRingBuffer(store.DefaultMaxEvents, store.DefaultMaxPTYBytes)
				}
				return
			}
		}
	}
}

// Start binds the TCP listener, optionally starts Bonjour mDNS, and serves WebSocket requests.
func (s *Server) Start() (ReadyInfo, error) {
	ln, err := net.Listen("tcp", s.opts.Addr)
	if err != nil {
		return ReadyInfo{}, err
	}
	s.listener = ln
	tcpAddr := ln.Addr().(*net.TCPAddr)

	var eps []string
	if strings.HasPrefix(s.opts.Addr, "127.0.0.1") || strings.HasPrefix(s.opts.Addr, "localhost") {
		eps = []string{fmt.Sprintf("127.0.0.1:%d", tcpAddr.Port)}
	} else {
		eps = discovery.DetectEndpoints(tcpAddr.Port).All()
	}

	if s.opts.EnableMDNS {
		adv, err := discovery.StartBonjour(s.replayCtx, s.opts.HostName, s.opts.HostID, tcpAddr.Port)
		if err == nil {
			s.mdns = adv
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", s.handleWS)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"mode":"mock","protocol":"Noise_XX_25519_ChaChaPoly_SHA256"}`))
	})

	s.httpServer = &http.Server{Handler: mux}
	go func() {
		_ = s.httpServer.Serve(ln)
	}()

	uri := ahcrypto.BuildPairingURI(ahcrypto.PairingPayload{
		Version:      1,
		HostID:       s.opts.HostID,
		HostName:     s.opts.HostName,
		PublicKey:    s.staticKey.Public,
		OneTimeToken: s.token,
		Endpoints:    eps,
	})

	return ReadyInfo{
		HostID:       s.opts.HostID,
		HostName:     s.opts.HostName,
		ListenAddr:   ln.Addr().String(),
		WSURL:        fmt.Sprintf("ws://%s/ws", ln.Addr().String()),
		PublicKeyB64: base64.RawURLEncoding.EncodeToString(s.staticKey.Public[:]),
		PairingToken: s.token,
		PairingURI:   uri,
		Endpoints:    eps,
	}, nil
}

// Close shuts down the HTTP server, replay loop, and Bonjour advertiser.
func (s *Server) Close() error {
	s.replayCancel()
	if s.mdns != nil {
		s.mdns.Close()
	}
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return s.httpServer.Shutdown(ctx)
	}
	return nil
}

// LastPTYResize returns the latest cols/rows received for sessionID (used in tests).
func (s *Server) LastPTYResize(sessionID string) (uint16, uint16, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.lastPTYResize[sessionID]
	return v[0], v[1], ok
}

// LastPTYInput returns the latest raw PTY input bytes received for sessionID (used in tests).
func (s *Server) LastPTYInput(sessionID string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.lastPTYInput[sessionID]...)
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	ws, err := server.UpgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer ws.Close()

	// Step 1-3: Perform Noise_XX_25519_ChaChaPoly_SHA256 handshake as Responder.
	hs, err := ahcrypto.NewNoiseHandshake(ahcrypto.NoiseConfig{
		Initiator: false,
		StaticKey: s.staticKey,
	})
	if err != nil {
		return
	}

	// Read Msg 1: -> e
	m1, err := ws.ReadBinary()
	if err != nil {
		return
	}
	if _, _, err := hs.ReadMessage(m1); err != nil {
		return
	}

	// Write Msg 2: <- e, ee, s, es
	m2, _, err := hs.WriteMessage(nil)
	if err != nil {
		return
	}
	if err := ws.WriteBinary(m2); err != nil {
		return
	}

	// Read Msg 3: -> s, se
	m3, err := ws.ReadBinary()
	if err != nil {
		return
	}
	_, tr, err := hs.ReadMessage(m3)
	if err != nil {
		return
	}

	cc := &clientConn{
		ws:            ws,
		tr:            tr,
		authorized:    s.gate.IsAuthorized(tr.RemoteStaticPublicKey()),
		includeRawPTY: make(map[string]bool),
		subscribed:    make(map[string]bool),
	}

	s.mu.Lock()
	s.clients[cc] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, cc)
		s.mu.Unlock()
	}()

	// Transport frame loop
	for {
		ct, err := ws.ReadBinary()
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

func (s *Server) handleFrame(cc *clientConn, f *protocol.Frame) {
	switch f.Type {
	case protocol.FrameControlJSONRPC:
		var msg protocol.JSONRPCMessage
		if err := json.Unmarshal(f.JSONPayload, &msg); err != nil {
			return
		}
		s.handleRPC(cc, &msg)

	case protocol.FramePTYInputRaw:
		if !cc.authorized {
			return
		}
		sid := protocol.FormatUUID(f.SessionID)
		s.mu.Lock()
		s.lastPTYInput[sid] = append([]byte(nil), f.PTYData...)
		ring := s.getOrCreateRingLocked(sid)
		seq := ring.LatestSeq() + 1
		echo := append([]byte("[mock-pty-echo] "), f.PTYData...)
		ring.AppendPTY(seq, echo)
		s.mu.Unlock()
		if cc.includeRawPTY[sid] {
			_ = cc.sendPlainFrame(protocol.EncodePTYOutput(f.SessionID, seq, echo))
		}

	case protocol.FramePTYResize:
		if !cc.authorized {
			return
		}
		sid := protocol.FormatUUID(f.SessionID)
		s.mu.Lock()
		s.lastPTYResize[sid] = [2]uint16{f.Cols, f.Rows}
		s.mu.Unlock()
	}
}

func (s *Server) handleRPC(cc *clientConn, msg *protocol.JSONRPCMessage) {
	// Only pair.claim and system.ping are permitted before client static key authorization.
	if msg.Method == "system.ping" {
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"pong":        true,
			"server_ts_ms": time.Now().UnixMilli(),
		})
		_ = cc.sendPlainFrame(resp)
		return
	}

	if msg.Method == "pair.claim" {
		var p protocol.PairClaimParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			errFrame, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid pair.claim params")
			_ = cc.sendPlainFrame(errFrame)
			return
		}
		if err := s.gate.Claim(p.PairingToken, cc.tr.RemoteStaticPublicKey(), p.DeviceName, p.Platform); err != nil {
			errFrame, _ := protocol.NewErrorFrame(msg.ID, 4001, err.Error())
			_ = cc.sendPlainFrame(errFrame)
			return
		}
		cc.authorized = true
		sas := ahcrypto.ComputeSASFingerprint(cc.tr.HandshakeHash())
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"paired":          true,
			"host_id":         s.opts.HostID,
			"host_name":       s.opts.HostName,
			"sas_fingerprint": sas,
		})
		_ = cc.sendPlainFrame(resp)
		return
	}

	if !cc.authorized {
		errFrame, _ := protocol.NewErrorFrame(msg.ID, 4003, "unauthorized client public key; complete pair.claim first")
		_ = cc.sendPlainFrame(errFrame)
		return
	}

	switch msg.Method {
	case "session.list":
		s.mu.Lock()
		sessionsCopy := append([]protocol.SessionSummary(nil), s.sessions...)
		s.mu.Unlock()
		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"host_id":   s.opts.HostID,
			"host_name": s.opts.HostName,
			"sessions":  sessionsCopy,
		})
		_ = cc.sendPlainFrame(resp)

	case "session.subscribe":
		var p protocol.SessionSubscribeParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			errFrame, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid session.subscribe params")
			_ = cc.sendPlainFrame(errFrame)
			return
		}
		s.mu.Lock()
		cc.subscribed[p.SessionID] = true
		cc.includeRawPTY[p.SessionID] = p.IncludeRawPTY
		ring := s.getOrCreateRingLocked(p.SessionID)
		replay := ring.ReplayFrom(p.LastSeenSeq, p.IncludeRawPTY)
		shouldStart := !s.replayStarted
		if shouldStart {
			s.replayStarted = true
		}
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
				"session_id":            p.SessionID,
				"earliest_available_seq": replay.EarliestAvailable,
				"latest_seq":            replay.LatestSeq,
				"reason":                "cursor_evicted_from_ring",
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

		if shouldStart {
			go s.runFixtureReplay()
		}

	case "approval.resolve":
		var p protocol.ApprovalResolveParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			errFrame, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid approval.resolve params")
			_ = cc.sendPlainFrame(errFrame)
			return
		}
		s.mu.Lock()
		pending, ok := s.approvals[p.ApprovalID]
		s.mu.Unlock()
		if !ok {
			errFrame, _ := protocol.NewErrorFrame(msg.ID, 4004, "approval not found or already resolved")
			_ = cc.sendPlainFrame(errFrame)
			return
		}

		// Server-side independent risk verification: Destructive commands REQUIRE biometric_verified == true.
		assessment := parser.ClassifyCommand(pending.Params.ToolName, pending.Params.CommandPreview)
		isDestructive := pending.Params.RiskLevel == string(parser.RiskDestructive) || assessment.Level == parser.RiskDestructive
		if isDestructive && (p.Decision == "allow" || p.Decision == "allow_session") && !p.BiometricVerified {
			errFrame, _ := protocol.NewErrorFrame(msg.ID, 4030, "destructive command requires biometric_verified=true (Face ID / Touch ID)")
			_ = cc.sendPlainFrame(errFrame)
			return
		}

		s.mu.Lock()
		delete(s.approvals, p.ApprovalID)
		s.mu.Unlock()

		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"resolved":    true,
			"approval_id": p.ApprovalID,
			"decision":    p.Decision,
		})
		_ = cc.sendPlainFrame(resp)

		syncNotif, _ := protocol.NewNotificationFrame("approval.resolved_sync", protocol.ApprovalResolvedSyncParams{
			ApprovalID: p.ApprovalID,
			SessionID:  pending.Params.SessionID,
			Decision:   p.Decision,
			ResolvedBy: "ios_client",
		})
		s.broadcastControl(pending.Params.SessionID, syncNotif, 0)

		// Unblock fixture replay strictly after sending resolved_sync so causal order is preserved.
		select {
		case pending.Ch <- p:
		default:
		}

	case "prompt.send":
		var p protocol.PromptSendParams
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			errFrame, _ := protocol.NewErrorFrame(msg.ID, -32602, "invalid prompt.send params")
			_ = cc.sendPlainFrame(errFrame)
			return
		}
		s.mu.Lock()
		ring := s.getOrCreateRingLocked(p.SessionID)
		userSeq := ring.LatestSeq() + 1
		userEv, _ := json.Marshal(protocol.JSONRPCMessage{
			JSONRPC: "2.0",
			Method:  "event.timeline",
			Params: mustMarshal(protocol.TimelineEventParams{
				SessionID:   p.SessionID,
				Seq:         userSeq,
				TimestampMs: time.Now().UnixMilli(),
				Kind:        "user_msg",
				Title:       "Dispatched (" + p.Source + ")",
				Summary:     p.Text,
			}),
		})
		ring.AppendEvent(userSeq, userEv)

		ackSeq := userSeq + 1
		ackEv, _ := json.Marshal(protocol.JSONRPCMessage{
			JSONRPC: "2.0",
			Method:  "event.timeline",
			Params: mustMarshal(protocol.TimelineEventParams{
				SessionID:   p.SessionID,
				Seq:         ackSeq,
				TimestampMs: time.Now().UnixMilli(),
				Kind:        "assistant_msg",
				Title:       "Agent Acknowledged",
				Summary:     "Queued task: " + p.Text,
			}),
		})
		ring.AppendEvent(ackSeq, ackEv)
		s.mu.Unlock()

		resp, _ := protocol.NewResponseFrame(msg.ID, map[string]any{
			"accepted": true,
			"seq":      userSeq,
		})
		_ = cc.sendPlainFrame(resp)
		s.broadcastRawJSON(p.SessionID, userEv)
		s.broadcastRawJSON(p.SessionID, ackEv)

	default:
		errFrame, _ := protocol.NewErrorFrame(msg.ID, -32601, "method not found: "+msg.Method)
		_ = cc.sendPlainFrame(errFrame)
	}
}

func (s *Server) runFixtureReplay() {
	for _, e := range s.entries {
		if !s.opts.Fast && e.DelayMs > 0 {
			select {
			case <-s.replayCtx.Done():
				return
			case <-time.After(time.Duration(e.DelayMs) * time.Millisecond):
			}
		}

		switch e.Type {
		case "session.list_updated":
			continue

		case "pty_raw":
			uid, err := protocol.ParseUUID(e.SessionID)
			if err != nil {
				continue
			}
			raw := []byte(e.ANSI)
			s.mu.Lock()
			ring := s.getOrCreateRingLocked(e.SessionID)
			ring.AppendPTY(e.Seq, raw)
			s.mu.Unlock()
			s.broadcastPTY(e.SessionID, uid, e.Seq, raw)

		case "event.timeline":
			var env struct {
				Params protocol.TimelineEventParams `json:"params"`
			}
			if err := json.Unmarshal(e.Payload, &env); err != nil {
				continue
			}
			s.mu.Lock()
			ring := s.getOrCreateRingLocked(env.Params.SessionID)
			ring.AppendEvent(env.Params.Seq, e.Payload)
			s.mu.Unlock()
			s.broadcastRawJSON(env.Params.SessionID, e.Payload)

		case "approval.requested":
			var env struct {
				Params protocol.ApprovalRequestedParams `json:"params"`
			}
			if err := json.Unmarshal(e.Payload, &env); err != nil {
				continue
			}
			ch := make(chan protocol.ApprovalResolveParams, 1)
			s.mu.Lock()
			ring := s.getOrCreateRingLocked(env.Params.SessionID)
			ring.AppendEvent(env.Params.Seq, e.Payload)
			s.approvals[env.Params.ApprovalID] = &pendingApprovalState{
				Params: env.Params,
				Ch:     ch,
			}
			s.mu.Unlock()
			s.broadcastRawJSON(env.Params.SessionID, e.Payload)

			// Wait for client approval (or cancellation) before advancing fixture!
			select {
			case <-s.replayCtx.Done():
				return
			case <-ch:
			}
		}
	}
}

func (s *Server) getOrCreateRingLocked(sessionID string) *store.SessionRingBuffer {
	ring, ok := s.rings[sessionID]
	if !ok {
		ring = store.NewSessionRingBuffer(store.DefaultMaxEvents, store.DefaultMaxPTYBytes)
		s.rings[sessionID] = ring
	}
	return ring
}

func (s *Server) broadcastRawJSON(sessionID string, jsonPayload []byte) {
	inner := protocol.EncodeControlJSON(jsonPayload)
	s.mu.Lock()
	var targets []*clientConn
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

func (s *Server) broadcastControl(sessionID string, encodedFrame []byte, _ uint64) {
	s.mu.Lock()
	var targets []*clientConn
	for c := range s.clients {
		if c.authorized && (sessionID == "" || c.subscribed[sessionID]) {
			targets = append(targets, c)
		}
	}
	s.mu.Unlock()
	for _, c := range targets {
		_ = c.sendPlainFrame(encodedFrame)
	}
}

func (s *Server) broadcastPTY(sessionID string, uid [16]byte, seq uint64, raw []byte) {
	inner := protocol.EncodePTYOutput(uid, seq, raw)
	s.mu.Lock()
	var targets []*clientConn
	for c := range s.clients {
		if c.authorized && c.subscribed[sessionID] && c.includeRawPTY[sessionID] {
			targets = append(targets, c)
		}
	}
	s.mu.Unlock()
	for _, c := range targets {
		_ = c.sendPlainFrame(inner)
	}
}

func mustMarshal(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
