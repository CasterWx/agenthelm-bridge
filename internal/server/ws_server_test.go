package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/agenthelm/bridge/internal/adapter"
	ahcrypto "github.com/agenthelm/bridge/internal/crypto"
	"github.com/agenthelm/bridge/internal/protocol"
)

func TestHookHTTPServerRejectsNonLoopback(t *testing.T) {
	if _, err := NewHookHTTPServer("0.0.0.0:7891"); err == nil {
		t.Fatal("expected NewHookHTTPServer to reject 0.0.0.0 non-loopback address")
	}
}

func TestBridgeServerMultiEngineEndToEnd(t *testing.T) {
	srv, err := NewBridgeServer(BridgeOptions{
		ListenAddr:   "127.0.0.1:0",
		HookAddr:     "127.0.0.1:0",
		HostName:     "Test Bridge",
		EnableMDNS:   false,
		PreventSleep: false,
	})
	if err != nil {
		t.Fatalf("NewBridgeServer: %v", err)
	}

	claude := adapter.NewClaudeCodeAdapter(adapter.ClaudeCodeConfig{
		WorkingDir:      "/tmp/api-server",
		ApprovalTimeout: 5 * time.Second,
	}, srv.Broker())
	deepseek := adapter.NewDeepSeekHarnessAdapter(adapter.DeepSeekHarnessConfig{
		WorkingDir:      "/tmp/ds-agent",
		ApprovalTimeout: 5 * time.Second,
	}, srv.Broker())
	codex := adapter.NewCodexCLIAdapter(adapter.CodexCLIConfig{
		WorkingDir:      "/tmp/codex-app",
		ApprovalTimeout: 5 * time.Second,
	}, srv.Broker())

	srv.HookServer().Register("/hooks/claude", claude.HandleHook)
	srv.HookServer().Register("/hooks/deepseek", deepseek.HandleHook)
	srv.HookServer().Register("/hooks/codex", codex.HandleHook)

	info, err := srv.Start()
	if err != nil {
		t.Fatalf("BridgeServer Start: %v", err)
	}
	defer srv.Close()

	_ = srv.RegisterAdapter(claude)
	_ = srv.RegisterAdapter(deepseek)
	_ = srv.RegisterAdapter(codex)

	// Connect Noise_XX client
	ws, err := DialWebSocket(info.WSURL)
	if err != nil {
		t.Fatalf("DialWebSocket: %v", err)
	}
	defer ws.Close()

	clientKP, _ := ahcrypto.GenerateKeyPair()
	hs, _ := ahcrypto.NewNoiseHandshake(ahcrypto.NoiseConfig{Initiator: true, StaticKey: clientKP})
	m1, _, _ := hs.WriteMessage(nil)
	_ = ws.WriteBinary(m1)
	m2, _ := ws.ReadBinary()
	_, _, _ = hs.ReadMessage(m2)
	m3, tr, _ := hs.WriteMessage(nil)
	_ = ws.WriteBinary(m3)

	sendRPC := func(id, method string, params any) {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		ct, _ := tr.EncryptFrame(protocol.EncodeControlJSON(b))
		_ = ws.WriteBinary(ct)
	}
	readFrame := func() *protocol.Frame {
		ct, err := ws.ReadBinary()
		if err != nil {
			t.Fatal(err)
		}
		pt, err := tr.DecryptFrame(ct)
		if err != nil {
			t.Fatal(err)
		}
		f, err := protocol.DecodeFrame(pt)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}

	// Pair claim
	sendRPC("1", "pair.claim", protocol.PairClaimParams{
		PairingToken: info.PairingToken,
		DeviceName:   "Bridge E2E Client",
		Platform:     "ios",
	})
	_ = readFrame()

	// List sessions -> verify all 3 engines (claude_code, deepseek_harness, codex_cli) are present
	sendRPC("2", "session.list", map[string]any{})
	listF := readFrame()
	if !strings.Contains(string(listF.JSONPayload), `"claude_code"`) ||
		!strings.Contains(string(listF.JSONPayload), `"deepseek_harness"`) ||
		!strings.Contains(string(listF.JSONPayload), `"codex_cli"`) {
		t.Fatalf("expected all 3 agent kinds in session.list, got: %s", listF.JSONPayload)
	}

	// Trigger a real loopback HTTP Hook on /hooks/deepseek and approve it over Noise_XX WebSocket!
	hookResultCh := make(chan string, 1)
	go func() {
		body := []byte(`{"event":"PermissionRequest","tool_name":"Bash","command":"sudo rm -rf /var/tmp/x"}`)
		resp, err := http.Post(info.HookBaseURL+"/hooks/deepseek", "application/json", bytes.NewReader(body))
		if err != nil {
			hookResultCh <- "ERR:" + err.Error()
			return
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		b, _ := json.Marshal(out)
		hookResultCh <- string(b)
	}()

	// Receive session.list_updated (waiting_approval) followed by approval.requested over Noise_XX
	var apprMsg struct {
		Method string                           `json:"method"`
		Params protocol.ApprovalRequestedParams `json:"params"`
	}
	for i := 0; i < 5; i++ {
		f := readFrame()
		_ = json.Unmarshal(f.JSONPayload, &apprMsg)
		if apprMsg.Method == "approval.requested" {
			break
		}
	}
	if apprMsg.Method != "approval.requested" || apprMsg.Params.RiskLevel != "destructive" {
		t.Fatalf("expected destructive approval.requested notification, got %+v", apprMsg)
	}

	// Resolve over Noise_XX with Face ID verified
	sendRPC("3", "approval.resolve", protocol.ApprovalResolveParams{
		ApprovalID:        apprMsg.Params.ApprovalID,
		Decision:          "allow",
		BiometricVerified: true,
		ResolvedAtMs:      time.Now().UnixMilli(),
	})

	select {
	case hookResp := <-hookResultCh:
		if !strings.Contains(hookResp, `"decision":"allow"`) {
			t.Fatalf("expected DeepSeek hook to receive allow, got: %s", hookResp)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for DeepSeek HTTP hook response")
	}
}
