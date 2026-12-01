package mock

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	ahcrypto "github.com/agenthelm/bridge/internal/crypto"
	"github.com/agenthelm/bridge/internal/protocol"
	"github.com/agenthelm/bridge/internal/server"
)

func TestMockServerEndToEndFlow(t *testing.T) {
	fixture := filepath.Join("..", "..", "..", "protocol", "fixtures", "demo_session_replay.jsonl")
	if _, err := os.Stat(fixture); err != nil {
		fixture = filepath.Join("..", "..", "protocol", "fixtures", "demo_session_replay.jsonl")
	}
	srv, err := NewServer(Options{
		Addr:        "127.0.0.1:0",
		FixturePath: fixture,
		Fast:        true,
		EnableMDNS:  false,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ready, err := srv.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	parsedURI, err := ahcrypto.ParsePairingURI(ready.PairingURI)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}

	// Connect client over RFC 6455 WebSocket + Noise_XX
	ws, err := server.DialWebSocket(ready.WSURL)
	if err != nil {
		t.Fatalf("DialWebSocket: %v", err)
	}
	defer ws.Close()

	clientKP, _ := ahcrypto.GenerateKeyPair()
	hs, _ := ahcrypto.NewNoiseHandshake(ahcrypto.NoiseConfig{Initiator: true, StaticKey: clientKP})

	m1, _, err := hs.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.WriteBinary(m1); err != nil {
		t.Fatal(err)
	}
	m2, err := ws.ReadBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := hs.ReadMessage(m2); err != nil {
		t.Fatal(err)
	}
	m3, tr, err := hs.WriteMessage(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.WriteBinary(m3); err != nil {
		t.Fatal(err)
	}

	// Verify host static public key matches QR pk (MITM protection)
	if tr.RemoteStaticPublicKey() != parsedURI.PublicKey {
		t.Fatalf("host static key mismatch against QR pk")
	}

	sendRPC := func(id, method string, params any) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  method,
			"params":  params,
		})
		ct, err := tr.EncryptFrame(protocol.EncodeControlJSON(b))
		if err != nil {
			t.Fatal(err)
		}
		if err := ws.WriteBinary(ct); err != nil {
			t.Fatal(err)
		}
	}

	readFrame := func() *protocol.Frame {
		t.Helper()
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

	// 1. Pair claim
	sendRPC("req-1", "pair.claim", protocol.PairClaimParams{
		PairingToken: parsedURI.OneTimeToken,
		DeviceName:   "Go Test Client",
		Platform:     "cli",
	})
	f := readFrame()
	var claimResp protocol.JSONRPCMessage
	_ = json.Unmarshal(f.JSONPayload, &claimResp)
	if claimResp.Error != nil {
		t.Fatalf("pair.claim failed: %+v", claimResp.Error)
	}

	// 2. Subscribe to api-server session with Raw PTY enabled
	sessionID := "550e8400-e29b-41d4-a716-446655440000"
	sendRPC("req-2", "session.subscribe", protocol.SessionSubscribeParams{
		SessionID:     sessionID,
		LastSeenSeq:   0,
		IncludeRawPTY: true,
	})

	// Expect events, PTY output, safe approval, and destructive approval
	sawDiff := false
	sawPTY := false
	sawTurnDone := false
	for !sawTurnDone {
		f := readFrame()
		if f.Type == protocol.FramePTYOutputRaw {
			sawPTY = true
			continue
		}
		var msg protocol.JSONRPCMessage
		_ = json.Unmarshal(f.JSONPayload, &msg)
		switch msg.Method {
		case "event.timeline":
			var p protocol.TimelineEventParams
			_ = json.Unmarshal(msg.Params, &p)
			if p.Kind == "file_edit" && p.Diff != nil && len(p.Diff.Hunks) == 2 {
				sawDiff = true
			}
			if p.Kind == "turn_done" {
				sawTurnDone = true
			}
		case "approval.requested":
			var p protocol.ApprovalRequestedParams
			_ = json.Unmarshal(msg.Params, &p)
			if p.RiskLevel == "destructive" {
				// First attempt WITHOUT biometric verification -> must be rejected (4030)!
				sendRPC("req-deny-bio", "approval.resolve", protocol.ApprovalResolveParams{
					ApprovalID:        p.ApprovalID,
					Decision:          "allow",
					BiometricVerified: false,
					ResolvedAtMs:      time.Now().UnixMilli(),
				})
				errF := readFrame()
				var errResp protocol.JSONRPCMessage
				_ = json.Unmarshal(errF.JSONPayload, &errResp)
				if errResp.Error == nil || errResp.Error.Code != 4030 {
					t.Fatalf("expected biometric error 4030, got %+v", errResp)
				}
				// Now approve WITH biometric_verified = true
				sendRPC("req-allow-bio", "approval.resolve", protocol.ApprovalResolveParams{
					ApprovalID:        p.ApprovalID,
					Decision:          "allow",
					BiometricVerified: true,
					ResolvedAtMs:      time.Now().UnixMilli(),
				})
			} else {
				sendRPC("req-allow-safe", "approval.resolve", protocol.ApprovalResolveParams{
					ApprovalID:        p.ApprovalID,
					Decision:          "allow",
					BiometricVerified: false,
					ResolvedAtMs:      time.Now().UnixMilli(),
				})
			}
		}
	}

	if !sawDiff || !sawPTY {
		t.Fatalf("missing expected stream items: sawDiff=%v sawPTY=%v", sawDiff, sawPTY)
	}

	// 3. Test PTY resize & raw input binary channels (0x04 & 0x03)
	uid, _ := protocol.ParseUUID(sessionID)
	ctResize, _ := tr.EncryptFrame(protocol.EncodePTYResize(uid, 120, 40))
	if err := ws.WriteBinary(ctResize); err != nil {
		t.Fatal(err)
	}
	ctIn, _ := tr.EncryptFrame(protocol.EncodePTYInput(uid, []byte("git status\n")))
	if err := ws.WriteBinary(ctIn); err != nil {
		t.Fatal(err)
	}
	echoF := readFrame()
	if echoF.Type != protocol.FramePTYOutputRaw || string(echoF.PTYData) != "[mock-pty-echo] git status\n" {
		t.Fatalf("unexpected PTY echo frame: %+v", echoF)
	}
	cols, rows, ok := srv.LastPTYResize(sessionID)
	if !ok || cols != 120 || rows != 40 {
		t.Fatalf("unexpected PTY resize recorded: %d x %d (ok=%v)", cols, rows, ok)
	}
}
