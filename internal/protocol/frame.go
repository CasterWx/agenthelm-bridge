package protocol

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Wire frame channel type bytes inside Noise-encrypted WebSocket binary frames.
const (
	FrameControlJSONRPC byte = 0x01
	FramePTYOutputRaw   byte = 0x02
	FramePTYInputRaw    byte = 0x03
	FramePTYResize      byte = 0x04
)

var (
	ErrEmptyFrame       = errors.New("protocol: empty frame")
	ErrUnknownFrameType = errors.New("protocol: unknown frame type")
	ErrInvalidFrameLen  = errors.New("protocol: invalid binary frame length")
	ErrInvalidUUID      = errors.New("protocol: invalid UUID string")
)

// Frame represents a decoded inner frame before Noise encryption / after Noise decryption.
type Frame struct {
	Type        byte
	JSONPayload []byte
	SessionID   [16]byte
	Seq         uint64
	PTYData     []byte
	Cols        uint16
	Rows        uint16
}

// EncodeControlJSON encodes a JSON-RPC payload with the 0x01 channel header.
func EncodeControlJSON(payload []byte) []byte {
	out := make([]byte, 1+len(payload))
	out[0] = FrameControlJSONRPC
	copy(out[1:], payload)
	return out
}

// EncodePTYOutput encodes [0x02][16B session_uuid][8B uint64_be seq][raw_ansi_bytes...].
func EncodePTYOutput(sessionID [16]byte, seq uint64, raw []byte) []byte {
	out := make([]byte, 1+16+8+len(raw))
	out[0] = FramePTYOutputRaw
	copy(out[1:17], sessionID[:])
	binary.BigEndian.PutUint64(out[17:25], seq)
	copy(out[25:], raw)
	return out
}

// EncodePTYInput encodes [0x03][16B session_uuid][raw_utf8_keystrokes...].
func EncodePTYInput(sessionID [16]byte, keystrokes []byte) []byte {
	out := make([]byte, 1+16+len(keystrokes))
	out[0] = FramePTYInputRaw
	copy(out[1:17], sessionID[:])
	copy(out[17:], keystrokes)
	return out
}

// EncodePTYResize encodes [0x04][16B session_uuid][2B uint16_be cols][2B uint16_be rows].
func EncodePTYResize(sessionID [16]byte, cols, rows uint16) []byte {
	out := make([]byte, 1+16+4)
	out[0] = FramePTYResize
	copy(out[1:17], sessionID[:])
	binary.BigEndian.PutUint16(out[17:19], cols)
	binary.BigEndian.PutUint16(out[19:21], rows)
	return out
}

// DecodeFrame parses a decrypted inner frame.
func DecodeFrame(raw []byte) (*Frame, error) {
	if len(raw) == 0 {
		return nil, ErrEmptyFrame
	}
	f := &Frame{Type: raw[0]}
	switch raw[0] {
	case FrameControlJSONRPC:
		f.JSONPayload = append([]byte(nil), raw[1:]...)
		return f, nil
	case FramePTYOutputRaw:
		if len(raw) < 1+16+8 {
			return nil, ErrInvalidFrameLen
		}
		copy(f.SessionID[:], raw[1:17])
		f.Seq = binary.BigEndian.Uint64(raw[17:25])
		f.PTYData = append([]byte(nil), raw[25:]...)
		return f, nil
	case FramePTYInputRaw:
		if len(raw) < 1+16 {
			return nil, ErrInvalidFrameLen
		}
		copy(f.SessionID[:], raw[1:17])
		f.PTYData = append([]byte(nil), raw[17:]...)
		return f, nil
	case FramePTYResize:
		if len(raw) != 1+16+4 {
			return nil, ErrInvalidFrameLen
		}
		copy(f.SessionID[:], raw[1:17])
		f.Cols = binary.BigEndian.Uint16(raw[17:19])
		f.Rows = binary.BigEndian.Uint16(raw[19:21])
		return f, nil
	default:
		return nil, fmt.Errorf("%w: 0x%02x", ErrUnknownFrameType, raw[0])
	}
}

// ParseUUID parses a canonical RFC 4122 UUID string into 16 big-endian bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, ErrInvalidUUID
	}
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 16 {
		return out, ErrInvalidUUID
	}
	copy(out[:], b)
	return out, nil
}

// FormatUUID formats 16 bytes into a canonical lowercase hyphenated UUID string.
func FormatUUID(u [16]byte) string {
	h := hex.EncodeToString(u[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// JSONRPCMessage covers requests, notifications, and responses on channel 0x01.
type JSONRPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      string          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

// JSONRPCError represents a standard JSON-RPC 2.0 error object.
type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// NewResponseFrame constructs a JSON-RPC 2.0 success response encoded on channel 0x01.
func NewResponseFrame(id string, result any) ([]byte, error) {
	resBytes, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	msg := JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Result:  resBytes,
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return EncodeControlJSON(b), nil
}

// NewErrorFrame constructs a JSON-RPC 2.0 error response encoded on channel 0x01.
func NewErrorFrame(id string, code int, message string) ([]byte, error) {
	msg := JSONRPCMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &JSONRPCError{Code: code, Message: message},
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return EncodeControlJSON(b), nil
}

// NewNotificationFrame constructs a JSON-RPC 2.0 notification encoded on channel 0x01.
func NewNotificationFrame(method string, params any) ([]byte, error) {
	pBytes, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	msg := JSONRPCMessage{
		JSONRPC: "2.0",
		Method:  method,
		Params:  pBytes,
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return EncodeControlJSON(b), nil
}

// Typed Command Params
type PairClaimParams struct {
	PairingToken string `json:"pairing_token"`
	DeviceName   string `json:"device_name"`
	Platform     string `json:"platform"`
}

type SessionSubscribeParams struct {
	SessionID     string `json:"session_id"`
	LastSeenSeq   uint64 `json:"last_seen_seq"`
	IncludeRawPTY bool   `json:"include_raw_pty"`
}

type PromptSendParams struct {
	SessionID string `json:"session_id"`
	Text      string `json:"text"`
	Source    string `json:"source"`
}

type ApprovalResolveParams struct {
	ApprovalID        string  `json:"approval_id"`
	Decision          string  `json:"decision"`
	FeedbackMessage   *string `json:"feedback_message,omitempty"`
	BiometricVerified bool    `json:"biometric_verified"`
	ResolvedAtMs      int64   `json:"resolved_at_ms"`
}

type PushRegisterTokensParams struct {
	APNSDeviceToken               *string `json:"apns_device_token,omitempty"`
	LiveActivityPushToStartToken  *string `json:"live_activity_push_to_start_token,omitempty"`
	APNSEnv                       string  `json:"apns_env"`
	Enabled                       bool    `json:"enabled"`
}

// Typed Event Params
type DiffLine struct {
	Op    string `json:"op"`
	OldLn *int   `json:"old_ln"`
	NewLn *int   `json:"new_ln"`
	Text  string `json:"text"`
}

type DiffHunk struct {
	Header   string     `json:"header"`
	OldStart int        `json:"old_start"`
	NewStart int        `json:"new_start"`
	Lines    []DiffLine `json:"lines"`
}

type DiffFile struct {
	FilePath  string     `json:"file_path"`
	Language  string     `json:"language"`
	Additions int        `json:"additions"`
	Deletions int        `json:"deletions"`
	Hunks     []DiffHunk `json:"hunks"`
}

type TimelineEventParams struct {
	SessionID       string    `json:"session_id"`
	Seq             uint64    `json:"seq"`
	TimestampMs     int64     `json:"timestamp_ms"`
	Kind            string    `json:"kind"`
	Title           string    `json:"title"`
	Summary         string    `json:"summary"`
	CollapsibleBody *string   `json:"collapsible_body,omitempty"`
	Truncated       bool      `json:"truncated,omitempty"`
	Diff            *DiffFile `json:"diff,omitempty"`
}

type ApprovalRequestedParams struct {
	ApprovalID         string   `json:"approval_id"`
	SessionID          string   `json:"session_id"`
	Seq                uint64   `json:"seq"`
	ToolName           string   `json:"tool_name"`
	CommandPreview     string   `json:"command_preview"`
	WorkingDir         string   `json:"working_dir"`
	RiskLevel          string   `json:"risk_level"`
	RiskReasons        []string `json:"risk_reasons"`
	ExpiresAtMs        int64    `json:"expires_at_ms"`
	RelatedDiffSummary *string  `json:"related_diff_summary,omitempty"`
}

type ApprovalResolvedSyncParams struct {
	ApprovalID string `json:"approval_id"`
	SessionID  string `json:"session_id,omitempty"`
	Decision   string `json:"decision"`
	ResolvedBy string `json:"resolved_by"`
}

type SessionSummary struct {
	SessionID         string   `json:"session_id"`
	RepoName          string   `json:"repo_name"`
	WorkingDir        string   `json:"working_dir"`
	GitBranch         *string  `json:"git_branch,omitempty"`
	AgentKind         string   `json:"agent_kind"`
	Status            string   `json:"status"`
	LatestSeq         uint64   `json:"latest_seq"`
	TotalAdditions    int      `json:"total_additions"`
	TotalDeletions    int      `json:"total_deletions"`
	ModifiedFileCount int      `json:"modified_file_count"`
	LatestSummary     string   `json:"latest_summary"`
	RepoSymbolHints   []string `json:"repo_symbol_hints,omitempty"`
	UpdatedAtMs       int64    `json:"updated_at_ms"`
	HasPTY            bool     `json:"has_pty,omitempty"`
	PTYCols           uint16   `json:"pty_cols,omitempty"`
	PTYRows           uint16   `json:"pty_rows,omitempty"`
	Model             string   `json:"model,omitempty"`
	PermissionMode    string   `json:"permission_mode,omitempty"`
	Effort            string   `json:"effort,omitempty"`
}
