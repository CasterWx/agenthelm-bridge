package protocol

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	uid, err := ParseUUID("550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatal(err)
	}
	if FormatUUID(uid) != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("UUID format mismatch: %s", FormatUUID(uid))
	}

	// 0x01 CONTROL_JSON_RPC
	raw1 := EncodeControlJSON([]byte(`{"jsonrpc":"2.0","id":"1","method":"system.ping"}`))
	f1, err := DecodeFrame(raw1)
	if err != nil || f1.Type != FrameControlJSONRPC || string(f1.JSONPayload) != `{"jsonrpc":"2.0","id":"1","method":"system.ping"}` {
		t.Fatalf("0x01 decode mismatch: %+v err=%v", f1, err)
	}

	// 0x02 PTY_OUTPUT_RAW
	ansi := []byte("\x1b[32mPASS\x1b[0m\r\n")
	raw2 := EncodePTYOutput(uid, 42, ansi)
	f2, err := DecodeFrame(raw2)
	if err != nil || f2.Type != FramePTYOutputRaw || f2.SessionID != uid || f2.Seq != 42 || !bytes.Equal(f2.PTYData, ansi) {
		t.Fatalf("0x02 decode mismatch: %+v err=%v", f2, err)
	}

	// 0x03 PTY_INPUT_RAW
	raw3 := EncodePTYInput(uid, []byte("y\r"))
	f3, err := DecodeFrame(raw3)
	if err != nil || f3.Type != FramePTYInputRaw || f3.SessionID != uid || !bytes.Equal(f3.PTYData, []byte("y\r")) {
		t.Fatalf("0x03 decode mismatch: %+v err=%v", f3, err)
	}

	// 0x04 PTY_RESIZE
	raw4 := EncodePTYResize(uid, 132, 43)
	f4, err := DecodeFrame(raw4)
	if err != nil || f4.Type != FramePTYResize || f4.SessionID != uid || f4.Cols != 132 || f4.Rows != 43 {
		t.Fatalf("0x04 decode mismatch: %+v err=%v", f4, err)
	}
}
