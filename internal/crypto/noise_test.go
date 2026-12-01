package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

// TestRFC8439AEADVector verifies our pure-Go ChaCha20-Poly1305 implementation
// against the official RFC 8439 Section 2.8.2 test vector.
func TestRFC8439AEADVector(t *testing.T) {
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	expectedCT, _ := hex.DecodeString(
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
			"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
			"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
			"3ff4def08e4b7a9de576d26586cec64b6116",
	)
	expectedTag, _ := hex.DecodeString("1ae10b594f09e26a7e902ecbd0600691")

	aead, err := NewChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("NewChaCha20Poly1305: %v", err)
	}
	sealed := aead.Seal(nil, nonce, plaintext, aad)
	want := append(append([]byte(nil), expectedCT...), expectedTag...)
	if !bytes.Equal(sealed, want) {
		t.Fatalf("RFC 8439 Seal mismatch:\ngot:  %x\nwant: %x", sealed, want)
	}

	opened, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		t.Fatalf("RFC 8439 Open failed: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("RFC 8439 Open plaintext mismatch")
	}

	// Tamper 1 bit in tag -> must reject
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := aead.Open(nil, nonce, tampered, aad); err == nil {
		t.Fatalf("expected error on tampered tag")
	}
}

func TestNoiseXXHandshakeAndTransport(t *testing.T) {
	initStatic, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	respStatic, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	initiator, err := NewNoiseHandshake(NoiseConfig{Initiator: true, StaticKey: initStatic})
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewNoiseHandshake(NoiseConfig{Initiator: false, StaticKey: respStatic})
	if err != nil {
		t.Fatal(err)
	}

	// Msg 1: -> e
	m1, tr, err := initiator.WriteMessage([]byte("hello"))
	if err != nil || tr != nil {
		t.Fatalf("m1 write: err=%v tr=%v", err, tr)
	}
	p1, tr, err := responder.ReadMessage(m1)
	if err != nil || tr != nil || string(p1) != "hello" {
		t.Fatalf("m1 read: p1=%q err=%v", p1, err)
	}

	// Msg 2: <- e, ee, s, es
	m2, tr, err := responder.WriteMessage([]byte("world"))
	if err != nil || tr != nil {
		t.Fatalf("m2 write: err=%v", err)
	}
	p2, tr, err := initiator.ReadMessage(m2)
	if err != nil || tr != nil || string(p2) != "world" {
		t.Fatalf("m2 read: p2=%q err=%v", p2, err)
	}

	// Msg 3: -> s, se
	m3, initTr, err := initiator.WriteMessage([]byte("done"))
	if err != nil || initTr == nil {
		t.Fatalf("m3 write: err=%v tr=%v", err, initTr)
	}
	p3, respTr, err := responder.ReadMessage(m3)
	if err != nil || respTr == nil || string(p3) != "done" {
		t.Fatalf("m3 read: p3=%q err=%v", p3, err)
	}

	// Verify channel bindings & mutual static key authentication
	if initTr.HandshakeHash() != respTr.HandshakeHash() {
		t.Fatalf("handshake hashes diverge")
	}
	if initTr.RemoteStaticPublicKey() != respStatic.Public {
		t.Fatalf("initiator remote static key mismatch")
	}
	if respTr.RemoteStaticPublicKey() != initStatic.Public {
		t.Fatalf("responder remote static key mismatch")
	}

	// Bidirectional encrypted transport frames
	for i := 0; i < 10; i++ {
		msg := []byte("frame-from-ios")
		ct, err := initTr.EncryptFrame(msg)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := respTr.DecryptFrame(ct)
		if err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("I->R decrypt failed at %d: %v", i, err)
		}

		reply := []byte("frame-from-bridge")
		ct2, err := respTr.EncryptFrame(reply)
		if err != nil {
			t.Fatal(err)
		}
		pt2, err := initTr.DecryptFrame(ct2)
		if err != nil || !bytes.Equal(pt2, reply) {
			t.Fatalf("R->I decrypt failed at %d: %v", i, err)
		}
	}
}

func TestPairingAndPushCipher(t *testing.T) {
	hostKP, _ := GenerateKeyPair()
	clientKP, _ := GenerateKeyPair()
	tok, _ := GenerateOneTimeToken()

	uri := BuildPairingURI(PairingPayload{
		HostID:       "11111111-2222-4333-8444-555555555555",
		HostName:     "Mac Studio",
		PublicKey:    hostKP.Public,
		OneTimeToken: tok,
		Endpoints:    []string{"192.168.1.42:7890", "100.91.42.10:7890"},
	})
	parsed, err := ParsePairingURI(uri)
	if err != nil {
		t.Fatalf("ParsePairingURI: %v", err)
	}
	if parsed.PublicKey != hostKP.Public || parsed.OneTimeToken != tok || len(parsed.Endpoints) != 2 {
		t.Fatalf("parsed mismatch: %+v", parsed)
	}

	gate := NewPairingGate(tok, time.Minute)
	if err := gate.Claim(tok, clientKP.Public, "iPhone 16 Pro", "ios"); err != nil {
		t.Fatalf("first claim failed: %v", err)
	}
	if !gate.IsAuthorized(clientKP.Public) {
		t.Fatalf("expected client to be authorized")
	}
	// Second claim with same single-use token must fail
	if err := gate.Claim(tok, clientKP.Public, "iPhone 16 Pro", "ios"); err == nil {
		t.Fatalf("expected single-use token replay to fail")
	}

	// Push cipher HKDF + combined seal/open
	var h [HashLen]byte
	for i := range h {
		h[i] = byte(i + 1)
	}
	sas := ComputeSASFingerprint(h)
	if sas == "" {
		t.Fatalf("empty SAS")
	}
	pushKey := DerivePushEncKey(h)
	ct, err := SealPushPayload(pushKey, []byte(`{"approval_id":"appr-high-002","risk":"destructive"}`))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := OpenPushPayload(pushKey, ct)
	if err != nil || string(pt) != `{"approval_id":"appr-high-002","risk":"destructive"}` {
		t.Fatalf("push open mismatch: %q err=%v", pt, err)
	}
}
