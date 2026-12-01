package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
)

const (
	pushHKDFSalt = "agenthelm-push-v1"
	pushHKDFInfo = "push_enc_key"
)

// DerivePushEncKey derives the 32-byte push_enc_key from the 32-byte Noise handshake hash h
// using RFC 5869 HKDF-SHA256(ikm=h, salt="agenthelm-push-v1", info="push_enc_key").
// Matches Apple CryptoKit HKDF<SHA256>.deriveKey identically.
func DerivePushEncKey(handshakeHash [HashLen]byte) [32]byte {
	// Extract: PRK = HMAC-SHA256(salt, IKM)
	prk := hmacSHA256([]byte(pushHKDFSalt), handshakeHash[:])

	// Expand (single 32-byte block T(1)): HMAC-SHA256(PRK, info || 0x01)
	infoBytes := []byte(pushHKDFInfo)
	buf := make([]byte, len(infoBytes)+1)
	copy(buf, infoBytes)
	buf[len(infoBytes)] = 0x01
	okm := hmacSHA256(prk, buf)

	var key [32]byte
	copy(key[:], okm)
	return key
}

// SealPushPayload encrypts a small wake JSON payload (< 600 bytes) into a base64 string
// using Apple CryptoKit ChaChaPoly.SealedBox.combined format: [12B nonce][ciphertext][16B tag].
func SealPushPayload(pushEncKey [32]byte, plaintext []byte) (string, error) {
	var nonce [ChaCha20Poly1305NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return SealPushPayloadWithNonce(pushEncKey, nonce[:], plaintext)
}

// SealPushPayloadWithNonce encrypts with an explicit 12-byte nonce (deterministic testing).
func SealPushPayloadWithNonce(pushEncKey [32]byte, nonce, plaintext []byte) (string, error) {
	if len(nonce) != ChaCha20Poly1305NonceSize {
		return "", errors.New("push_cipher: nonce must be 12 bytes")
	}
	aead, err := NewChaCha20Poly1305(pushEncKey[:])
	if err != nil {
		return "", err
	}
	combined := make([]byte, 0, ChaCha20Poly1305NonceSize+len(plaintext)+ChaCha20Poly1305Overhead)
	combined = append(combined, nonce...)
	combined = aead.Seal(combined, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(combined), nil
}

// OpenPushPayload decrypts a base64 combined ChaChaPoly box produced by SealPushPayload or iOS CryptoKit.
func OpenPushPayload(pushEncKey [32]byte, encoded string) ([]byte, error) {
	combined, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(combined) < ChaCha20Poly1305NonceSize+ChaCha20Poly1305Overhead {
		return nil, errors.New("push_cipher: ciphertext too short")
	}
	aead, err := NewChaCha20Poly1305(pushEncKey[:])
	if err != nil {
		return nil, err
	}
	nonce := combined[:ChaCha20Poly1305NonceSize]
	ct := combined[ChaCha20Poly1305NonceSize:]
	return aead.Open(nil, nonce, ct, nil)
}
