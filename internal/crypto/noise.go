package crypto

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

const (
	// NoiseProtocolName is the exact Noise Protocol Framework Rev 34 suite name.
	NoiseProtocolName = "Noise_XX_25519_ChaChaPoly_SHA256"
	// DHKeyLen is the Curve25519 key length in bytes.
	DHKeyLen = 32
	// HashLen is the SHA-256 digest length in bytes.
	HashLen = 32
)

var (
	ErrHandshakeComplete   = errors.New("noise: handshake already complete")
	ErrHandshakeIncomplete = errors.New("noise: handshake not complete")
	ErrUnexpectedTurn      = errors.New("noise: unexpected handshake read/write turn")
	ErrShortMessage        = errors.New("noise: handshake message too short")
	ErrNonceExhausted      = errors.New("noise: cipher nonce exhausted")
)

// StaticKeyPair holds a Curve25519 keypair.
type StaticKeyPair struct {
	Private *ecdh.PrivateKey
	Public  [DHKeyLen]byte
}

// GenerateKeyPair creates a fresh Curve25519 keypair using crypto/rand.
func GenerateKeyPair() (*StaticKeyPair, error) {
	return GenerateKeyPairFromReader(rand.Reader)
}

// GenerateKeyPairFromReader generates a Curve25519 keypair from r (useful for deterministic test vectors).
func GenerateKeyPairFromReader(r io.Reader) (*StaticKeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return nil, err
	}
	return keyPairFromPrivate(priv), nil
}

// KeyPairFromPrivateBytes restores a Curve25519 keypair from 32 raw private bytes.
func KeyPairFromPrivateBytes(raw []byte) (*StaticKeyPair, error) {
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	return keyPairFromPrivate(priv), nil
}

func keyPairFromPrivate(priv *ecdh.PrivateKey) *StaticKeyPair {
	kp := &StaticKeyPair{Private: priv}
	copy(kp.Public[:], priv.PublicKey().Bytes())
	return kp
}

// CipherState implements a Noise transport CipherState (ChaChaPoly + 64-bit nonce counter).
type CipherState struct {
	mu     sync.Mutex
	key    [32]byte
	hasKey bool
	nonce  uint64
	aead   cipher.AEAD
}

func (c *CipherState) initializeKey(key []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(key) == 0 {
		c.hasKey = false
		c.aead = nil
		c.nonce = 0
		return nil
	}
	aead, err := NewChaCha20Poly1305(key)
	if err != nil {
		return err
	}
	copy(c.key[:], key)
	c.aead = aead
	c.nonce = 0
	c.hasKey = true
	return nil
}

func makeNoiseNonce(n uint64) [12]byte {
	var nonce [12]byte
	// Noise spec Section 11: 4 zero bytes followed by 64-bit little-endian counter.
	binary.LittleEndian.PutUint64(nonce[4:], n)
	return nonce
}

// Encrypt encrypts plaintext with associated data ad and increments nonce.
func (c *CipherState) Encrypt(ad, plaintext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasKey {
		out := make([]byte, len(plaintext))
		copy(out, plaintext)
		return out, nil
	}
	if c.nonce == math.MaxUint64 {
		return nil, ErrNonceExhausted
	}
	nonce := makeNoiseNonce(c.nonce)
	out := c.aead.Seal(nil, nonce[:], plaintext, ad)
	c.nonce++
	return out, nil
}

// Decrypt decrypts ciphertext with associated data ad and increments nonce on success.
func (c *CipherState) Decrypt(ad, ciphertext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasKey {
		out := make([]byte, len(ciphertext))
		copy(out, ciphertext)
		return out, nil
	}
	if c.nonce == math.MaxUint64 {
		return nil, ErrNonceExhausted
	}
	nonce := makeNoiseNonce(c.nonce)
	out, err := c.aead.Open(nil, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, err
	}
	c.nonce++
	return out, nil
}

// symmetricState manages Noise SymmetricState (ck, h, CipherState).
type symmetricState struct {
	cs CipherState
	ck [HashLen]byte
	h  [HashLen]byte
}

func newSymmetricState(protocolName string) *symmetricState {
	ss := &symmetricState{}
	nameBytes := []byte(protocolName)
	if len(nameBytes) <= HashLen {
		copy(ss.h[:], nameBytes)
	} else {
		ss.h = sha256.Sum256(nameBytes)
	}
	ss.ck = ss.h
	return ss
}

func (ss *symmetricState) mixHash(data []byte) {
	h := sha256.New()
	h.Write(ss.h[:])
	h.Write(data)
	copy(ss.h[:], h.Sum(nil))
}

func (ss *symmetricState) mixKey(ikm []byte) error {
	o1, o2 := noiseHKDF2(ss.ck[:], ikm)
	copy(ss.ck[:], o1)
	return ss.cs.initializeKey(o2)
}

func (ss *symmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	ct, err := ss.cs.Encrypt(ss.h[:], plaintext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ct)
	return ct, nil
}

func (ss *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	pt, err := ss.cs.Decrypt(ss.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ciphertext)
	return pt, nil
}

func (ss *symmetricState) split() (c1, c2 *CipherState, err error) {
	k1, k2 := noiseHKDF2(ss.ck[:], nil)
	c1 = &CipherState{}
	c2 = &CipherState{}
	if err := c1.initializeKey(k1); err != nil {
		return nil, nil, err
	}
	if err := c2.initializeKey(k2); err != nil {
		return nil, nil, err
	}
	return c1, c2, nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func noiseHKDF2(chainingKey, ikm []byte) ([]byte, []byte) {
	tempKey := hmacSHA256(chainingKey, ikm)
	out1 := hmacSHA256(tempKey, []byte{0x01})
	buf := make([]byte, len(out1)+1)
	copy(buf, out1)
	buf[len(out1)] = 0x02
	out2 := hmacSHA256(tempKey, buf)
	return out1, out2
}

// NoiseConfig configures a Noise_XX_25519_ChaChaPoly_SHA256 handshake.
type NoiseConfig struct {
	Initiator   bool
	StaticKey   *StaticKeyPair
	Prologue    []byte
	Ephemeral   *StaticKeyPair // Optional fixed ephemeral for deterministic testing
	RandReader  io.Reader      // Optional RNG override
}

// NoiseTransport holds the established directional CipherStates after Noise_XX completes.
type NoiseTransport struct {
	sendCS          *CipherState
	recvCS          *CipherState
	handshakeHash   [HashLen]byte
	remoteStaticPub [DHKeyLen]byte
}

// EncryptFrame encrypts an outbound frame (empty AD per Noise transport spec).
func (t *NoiseTransport) EncryptFrame(plaintext []byte) ([]byte, error) {
	return t.sendCS.Encrypt(nil, plaintext)
}

// DecryptFrame decrypts an inbound frame (empty AD per Noise transport spec).
func (t *NoiseTransport) DecryptFrame(ciphertext []byte) ([]byte, error) {
	return t.recvCS.Decrypt(nil, ciphertext)
}

// HandshakeHash returns the 32-byte channel binding hash h.
func (t *NoiseTransport) HandshakeHash() [HashLen]byte {
	return t.handshakeHash
}

// RemoteStaticPublicKey returns the peer's authenticated 32-byte Curve25519 static public key.
func (t *NoiseTransport) RemoteStaticPublicKey() [DHKeyLen]byte {
	return t.remoteStaticPub
}

// NoiseHandshake implements the 3-message Noise_XX_25519_ChaChaPoly_SHA256 handshake.
// Message 1 (I -> R): -> e
// Message 2 (R -> I): <- e, ee, s, es
// Message 3 (I -> R): -> s, se
type NoiseHandshake struct {
	initiator bool
	step      int // 0, 1, 2; 3 = done
	ss        *symmetricState
	s         *StaticKeyPair
	e         *StaticKeyPair
	re        *ecdh.PublicKey
	rs        *ecdh.PublicKey
	rng       io.Reader
}

// NewNoiseHandshake creates a new Noise_XX handshake state machine.
func NewNoiseHandshake(cfg NoiseConfig) (*NoiseHandshake, error) {
	if cfg.StaticKey == nil || cfg.StaticKey.Private == nil {
		return nil, errors.New("noise: static keypair is required for XX pattern")
	}
	rng := cfg.RandReader
	if rng == nil {
		rng = rand.Reader
	}
	ss := newSymmetricState(NoiseProtocolName)
	ss.mixHash(cfg.Prologue)

	return &NoiseHandshake{
		initiator: cfg.Initiator,
		step:      0,
		ss:        ss,
		s:         cfg.StaticKey,
		e:         cfg.Ephemeral,
		rng:       rng,
	}, nil
}

func (h *NoiseHandshake) ensureEphemeral() error {
	if h.e != nil {
		return nil
	}
	kp, err := GenerateKeyPairFromReader(h.rng)
	if err != nil {
		return err
	}
	h.e = kp
	return nil
}

// WriteMessage writes the next Noise_XX handshake message.
// When the 3rd handshake message is written (by the initiator), transport is non-nil.
func (h *NoiseHandshake) WriteMessage(payload []byte) (msg []byte, transport *NoiseTransport, err error) {
	if h.step >= 3 {
		return nil, nil, ErrHandshakeComplete
	}
	isWriterTurn := (h.initiator && (h.step == 0 || h.step == 2)) || (!h.initiator && h.step == 1)
	if !isWriterTurn {
		return nil, nil, ErrUnexpectedTurn
	}

	switch h.step {
	case 0:
		// Initiator: -> e
		if err := h.ensureEphemeral(); err != nil {
			return nil, nil, err
		}
		h.ss.mixHash(h.e.Public[:])
		encPayload, err := h.ss.encryptAndHash(payload)
		if err != nil {
			return nil, nil, err
		}
		msg = make([]byte, 0, DHKeyLen+len(encPayload))
		msg = append(msg, h.e.Public[:]...)
		msg = append(msg, encPayload...)
		h.step = 1
		return msg, nil, nil

	case 1:
		// Responder: <- e, ee, s, es
		if err := h.ensureEphemeral(); err != nil {
			return nil, nil, err
		}
		h.ss.mixHash(h.e.Public[:])

		// ee: DH(e, re)
		ee, err := h.e.Private.ECDH(h.re)
		if err != nil {
			return nil, nil, fmt.Errorf("noise ee dh: %w", err)
		}
		if err := h.ss.mixKey(ee); err != nil {
			return nil, nil, err
		}

		// s: encrypt static public key
		encS, err := h.ss.encryptAndHash(h.s.Public[:])
		if err != nil {
			return nil, nil, err
		}

		// es: DH(s, re) for responder
		es, err := h.s.Private.ECDH(h.re)
		if err != nil {
			return nil, nil, fmt.Errorf("noise es dh: %w", err)
		}
		if err := h.ss.mixKey(es); err != nil {
			return nil, nil, err
		}

		encPayload, err := h.ss.encryptAndHash(payload)
		if err != nil {
			return nil, nil, err
		}

		msg = make([]byte, 0, DHKeyLen+len(encS)+len(encPayload))
		msg = append(msg, h.e.Public[:]...)
		msg = append(msg, encS...)
		msg = append(msg, encPayload...)
		h.step = 2
		return msg, nil, nil

	case 2:
		// Initiator: -> s, se
		encS, err := h.ss.encryptAndHash(h.s.Public[:])
		if err != nil {
			return nil, nil, err
		}

		// se: DH(s, re) for initiator
		se, err := h.s.Private.ECDH(h.re)
		if err != nil {
			return nil, nil, fmt.Errorf("noise se dh: %w", err)
		}
		if err := h.ss.mixKey(se); err != nil {
			return nil, nil, err
		}

		encPayload, err := h.ss.encryptAndHash(payload)
		if err != nil {
			return nil, nil, err
		}

		msg = make([]byte, 0, len(encS)+len(encPayload))
		msg = append(msg, encS...)
		msg = append(msg, encPayload...)
		h.step = 3

		c1, c2, err := h.ss.split()
		if err != nil {
			return nil, nil, err
		}
		tr := &NoiseTransport{
			sendCS:        c1, // Initiator sends on c1, receives on c2
			recvCS:        c2,
			handshakeHash: h.ss.h,
		}
		copy(tr.remoteStaticPub[:], h.rs.Bytes())
		return msg, tr, nil
	}
	return nil, nil, ErrUnexpectedTurn
}

// ReadMessage processes the next Noise_XX handshake message from the peer.
// When the 3rd handshake message is read (by the responder), transport is non-nil.
func (h *NoiseHandshake) ReadMessage(msg []byte) (payload []byte, transport *NoiseTransport, err error) {
	if h.step >= 3 {
		return nil, nil, ErrHandshakeComplete
	}
	isReaderTurn := (!h.initiator && (h.step == 0 || h.step == 2)) || (h.initiator && h.step == 1)
	if !isReaderTurn {
		return nil, nil, ErrUnexpectedTurn
	}

	switch h.step {
	case 0:
		// Responder reads -> e
		if len(msg) < DHKeyLen {
			return nil, nil, ErrShortMessage
		}
		reBytes := msg[:DHKeyLen]
		re, err := ecdh.X25519().NewPublicKey(reBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("noise invalid re: %w", err)
		}
		h.re = re
		h.ss.mixHash(reBytes)
		payload, err = h.ss.decryptAndHash(msg[DHKeyLen:])
		if err != nil {
			return nil, nil, err
		}
		h.step = 1
		return payload, nil, nil

	case 1:
		// Initiator reads <- e, ee, s, es
		minLen := DHKeyLen + DHKeyLen + ChaCha20Poly1305Overhead + ChaCha20Poly1305Overhead
		if len(msg) < minLen {
			return nil, nil, ErrShortMessage
		}
		reBytes := msg[:DHKeyLen]
		re, err := ecdh.X25519().NewPublicKey(reBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("noise invalid re: %w", err)
		}
		h.re = re
		h.ss.mixHash(reBytes)

		// ee: DH(e, re)
		ee, err := h.e.Private.ECDH(h.re)
		if err != nil {
			return nil, nil, fmt.Errorf("noise ee dh: %w", err)
		}
		if err := h.ss.mixKey(ee); err != nil {
			return nil, nil, err
		}

		// s: decrypt 32+16 bytes
		encS := msg[DHKeyLen : DHKeyLen+DHKeyLen+ChaCha20Poly1305Overhead]
		rsBytes, err := h.ss.decryptAndHash(encS)
		if err != nil {
			return nil, nil, fmt.Errorf("noise decrypt rs: %w", err)
		}
		rs, err := ecdh.X25519().NewPublicKey(rsBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("noise invalid rs: %w", err)
		}
		h.rs = rs

		// es: DH(e, rs) for initiator
		es, err := h.e.Private.ECDH(h.rs)
		if err != nil {
			return nil, nil, fmt.Errorf("noise es dh: %w", err)
		}
		if err := h.ss.mixKey(es); err != nil {
			return nil, nil, err
		}

		payload, err = h.ss.decryptAndHash(msg[DHKeyLen+DHKeyLen+ChaCha20Poly1305Overhead:])
		if err != nil {
			return nil, nil, fmt.Errorf("noise decrypt msg2 payload: %w", err)
		}
		h.step = 2
		return payload, nil, nil

	case 2:
		// Responder reads -> s, se
		minLen := DHKeyLen + ChaCha20Poly1305Overhead + ChaCha20Poly1305Overhead
		if len(msg) < minLen {
			return nil, nil, ErrShortMessage
		}
		encS := msg[:DHKeyLen+ChaCha20Poly1305Overhead]
		rsBytes, err := h.ss.decryptAndHash(encS)
		if err != nil {
			return nil, nil, fmt.Errorf("noise decrypt client rs: %w", err)
		}
		rs, err := ecdh.X25519().NewPublicKey(rsBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("noise invalid client rs: %w", err)
		}
		h.rs = rs

		// se: DH(e, rs) for responder
		se, err := h.e.Private.ECDH(h.rs)
		if err != nil {
			return nil, nil, fmt.Errorf("noise se dh: %w", err)
		}
		if err := h.ss.mixKey(se); err != nil {
			return nil, nil, err
		}

		payload, err = h.ss.decryptAndHash(msg[DHKeyLen+ChaCha20Poly1305Overhead:])
		if err != nil {
			return nil, nil, fmt.Errorf("noise decrypt msg3 payload: %w", err)
		}
		h.step = 3

		c1, c2, err := h.ss.split()
		if err != nil {
			return nil, nil, err
		}
		tr := &NoiseTransport{
			sendCS:        c2, // Responder sends on c2, receives on c1
			recvCS:        c1,
			handshakeHash: h.ss.h,
		}
		copy(tr.remoteStaticPub[:], h.rs.Bytes())
		return payload, tr, nil
	}
	return nil, nil, ErrUnexpectedTurn
}
