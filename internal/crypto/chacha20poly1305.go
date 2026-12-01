package crypto

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	// ChaCha20Poly1305KeySize is the 32-byte key size for RFC 8439 AEAD_CHACHA20_POLY1305.
	ChaCha20Poly1305KeySize = 32
	// ChaCha20Poly1305NonceSize is the 12-byte IETF nonce size.
	ChaCha20Poly1305NonceSize = 12
	// ChaCha20Poly1305Overhead is the 16-byte Poly1305 authentication tag length.
	ChaCha20Poly1305Overhead = 16
)

var (
	errInvalidKeySize = errors.New("chacha20poly1305: bad key length")
	errOpenFailed     = errors.New("chacha20poly1305: message authentication failed")
)

// chacha20poly1305AEAD implements RFC 8439 AEAD_CHACHA20_POLY1305 in pure Go
// with constant-time Poly1305 tag generation and verification.
type chacha20poly1305AEAD struct {
	key [8]uint32
}

// NewChaCha20Poly1305 returns a cipher.AEAD implementing RFC 8439 AEAD_CHACHA20_POLY1305.
func NewChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	if len(key) != ChaCha20Poly1305KeySize {
		return nil, errInvalidKeySize
	}
	a := &chacha20poly1305AEAD{}
	for i := 0; i < 8; i++ {
		a.key[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	return a, nil
}

func (a *chacha20poly1305AEAD) NonceSize() int { return ChaCha20Poly1305NonceSize }
func (a *chacha20poly1305AEAD) Overhead() int  { return ChaCha20Poly1305Overhead }

func (a *chacha20poly1305AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != ChaCha20Poly1305NonceSize {
		panic("chacha20poly1305: bad nonce length passed to Seal")
	}

	ret, out := sliceForAppend(dst, len(plaintext)+ChaCha20Poly1305Overhead)
	ciphertext := out[:len(plaintext)]
	tagOut := out[len(plaintext):]

	var n [3]uint32
	n[0] = binary.LittleEndian.Uint32(nonce[0:4])
	n[1] = binary.LittleEndian.Uint32(nonce[4:8])
	n[2] = binary.LittleEndian.Uint32(nonce[8:12])

	// Block 0 generates the 32-byte Poly1305 one-time key.
	var polyKeyBlock [64]byte
	chacha20Block(&a.key, 0, &n, &polyKeyBlock)
	var polyKey [32]byte
	copy(polyKey[:], polyKeyBlock[:32])

	// Counter starts at 1 for payload encryption (RFC 8439 Section 2.8).
	chacha20XORKeyStream(ciphertext, plaintext, &a.key, 1, &n)

	var tag [16]byte
	computePoly1305Tag(&tag, &polyKey, additionalData, ciphertext)
	copy(tagOut, tag[:])
	return ret
}

func (a *chacha20poly1305AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != ChaCha20Poly1305NonceSize {
		panic("chacha20poly1305: bad nonce length passed to Open")
	}
	if len(ciphertext) < ChaCha20Poly1305Overhead {
		return nil, errOpenFailed
	}

	ctLen := len(ciphertext) - ChaCha20Poly1305Overhead
	ct := ciphertext[:ctLen]
	tag := ciphertext[ctLen:]

	var n [3]uint32
	n[0] = binary.LittleEndian.Uint32(nonce[0:4])
	n[1] = binary.LittleEndian.Uint32(nonce[4:8])
	n[2] = binary.LittleEndian.Uint32(nonce[8:12])

	var polyKeyBlock [64]byte
	chacha20Block(&a.key, 0, &n, &polyKeyBlock)
	var polyKey [32]byte
	copy(polyKey[:], polyKeyBlock[:32])

	var expectedTag [16]byte
	computePoly1305Tag(&expectedTag, &polyKey, additionalData, ct)
	if subtle.ConstantTimeCompare(expectedTag[:], tag) != 1 {
		return nil, errOpenFailed
	}

	ret, out := sliceForAppend(dst, ctLen)
	chacha20XORKeyStream(out, ct, &a.key, 1, &n)
	return ret, nil
}

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return head, tail
}

func quarterRound(s *[16]uint32, a, b, c, d int) {
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 16)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 12)
	s[a] += s[b]
	s[d] = bits.RotateLeft32(s[d]^s[a], 8)
	s[c] += s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], 7)
}

func chacha20Block(key *[8]uint32, counter uint32, nonce *[3]uint32, out *[64]byte) {
	initial := [16]uint32{
		0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
		key[0], key[1], key[2], key[3],
		key[4], key[5], key[6], key[7],
		counter, nonce[0], nonce[1], nonce[2],
	}
	working := initial
	for i := 0; i < 10; i++ {
		// Column rounds
		quarterRound(&working, 0, 4, 8, 12)
		quarterRound(&working, 1, 5, 9, 13)
		quarterRound(&working, 2, 6, 10, 14)
		quarterRound(&working, 3, 7, 11, 15)
		// Diagonal rounds
		quarterRound(&working, 0, 5, 10, 15)
		quarterRound(&working, 1, 6, 11, 12)
		quarterRound(&working, 2, 7, 8, 13)
		quarterRound(&working, 3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[4*i:], working[i]+initial[i])
	}
}

func chacha20XORKeyStream(dst, src []byte, key *[8]uint32, counter uint32, nonce *[3]uint32) {
	var block [64]byte
	for len(src) > 0 {
		chacha20Block(key, counter, nonce, &block)
		counter++
		n := len(src)
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ block[i]
		}
		src = src[n:]
		dst = dst[n:]
	}
}

// Constant-time Poly1305 (RFC 8439) using 64-bit radix-2^44 / 2^42 limbs (standard Floodyberry/Go algorithm).
type poly1305State struct {
	h [3]uint64
	r [2]uint64
	s [2]uint64
}

func poly1305Init(key *[32]byte) poly1305State {
	// Clamp r according to RFC 8439 Section 2.5.
	r0 := binary.LittleEndian.Uint64(key[0:8]) & 0x0ffffffc0fffffff
	r1 := binary.LittleEndian.Uint64(key[8:16]) & 0x0ffffffc0ffffffc
	return poly1305State{
		r: [2]uint64{r0, r1},
		s: [2]uint64{
			binary.LittleEndian.Uint64(key[16:24]),
			binary.LittleEndian.Uint64(key[24:32]),
		},
	}
}

func (p *poly1305State) block(msg []byte, finalPartial bool) {
	var buf [16]byte
	var hibit uint64 = 1
	if finalPartial {
		copy(buf[:], msg)
		buf[len(msg)] = 1
		hibit = 0
		msg = buf[:]
	}

	h0, h1, h2 := p.h[0], p.h[1], p.h[2]
	r0, r1 := p.r[0], p.r[1]

	var c uint64
	h0, c = bits.Add64(h0, binary.LittleEndian.Uint64(msg[0:8]), 0)
	h1, c = bits.Add64(h1, binary.LittleEndian.Uint64(msg[8:16]), c)
	h2 += hibit + c

	// Multiply h * r mod (2^130 - 5) using 128-bit products.
	// m0 = h0 * r0
	m0Hi, m0Lo := bits.Mul64(h0, r0)
	// m1 = h0 * r1 + h1 * r0
	p01Hi, p01Lo := bits.Mul64(h0, r1)
	p10Hi, p10Lo := bits.Mul64(h1, r0)
	// m2 = h1 * r1 + h2 * r0
	p11Hi, p11Lo := bits.Mul64(h1, r1)
	p20Hi, p20Lo := bits.Mul64(h2, r0)
	// m3 = h2 * r1
	p21Hi, p21Lo := bits.Mul64(h2, r1)

	// Accumulate into 256-bit (t0, t1, t2, t3):
	t0 := m0Lo
	var carry uint64
	t1, carry := bits.Add64(m0Hi, p01Lo, 0)
	t2, carry2 := bits.Add64(p01Hi, p11Lo, carry)
	t3 := p11Hi + carry2

	t1, carry = bits.Add64(t1, p10Lo, 0)
	t2, carry2 = bits.Add64(t2, p10Hi, carry)
	t3 += carry2

	t2, carry = bits.Add64(t2, p20Lo, 0)
	t3 += p20Hi + carry

	// p21 contributes to bits 192..255 (t3 and overflow into t4, though h2 <= 7 and r1 < 2^60 so p21Hi == 0).
	t3 += p21Lo
	_ = p21Hi

	// Reduce modulo 2^130 - 5:
	// Split at bit 130: low = (t0, t1, t2 & 3), high = (t2 >> 2) | (t3 << 62), high_hi = t3 >> 2.
	h0 = t0
	h1 = t1
	h2 = t2 & 3

	// high_word0 = (t2 >> 2) | (t3 << 62), high_word1 = t3 >> 2
	// Multiply high by 5 (= high + high*4) and add to (h0, h1, h2).
	// Notice t2 & ^3 == (t2 >> 2) << 2, which is high*4 already!
	// Let's do exact (high + (high << 2)):
	hi0 := (t2 >> 2) | (t3 << 62)
	hi1 := t3 >> 2

	// Add hi
	h0, carry = bits.Add64(h0, hi0, 0)
	h1, carry = bits.Add64(h1, hi1, carry)
	h2 += carry

	// Add hi * 4 = (t2 &^ 3, t3)
	hi4_0 := t2 &^ 3
	hi4_1 := t3
	h0, carry = bits.Add64(h0, hi4_0, 0)
	h1, carry = bits.Add64(h1, hi4_1, carry)
	h2 += carry

	p.h = [3]uint64{h0, h1, h2}
}

func (p *poly1305State) writePadded16(data []byte) {
	for len(data) >= 16 {
		p.block(data[:16], false)
		data = data[16:]
	}
	if len(data) > 0 {
		var padded [16]byte
		copy(padded[:], data)
		p.block(padded[:], false)
	}
}

func (p *poly1305State) finish(out *[16]byte) {
	h0, h1, h2 := p.h[0], p.h[1], p.h[2]

	// Carry any bits above 2^130 back via *5.
	cc := h2 >> 2
	h2 &= 3
	cc *= 5
	var c uint64
	h0, c = bits.Add64(h0, cc, 0)
	h1, c = bits.Add64(h1, 0, c)
	h2 += c

	// Compute g = h + 5 - 2^130 to conditionally select g if h >= 2^130 - 5.
	g0, c := bits.Add64(h0, 5, 0)
	g1, c := bits.Add64(h1, 0, c)
	g2 := h2 + c

	// mask is all 1s if g2 >= 4 (meaning h + 5 >= 2^130), else 0.
	mask := -(g2 >> 2)
	h0 = (h0 &^ mask) | (g0 & mask)
	h1 = (h1 &^ mask) | (g1 & mask)

	// Final tag = (h + s) mod 2^128.
	h0, c = bits.Add64(h0, p.s[0], 0)
	h1, _ = bits.Add64(h1, p.s[1], c)

	binary.LittleEndian.PutUint64(out[0:8], h0)
	binary.LittleEndian.PutUint64(out[8:16], h1)
}

func computePoly1305Tag(out *[16]byte, key *[32]byte, aad, ciphertext []byte) {
	st := poly1305Init(key)
	st.writePadded16(aad)
	st.writePadded16(ciphertext)

	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ciphertext)))
	st.block(lens[:], false)

	st.finish(out)
}
