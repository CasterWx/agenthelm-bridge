package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Fixed 64-word SAS dictionary shared identically between Go Bridge and Swift iOS client.
var sasWordList = [64]string{
	"amber", "anchor", "atlas", "aurora", "beacon", "birch", "breeze", "canyon",
	"cedar", "cipher", "cloud", "cobalt", "comet", "compass", "coral", "crest",
	"dawn", "delta", "drift", "dune", "echo", "ember", "falcon", "fjord",
	"flint", "forest", "forge", "frost", "glacier", "granite", "harbor", "hazel",
	"helm", "horizon", "indigo", "island", "ivory", "jasper", "keel", "lantern",
	"larch", "lunar", "maple", "meadow", "meteor", "mist", "nebula", "oak",
	"obsidian", "onyx", "orbit", "osprey", "pebble", "pine", "prism", "quartz",
	"ridge", "river", "sail", "signal", "slate", "solar", "spruce", "summit",
}

// ComputeSASFingerprint derives a deterministic human-readable 4-token SAS string
// (e.g. "amber-orbit-74-pine") from a 32-byte Noise handshake hash h.
func ComputeSASFingerprint(handshakeHash [HashLen]byte) string {
	w1 := sasWordList[handshakeHash[0]&0x3F]
	w2 := sasWordList[handshakeHash[1]&0x3F]
	num := binary.BigEndian.Uint16(handshakeHash[2:4]) % 100
	w3 := sasWordList[handshakeHash[4]&0x3F]
	return fmt.Sprintf("%s-%s-%02d-%s", w1, w2, num, w3)
}

// PairingPayload represents the contents encoded inside an `agenthelm://pair?...` QR URI.
type PairingPayload struct {
	Version        int
	HostID         string
	HostName       string
	PublicKey      [DHKeyLen]byte
	OneTimeToken   string
	Endpoints      []string
}

// BuildPairingURI builds a compact `agenthelm://pair?...` URI matching the AgentHelm spec,
// keeping the QR code small and fast to scan on phone cameras (Version 5-6).
func BuildPairingURI(p PairingPayload) string {
	v := p.Version
	if v == 0 {
		v = 1
	}
	name := strings.TrimSuffix(strings.TrimSpace(p.HostName), ".local")
	// Truncate by Unicode runes (not raw bytes) so Chinese hostnames never split mid-character.
	runes := []rune(name)
	if len(runes) > 20 {
		name = string(runes[:20])
	}
	pk := base64.RawURLEncoding.EncodeToString(p.PublicKey[:])
	parts := []string{
		fmt.Sprintf("v=%d", v),
		"hid=" + url.PathEscape(p.HostID),
		"name=" + url.PathEscape(name),
		"pk=" + pk,
		"tok=" + p.OneTimeToken,
	}
	if len(p.Endpoints) > 0 {
		// Preserve up to 4 endpoints (e.g. LAN IP + .local + Tailscale IP + .ts.net)
		// so Tailscale fallback is never silently stripped from the QR code.
		maxEps := p.Endpoints
		if len(maxEps) > 4 {
			maxEps = maxEps[:4]
		}
		parts = append(parts, "ep="+strings.Join(maxEps, ","))
	}
	return "agenthelm://pair?" + strings.Join(parts, "&")
}

// ParsePairingURI parses and validates an `agenthelm://pair?...` URI.
func ParsePairingURI(raw string) (*PairingPayload, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("pairing: invalid uri: %w", err)
	}
	if u.Scheme != "agenthelm" || u.Host != "pair" {
		return nil, errors.New("pairing: expected agenthelm://pair scheme")
	}
	q := u.Query()
	hid := q.Get("hid")
	name := q.Get("name")
	pkStr := q.Get("pk")
	tok := q.Get("tok")
	if hid == "" || pkStr == "" || tok == "" {
		return nil, errors.New("pairing: missing required parameters (hid/pk/tok)")
	}
	pkBytes, err := base64.RawURLEncoding.DecodeString(pkStr)
	if err != nil || len(pkBytes) != DHKeyLen {
		return nil, errors.New("pairing: invalid base64url X25519 public key")
	}
	var pk [DHKeyLen]byte
	copy(pk[:], pkBytes)

	var eps []string
	if rawEP := strings.TrimSpace(q.Get("ep")); rawEP != "" {
		for _, part := range strings.Split(rawEP, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				eps = append(eps, part)
			}
		}
	}
	return &PairingPayload{
		Version:      1,
		HostID:       hid,
		HostName:     name,
		PublicKey:    pk,
		OneTimeToken: tok,
		Endpoints:    eps,
	}, nil
}

// GenerateOneTimeToken generates a 16-byte URL-safe base64 pairing token.
func GenerateOneTimeToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// PairingGate manages single-use expiring pairing tokens and authorized client public keys.
type PairingGate struct {
	mu                sync.Mutex
	activeToken       string
	tokenExpiresAt    time.Time
	authorizedClients map[[DHKeyLen]byte]AuthorizedClient
	persistPath       string
}

// AuthorizedClient records a paired mobile device.
type AuthorizedClient struct {
	PublicKeyBase64 string    `json:"public_key_base64"`
	DeviceName      string    `json:"device_name"`
	Platform        string    `json:"platform"`
	PairedAt        time.Time `json:"paired_at"`
}

// NewPairingGate creates a PairingGate with an initial active one-time token.
func NewPairingGate(token string, ttl time.Duration) *PairingGate {
	return &PairingGate{
		activeToken:       token,
		tokenExpiresAt:    time.Now().Add(ttl),
		authorizedClients: make(map[[DHKeyLen]byte]AuthorizedClient),
	}
}

// EnablePersistence loads existing paired clients from path and persists future pairings atomically.
func (g *PairingGate) EnablePersistence(path string) {
	if path == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.persistPath = path
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var list []AuthorizedClient
	if err := json.Unmarshal(raw, &list); err != nil {
		return
	}
	for _, c := range list {
		b, err := base64.StdEncoding.DecodeString(c.PublicKeyBase64)
		if err != nil || len(b) != DHKeyLen {
			continue
		}
		var k [DHKeyLen]byte
		copy(k[:], b)
		g.authorizedClients[k] = c
	}
}

func (g *PairingGate) saveLocked() {
	if g.persistPath == "" {
		return
	}
	list := make([]AuthorizedClient, 0, len(g.authorizedClients))
	for _, c := range g.authorizedClients {
		list = append(list, c)
	}
	if b, err := json.MarshalIndent(list, "", "  "); err == nil {
		tmp := g.persistPath + ".tmp"
		if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err == nil {
			_ = os.Rename(tmp, g.persistPath)
		}
	}
}

// IsAuthorized returns true if pubKey is in the paired clients allowlist.
func (g *PairingGate) IsAuthorized(pubKey [DHKeyLen]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.authorizedClients[pubKey]
	return ok
}

// AuthorizedCount returns the number of persisted/active paired mobile clients.
func (g *PairingGate) AuthorizedCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.authorizedClients)
}

// RotateToken mints a fresh one-time pairing token with the given TTL for on-demand `agenthelm pair`.
func (g *PairingGate) RotateToken(ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw[:])
	g.mu.Lock()
	g.activeToken = tok
	g.tokenExpiresAt = time.Now().Add(ttl)
	g.mu.Unlock()
	return tok, nil
}

// Claim verifies the one-time pairing token, consumes it, and adds pubKey to the allowlist.
func (g *PairingGate) Claim(token string, pubKey [DHKeyLen]byte, deviceName, platform string) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.activeToken == "" {
		return errors.New("pairing: no active pairing token")
	}
	if time.Now().After(g.tokenExpiresAt) {
		g.activeToken = ""
		return errors.New("pairing: token expired")
	}
	if subtle.ConstantTimeCompare([]byte(g.activeToken), []byte(token)) != 1 {
		return errors.New("pairing: invalid token")
	}

	g.authorizedClients[pubKey] = AuthorizedClient{
		PublicKeyBase64: base64.StdEncoding.EncodeToString(pubKey[:]),
		DeviceName:      deviceName,
		Platform:        platform,
		PairedAt:        time.Now().UTC(),
	}
	g.activeToken = "" // Single-use: immediately revoke after claim.
	g.saveLocked()
	return nil
}

// RefreshToken issues a new single-use pairing token with the given TTL.
func (g *PairingGate) RefreshToken(ttl time.Duration) (string, error) {
	tok, err := GenerateOneTimeToken()
	if err != nil {
		return "", err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.activeToken = tok
	g.tokenExpiresAt = time.Now().Add(ttl)
	return tok, nil
}
