package config

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/agenthelm/bridge/internal/adapter"
	ahcrypto "github.com/agenthelm/bridge/internal/crypto"
)

// HostIdentity is persisted in `~/.agenthelm/identity.json` so the Mac keeps a stable
// host UUID and X25519 static key across restarts (eliminating duplicate hosts and re-pairing).
type HostIdentity struct {
	HostID        string `json:"host_id"`
	PrivateKeyB64 string `json:"private_key_b64"`
}

func StateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".agenthelm")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// LoadOrCreateHostIdentity loads `~/.agenthelm/identity.json` or generates and saves one.
func LoadOrCreateHostIdentity() (hostID string, kp *ahcrypto.StaticKeyPair, err error) {
	dir, err := StateDir()
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(dir, "identity.json")
	if raw, err := os.ReadFile(path); err == nil {
		var id HostIdentity
		if err := json.Unmarshal(raw, &id); err == nil && id.HostID != "" && id.PrivateKeyB64 != "" {
			if privBytes, err := base64.StdEncoding.DecodeString(id.PrivateKeyB64); err == nil {
				if restored, err := ahcrypto.KeyPairFromPrivateBytes(privBytes); err == nil {
					return id.HostID, restored, nil
				}
			}
		}
	}

	kp, err = ahcrypto.GenerateKeyPair()
	if err != nil {
		return "", nil, err
	}
	hostID = adapter.NewUUIDv4()
	id := HostIdentity{
		HostID:        hostID,
		PrivateKeyB64: base64.StdEncoding.EncodeToString(kp.Private.Bytes()),
	}
	b, _ := json.MarshalIndent(id, "", "  ")
	_ = os.WriteFile(path, append(b, '\n'), 0o600)
	return hostID, kp, nil
}

// AuthorizedClientsPath returns `~/.agenthelm/authorized_clients.json`.
func AuthorizedClientsPath() string {
	dir, err := StateDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "authorized_clients.json")
}
