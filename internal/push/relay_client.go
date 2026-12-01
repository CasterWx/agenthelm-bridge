package push

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	ahcrypto "github.com/agenthelm/bridge/internal/crypto"
)

// DevicePushTokens stores APNs & Live Activity push tokens locally on the user's own machine.
// Tokens are NEVER stored in any cloud database.
type DevicePushTokens struct {
	APNSDeviceToken              string
	LiveActivityPushToStartToken string
	APNSEnv                      string // "sandbox" | "production"
	Enabled                      bool
	PushEncKey                   [32]byte
}

// WakePayload is encrypted end-to-end with push_enc_key before leaving the desktop.
type WakePayload struct {
	HostName   string `json:"host"`
	Session    string `json:"session"`
	Risk       string `json:"risk"`
	Title      string `json:"title"`
	Preview    string `json:"preview"`
	ApprovalID string `json:"approval_id,omitempty"`
}

// RelayClient sends small (<1KB) ChaChaPoly-encrypted wake alerts to the stateless Cloudflare Worker.
type RelayClient struct {
	relayURL   string
	httpClient *http.Client

	mu      sync.RWMutex
	devices map[string]DevicePushTokens // keyed by client public key base64
}

func NewRelayClient(relayURL string) *RelayClient {
	return &RelayClient{
		relayURL:   relayURL,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		devices:    make(map[string]DevicePushTokens),
	}
}

func (c *RelayClient) RegisterDevice(clientKey string, tokens DevicePushTokens) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !tokens.Enabled {
		delete(c.devices, clientKey)
		return
	}
	c.devices[clientKey] = tokens
}

// NotifyWake encrypts payload per paired device and forwards only ciphertext to the stateless relay.
func (c *RelayClient) NotifyWake(ctx context.Context, wakeType string, payload WakePayload) error {
	if c.relayURL == "" {
		return nil
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	c.mu.RLock()
	targets := make([]DevicePushTokens, 0, len(c.devices))
	for _, d := range c.devices {
		if d.Enabled && (d.APNSDeviceToken != "" || d.LiveActivityPushToStartToken != "") {
			targets = append(targets, d)
		}
	}
	c.mu.RUnlock()

	var firstErr error
	for _, dev := range targets {
		ct, err := ahcrypto.SealPushPayload(dev.PushEncKey, plain)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		reqBody, _ := json.Marshal(map[string]any{
			"apns_token":    dev.APNSDeviceToken,
			"la_push_token": dev.LiveActivityPushToStartToken,
			"env":           dev.APNSEnv,
			"ciphertext":    ct,
			"wake_type":     wakeType,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.relayURL, bytes.NewReader(reqBody))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 && firstErr == nil {
			firstErr = fmt.Errorf("push relay returned status %d", resp.StatusCode)
		}
	}
	return firstErr
}
