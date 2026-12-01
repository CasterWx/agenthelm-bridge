package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DetectedAgent describes a supported AI coding harness, its install status, and selectable run parameters.
type DetectedAgent struct {
	Key             string   `json:"key"`
	DisplayName     string   `json:"display_name"`
	Binary          string   `json:"binary"`
	Path            string   `json:"path,omitempty"`
	Installed       bool     `json:"installed"`
	InstallHint     string   `json:"install_hint,omitempty"`
	Models          []string `json:"models"`
	PermissionModes []string `json:"permission_modes"`
	Efforts         []string `json:"efforts"`
}

func loadClaudeSettingsModels() []string {
	settingsPath, err := DefaultClaudeSettingsPath()
	if err != nil {
		return nil
	}
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		return nil
	}
	var doc struct {
		Model       string `json:"model"`
		ModelPicker struct {
			Options []struct {
				Model string `json:"model"`
			} `json:"options"`
		} `json:"modelPicker"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(m string) {
		m = strings.TrimSpace(m)
		if m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	add(doc.Model)
	for _, opt := range doc.ModelPicker.Options {
		add(opt.Model)
	}
	return out
}

// DetectInstalledAgents probes PATH for all supported coding harnesses and populates real model/mode presets.
func DetectInstalledAgents() []DetectedAgent {
	claudeModels := []string{"default", "claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"}
	if custom := loadClaudeSettingsModels(); len(custom) > 0 {
		seen := map[string]bool{"default": true}
		merged := []string{"default"}
		for _, m := range custom {
			if !seen[m] {
				seen[m] = true
				merged = append(merged, m)
			}
		}
		for _, m := range claudeModels {
			if !seen[m] {
				seen[m] = true
				merged = append(merged, m)
			}
		}
		if len(merged) > 12 {
			merged = merged[:12]
		}
		claudeModels = merged
	}

	candidates := []struct {
		key         string
		name        string
		bins        []string
		installHint string
		models      []string
		perms       []string
		efforts     []string
	}{
		{
			"claude_code", "Claude Code", []string{"claude"},
			"npm i -g @anthropic-ai/claude-code",
			claudeModels,
			[]string{"default", "acceptEdits", "plan", "bypass"},
			[]string{"medium", "low", "high", "max"},
		},
		{
			"codex_cli", "Codex CLI", []string{"codex"},
			"npm i -g @openai/codex",
			[]string{"default", "gpt-5.4", "gpt-5-codex", "o4-mini", "o3"},
			[]string{"default", "acceptEdits", "plan", "bypass"},
			[]string{"medium", "low", "high"},
		},
		{
			"deepseek_harness", "DeepSeek Harness", []string{"dsh", "deepseek-harness", "deepseek", "ds", "claude-deepseek"},
			"agenthelm deepseek <your-cmd>",
			[]string{"default", "deepseek-reasoner", "deepseek-chat"},
			[]string{"default", "acceptEdits", "bypass"},
			[]string{"high", "medium", "low"},
		},
		{
			"gemini_cli", "Gemini CLI", []string{"gemini"},
			"npm i -g @google/gemini-cli",
			[]string{"default", "gemini-2.5-pro", "gemini-2.5-flash"},
			[]string{"default", "acceptEdits", "bypass"},
			[]string{"medium", "high", "low"},
		},
		{
			"opencode", "OpenCode", []string{"opencode"},
			"brew install opencode",
			[]string{"default"},
			[]string{"default", "acceptEdits"},
			[]string{"medium", "high"},
		},
		{
			"aider", "Aider", []string{"aider"},
			"pip install aider-chat",
			[]string{"default", "sonnet", "deepseek", "o3-mini"},
			[]string{"default", "acceptEdits"},
			[]string{"medium", "high"},
		},
	}
	home, _ := os.UserHomeDir()
	extraDirs := []string{
		"/opt/homebrew/bin",
		"/usr/local/bin",
		"/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS",
	}
	if home != "" {
		extraDirs = append(extraDirs,
			filepath.Join(home, ".npm-global", "bin"),
			filepath.Join(home, ".local", "bin"),
			filepath.Join(home, ".bun", "bin"),
			filepath.Join(home, ".cargo", "bin"),
			filepath.Join(home, ".volta", "bin"),
		)
	}
	findBin := func(bin string) (string, bool) {
		if p, err := exec.LookPath(bin); err == nil && p != "" {
			return p, true
		}
		for _, dir := range extraDirs {
			cand := filepath.Join(dir, bin)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() && (st.Mode()&0o111) != 0 {
				return cand, true
			}
		}
		return "", false
	}

	var out []DetectedAgent
	for _, c := range candidates {
		item := DetectedAgent{
			Key:             c.key,
			DisplayName:     c.name,
			Binary:          c.bins[0],
			InstallHint:     c.installHint,
			Models:          c.models,
			PermissionModes: c.perms,
			Efforts:         c.efforts,
		}
		for _, bin := range c.bins {
			if p, ok := findBin(bin); ok {
				item.Binary = bin
				item.Path = p
				item.Installed = true
				break
			}
		}
		out = append(out, item)
	}
	return out
}

// DefaultClaudeSettingsPath returns `~/.claude/settings.json`.
func DefaultClaudeSettingsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".claude", "settings.json"), nil
}

// HasClaudeHooks checks whether settingsPath already contains an AgentHelm loopback hook.
func HasClaudeHooks(settingsPath string) bool {
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		return false
	}
	return strings.Contains(string(raw), "/hooks/claude")
}

// InstallClaudeHooks non-destructively merges AgentHelm's loopback HTTP hooks into settingsPath,
// writing a `.bak` backup first and preserving all user keys (`permissions`, `env`, existing hooks).
func InstallClaudeHooks(settingsPath, hookBaseURL string) error {
	hookURL := strings.TrimRight(hookBaseURL, "/") + "/hooks/claude"
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		return err
	}

	root := make(map[string]any)
	if raw, err := os.ReadFile(settingsPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return fmt.Errorf("parse %s: %w", settingsPath, err)
		}
		_ = os.WriteFile(settingsPath+".bak", raw, 0o600)
	}

	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		hooksMap = make(map[string]any)
	}

	agentHelmEntry := map[string]any{
		"hooks": []any{
			map[string]any{
				"type":    "http",
				"url":     hookURL,
				"timeout": 600,
			},
		},
	}

	events := []string{"PreToolUse", "PermissionRequest", "PostToolUse", "Notification", "Stop"}
	for _, ev := range events {
		existing, _ := hooksMap[ev].([]any)
		// Strip any stale AgentHelm entries before appending cleanly (idempotent).
		cleaned := filterOutAgentHelmHooks(existing)
		hooksMap[ev] = append(cleaned, agentHelmEntry)
	}
	root["hooks"] = hooksMap

	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return os.WriteFile(settingsPath, encoded, 0o600)
}

// RemoveClaudeHooks cleanly removes only AgentHelm's `/hooks/claude` entries while preserving everything else.
func RemoveClaudeHooks(settingsPath string) error {
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return err
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		return nil
	}
	for ev, val := range hooksMap {
		if list, ok := val.([]any); ok {
			cleaned := filterOutAgentHelmHooks(list)
			if len(cleaned) == 0 {
				delete(hooksMap, ev)
			} else {
				hooksMap[ev] = cleaned
			}
		}
	}
	if len(hooksMap) == 0 {
		delete(root, "hooks")
	}
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return os.WriteFile(settingsPath, encoded, 0o600)
}

func filterOutAgentHelmHooks(entries []any) []any {
	var kept []any
	for _, e := range entries {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "/hooks/claude") {
			continue
		}
		kept = append(kept, e)
	}
	return kept
}
