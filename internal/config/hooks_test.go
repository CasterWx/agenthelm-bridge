package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallAndRemoveClaudeHooksPreservesUserConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	original := `{"permissions":{"deny":["Artifact"]},"env":{"FOO":"bar"}}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := InstallClaudeHooks(path, "http://127.0.0.1:7891"); err != nil {
		t.Fatalf("InstallClaudeHooks failed: %v", err)
	}
	if !HasClaudeHooks(path) {
		t.Fatalf("expected HasClaudeHooks == true")
	}

	// Idempotent second install should not duplicate entries
	if err := InstallClaudeHooks(path, "http://127.0.0.1:7891"); err != nil {
		t.Fatalf("second InstallClaudeHooks failed: %v", err)
	}
	raw, _ := os.ReadFile(path)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	hooks := m["hooks"].(map[string]any)
	pre := hooks["PreToolUse"].([]any)
	if len(pre) != 1 {
		t.Fatalf("expected 1 idempotent PreToolUse entry, got %d", len(pre))
	}

	// Remove cleanly and verify user keys remain untouched
	if err := RemoveClaudeHooks(path); err != nil {
		t.Fatalf("RemoveClaudeHooks failed: %v", err)
	}
	if HasClaudeHooks(path) {
		t.Fatalf("expected HasClaudeHooks == false after removal")
	}
	rawAfter, _ := os.ReadFile(path)
	var after map[string]any
	_ = json.Unmarshal(rawAfter, &after)
	if _, ok := after["permissions"]; !ok {
		t.Fatalf("user permissions key was lost!")
	}
	if _, ok := after["hooks"]; ok {
		t.Fatalf("expected empty hooks map to be cleaned up")
	}
}
