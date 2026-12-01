package parser

import (
	"strings"
	"testing"
)

func TestStripANSIAndSpinnerCollapse(t *testing.T) {
	raw := "\x1b[32m⠋ Installing...\r⠙ Installing...\r✓ Installed 42 packages\x1b[0m\r\nNext line"
	got := StripANSI(raw)
	want := "✓ Installed 42 packages\nNext line"
	if got != want {
		t.Fatalf("StripANSI mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestExtractUnifiedDiffsAndCodexPatch(t *testing.T) {
	gitDiff := `diff --git a/src/auth/jwt.go b/src/auth/jwt.go
--- a/src/auth/jwt.go
+++ b/src/auth/jwt.go
@@ -10,3 +10,4 @@ func Verify() {
 context line
-return oldVerify()
+return newVerify()
+    .WithClockSkew(30)
`
	diffs := ExtractUnifiedDiffs(gitDiff)
	if len(diffs) != 1 {
		t.Fatalf("expected 1 diff file, got %d", len(diffs))
	}
	d := diffs[0]
	if d.FilePath != "src/auth/jwt.go" || d.Language != "go" || d.Additions != 2 || d.Deletions != 1 {
		t.Fatalf("unexpected git diff summary: %+v", d)
	}
	if len(d.Hunks) != 1 || len(d.Hunks[0].Lines) != 4 {
		t.Fatalf("unexpected hunks: %+v", d.Hunks)
	}

	codexPatch := `*** Begin Patch
*** Update File: ios/NetworkClient.swift
@@ -40,2 +40,3 @@ final class NetworkClient {
 func reconnect() {
-    sleep(1)
+    exponentialBackoff(maxSeconds: 30)
+    notifyMetrics()
*** End Patch
`
	cdiffs := ExtractUnifiedDiffs(codexPatch)
	if len(cdiffs) != 1 || cdiffs[0].FilePath != "ios/NetworkClient.swift" || cdiffs[0].Language != "swift" || cdiffs[0].Additions != 2 {
		t.Fatalf("unexpected codex patch extraction: %+v", cdiffs)
	}
}

func TestDetectApprovalPrompt(t *testing.T) {
	out := "$ psql $DATABASE_URL -c \"DROP TABLE legacy_sessions;\"\nDo you want to proceed? [y/N]"
	p, ok := DetectApprovalPrompt(out)
	if !ok {
		t.Fatalf("expected approval prompt to be detected")
	}
	if p.Risk.Level != RiskDestructive {
		t.Fatalf("expected destructive risk, got %s", p.Risk.Level)
	}
	if !strings.Contains(p.CommandPreview, "DROP TABLE") {
		t.Fatalf("expected command preview to capture shell line, got %q", p.CommandPreview)
	}
}

func TestTruncateOutput(t *testing.T) {
	big := strings.Repeat("A", 80*1024)
	out, truncated := TruncateOutput(big, 64*1024)
	if !truncated || len(out) >= len(big) {
		t.Fatalf("expected 80KB output to be truncated")
	}
}
