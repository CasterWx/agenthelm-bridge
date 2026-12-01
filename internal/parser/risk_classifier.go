package parser

import (
	"regexp"
	"strings"
)

// RiskLevel mirrors protocol/schema/events.json riskLevel.
type RiskLevel string

const (
	RiskSafe        RiskLevel = "safe"
	RiskCaution     RiskLevel = "caution"
	RiskDestructive RiskLevel = "destructive"
)

// RiskAssessment is the output of static command classification.
type RiskAssessment struct {
	Level   RiskLevel
	Reasons []string
}

type riskRule struct {
	pattern *regexp.Regexp
	reason  string
}

var destructiveRules = []riskRule{
	{regexp.MustCompile(`(?i)\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b`), "Recursive or forced file deletion (rm -rf)"},
	{regexp.MustCompile(`(?i)\bsudo\b`), "Privilege escalation via sudo"},
	{regexp.MustCompile(`(?i)\b(drop\s+table|drop\s+column|drop\s+database|truncate\s+table)\b`), "Destructive SQL DDL statement"},
	{regexp.MustCompile(`(?i)\bgit\s+push\s+.*(--force|-f\b|--force-with-lease)`), "Forced git history rewrite on remote"},
	{regexp.MustCompile(`(?i)\bgit\s+reset\s+--hard\b`), "Hard git reset discarding uncommitted changes"},
	{regexp.MustCompile(`(?i)\bchmod\s+777\b`), "Overly permissive filesystem mode (chmod 777)"},
	{regexp.MustCompile(`(?i)\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh)\b`), "Remote script piped directly into shell"},
	{regexp.MustCompile(`(?i)\bkubectl\s+delete\b`), "Kubernetes resource deletion"},
	{regexp.MustCompile(`(?i)\bterraform\s+destroy\b`), "Terraform infrastructure destruction"},
	{regexp.MustCompile(`(?i)(\.env\b|id_rsa|id_ed25519|\.ssh/authorized_keys)`), "Touches sensitive credentials or SSH keys"},
	{regexp.MustCompile(`(?i)\bmkfs\b|\bdd\s+if=`), "Low-level disk write/format operation"},
}

var safeCommandPrefixes = []string{
	"ls", "pwd", "cat", "head", "tail", "wc", "find", "rg", "grep",
	"git status", "git diff", "git log", "git branch",
	"go test", "go vet", "swift test", "pytest", "npm test", "pnpm test", "cargo test", "cargo check",
}

// ClassifyCommand evaluates a tool invocation and command string into Safe / Caution / Destructive.
func ClassifyCommand(toolName, command string) RiskAssessment {
	trimmed := strings.TrimSpace(command)
	var reasons []string

	for _, r := range destructiveRules {
		if r.pattern.MatchString(trimmed) {
			reasons = append(reasons, r.reason)
		}
	}
	if len(reasons) > 0 {
		return RiskAssessment{Level: RiskDestructive, Reasons: reasons}
	}

	toolLower := strings.ToLower(strings.TrimSpace(toolName))
	if toolLower == "read" || toolLower == "glob" || toolLower == "grep" || toolLower == "ls" {
		return RiskAssessment{Level: RiskSafe, Reasons: []string{"Read-only workspace inspection"}}
	}

	cmdLower := strings.ToLower(trimmed)
	// Avoid classifying chained shell commands containing redirects or pipes as purely safe.
	if !strings.ContainsAny(cmdLower, ";|&>`") && !strings.Contains(cmdLower, "$(") {
		for _, prefix := range safeCommandPrefixes {
			if cmdLower == prefix || strings.HasPrefix(cmdLower, prefix+" ") {
				return RiskAssessment{Level: RiskSafe, Reasons: []string{"Read-only or test runner command"}}
			}
		}
	}

	if toolLower == "edit" || toolLower == "write" || toolLower == "multiedit" {
		return RiskAssessment{Level: RiskCaution, Reasons: []string{"Modifies local workspace files"}}
	}
	return RiskAssessment{Level: RiskCaution, Reasons: []string{"Shell command with potential side effects"}}
}
