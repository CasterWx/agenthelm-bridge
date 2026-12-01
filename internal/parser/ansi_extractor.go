package parser

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/agenthelm/bridge/internal/protocol"
)

var (
	// Matches CSI sequences (\x1b[...), OSC sequences (\x1b]...\x07 or \x1b\\), and 2-byte ESC sequences.
	ansiCSIRegex = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	ansiOSCRegex = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiTwoRegex = regexp.MustCompile(`\x1b[@-Z\\-_]`)

	// Matches unified diff hunk headers: @@ -oldStart,oldCount +newStart,newCount @@
	hunkHeaderRegex = regexp.MustCompile(`^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@`)

	// Matches interactive approval prompts across Claude Code (Ink), Codex CLI (Ratatui), DeepSeek Harness, Gemini, Aider.
	approvalPromptPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\[(y/n|n/y|yes/no)\]`),
		regexp.MustCompile(`(?i)\((y/n|n/y|yes/no)\)`),
		regexp.MustCompile(`(?i)do you want to (proceed|continue|run|execute|apply|allow|make this edit|create|write|overwrite|delete)`),
		regexp.MustCompile(`(?i)(approve|allow|confirm)\s+(this\s+)?(command|tool|action|patch|execution|edit|file)\??`),
		regexp.MustCompile(`(?i)press\s+y\s+to\s+(confirm|allow|approve)`),
		regexp.MustCompile(`(?i)yes,\s*(and\s+)?(don't ask|allow\s+all|proceed)`),
		regexp.MustCompile(`(?i)\[confirm\].*\?`),
		regexp.MustCompile(`(?i)esc to cancel\s*·\s*tab to amend`),
	}
	numberedMenuPattern = regexp.MustCompile(`(?m)(?:^|\n)\s*[❯›>]?\s*1\.\s*(?:Yes|Allow|Approve|Proceed)`)
)

// StripANSI removes VT100/ANSI control sequences and collapses carriage-return spinner overwrites.
func StripANSI(raw string) string {
	s := ansiOSCRegex.ReplaceAllString(raw, "")
	s = ansiCSIRegex.ReplaceAllString(s, "")
	s = ansiTwoRegex.ReplaceAllString(s, "")

	// Collapse '\r' overwrites within each line (e.g. progress bars & spinners) without losing '\r\n'.
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if idx := strings.LastIndexByte(line, '\r'); idx >= 0 {
			lines[i] = line[idx+1:]
		}
	}
	return strings.Join(lines, "\n")
}

// TruncateOutput enforces the 64KB single-event cap, preserving head and tail context.
func TruncateOutput(text string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	if len(text) <= maxBytes {
		return text, false
	}
	half := maxBytes / 2
	return text[:half] + "\n\n... [output truncated by AgentHelm Bridge; tap Load Full Output] ...\n\n" + text[len(text)-half:], true
}

// DetectedPrompt holds an interactive terminal approval prompt detected in PTY output.
type DetectedPrompt struct {
	ToolName       string
	CommandPreview string
	PromptLine     string
	IsNumberedMenu bool
	Risk           RiskAssessment
}

// DetectApprovalPrompt inspects cleaned terminal text for interactive confirmation prompts
// (such as Claude Code Ink `Do you want to proceed? / 1. Yes`, Codex `Allow command?`, `[y/N]`, DeepSeek `[Confirm]`).
func DetectApprovalPrompt(cleanText string) (*DetectedPrompt, bool) {
	lines := strings.Split(strings.TrimSpace(cleanText), "\n")
	if len(lines) == 0 {
		return nil, false
	}
	// Check the trailing 12 non-empty lines so Ink's 3-option menu + footer never pushes the prompt out of window.
	var nonEmpty []string
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t != "" {
			nonEmpty = append(nonEmpty, t)
		}
	}
	if len(nonEmpty) == 0 {
		return nil, false
	}
	start := len(nonEmpty) - 12
	if start < 0 {
		start = 0
	}
	tail := nonEmpty[start:]
	matchedIdx := -1
	for i := len(tail) - 1; i >= 0; i-- {
		for _, re := range approvalPromptPatterns {
			if re.MatchString(tail[i]) {
				matchedIdx = i
				break
			}
		}
		if matchedIdx >= 0 {
			break
		}
	}
	if matchedIdx < 0 {
		return nil, false
	}

	tailJoined := strings.Join(tail, "\n")
	isNumbered := numberedMenuPattern.MatchString(tailJoined)

	promptLine := tail[matchedIdx]
	cmdPreview := promptLine
	toolName := "Bash"
	// Look backwards for the actual shell command / tool line (e.g. `$ ...`, `Bash(...)`, `Edit(...)`, `Command: ...`).
	for i := matchedIdx - 1; i >= 0; i-- {
		cand := tail[i]
		low := strings.ToLower(cand)
		if strings.HasPrefix(cand, "$ ") {
			cmdPreview = strings.TrimSpace(strings.TrimPrefix(cand, "$ "))
			break
		}
		if strings.HasPrefix(low, "command:") {
			cmdPreview = strings.TrimSpace(cand[len("command:"):])
			break
		}
		if strings.HasPrefix(low, "bash(") && strings.HasSuffix(cand, ")") {
			cmdPreview = strings.TrimSuffix(cand[5:], ")")
			break
		}
		if strings.HasPrefix(low, "edit(") || strings.HasPrefix(low, "write(") {
			toolName = "Edit"
			cmdPreview = cand
			break
		}
		if strings.HasPrefix(low, "run:") {
			cmdPreview = strings.TrimSpace(cand[4:])
			break
		}
	}

	risk := ClassifyCommand(toolName, cmdPreview)
	return &DetectedPrompt{
		ToolName:       toolName,
		CommandPreview: cmdPreview,
		PromptLine:     promptLine,
		IsNumberedMenu: isNumbered,
		Risk:           risk,
	}, true
}

// ExtractUnifiedDiffs parses standard `diff --git` / `---`/`+++`/`@@` unified diffs
// (and Codex `*** Update File:` patch blocks) into structured protocol.DiffFile objects.
func ExtractUnifiedDiffs(cleanText string) []protocol.DiffFile {
	lines := strings.Split(strings.ReplaceAll(cleanText, "\r\n", "\n"), "\n")
	var files []protocol.DiffFile

	var curFile *protocol.DiffFile
	var curHunk *protocol.DiffHunk
	oldLn, newLn := 0, 0

	flushHunk := func() {
		if curFile != nil && curHunk != nil {
			curFile.Hunks = append(curFile.Hunks, *curHunk)
			curHunk = nil
		}
	}
	flushFile := func() {
		flushHunk()
		if curFile != nil && len(curFile.Hunks) > 0 {
			files = append(files, *curFile)
		}
		curFile = nil
	}

	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			flushFile()
			parts := strings.Fields(line)
			filePath := ""
			if len(parts) >= 4 {
				filePath = strings.TrimPrefix(parts[3], "b/")
			}
			curFile = &protocol.DiffFile{
				FilePath: filePath,
				Language: InferLanguage(filePath),
			}

		case strings.HasPrefix(line, "*** Update File: ") || strings.HasPrefix(line, "*** Add File: "):
			flushFile()
			fp := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "*** Update File: "), "*** Add File: "))
			curFile = &protocol.DiffFile{
				FilePath: fp,
				Language: InferLanguage(fp),
			}

		case strings.HasPrefix(line, "+++ "):
			fp := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			fp = strings.TrimPrefix(fp, "b/")
			if fp != "/dev/null" {
				if curFile == nil {
					curFile = &protocol.DiffFile{FilePath: fp, Language: InferLanguage(fp)}
				} else if curFile.FilePath == "" {
					curFile.FilePath = fp
					curFile.Language = InferLanguage(fp)
				}
			}

		case strings.HasPrefix(line, "@@"):
			if curFile == nil {
				curFile = &protocol.DiffFile{FilePath: "patch.diff", Language: "diff"}
			}
			flushHunk()
			m := hunkHeaderRegex.FindStringSubmatch(line)
			if len(m) == 3 {
				oldLn, _ = strconv.Atoi(m[1])
				newLn, _ = strconv.Atoi(m[2])
			} else {
				oldLn, newLn = 1, 1
			}
			curHunk = &protocol.DiffHunk{
				Header:   line,
				OldStart: oldLn,
				NewStart: newLn,
			}

		case curHunk != nil:
			if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
				ln := newLn
				curHunk.Lines = append(curHunk.Lines, protocol.DiffLine{
					Op:    "add",
					OldLn: nil,
					NewLn: &ln,
					Text:  line[1:],
				})
				curFile.Additions++
				newLn++
			} else if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
				ln := oldLn
				curHunk.Lines = append(curHunk.Lines, protocol.DiffLine{
					Op:    "del",
					OldLn: &ln,
					NewLn: nil,
					Text:  line[1:],
				})
				curFile.Deletions++
				oldLn++
			} else if strings.HasPrefix(line, " ") {
				o, n := oldLn, newLn
				curHunk.Lines = append(curHunk.Lines, protocol.DiffLine{
					Op:    "ctx",
					OldLn: &o,
					NewLn: &n,
					Text:  line[1:],
				})
				oldLn++
				newLn++
			} else if strings.HasPrefix(line, `\ No newline`) {
				continue
			} else {
				// Non-diff line ends the current hunk/file
				flushFile()
			}
		}
	}
	flushFile()
	return files
}

// BuildDiffFromEdit constructs a structured DiffFile from a tool's old_string -> new_string edit
// (used by Claude Code Edit / DeepSeek Harness patch tools).
func BuildDiffFromEdit(filePath, oldStr, newStr string) *protocol.DiffFile {
	oldLines := splitLinesNonEmptyTrailing(oldStr)
	newLines := splitLinesNonEmptyTrailing(newStr)
	hunk := protocol.DiffHunk{
		Header:   "@@ -1 +1 @@ " + filePath,
		OldStart: 1,
		NewStart: 1,
	}
	oldLn := 1
	for _, l := range oldLines {
		n := oldLn
		hunk.Lines = append(hunk.Lines, protocol.DiffLine{
			Op:    "del",
			OldLn: &n,
			NewLn: nil,
			Text:  l,
		})
		oldLn++
	}
	newLn := 1
	for _, l := range newLines {
		n := newLn
		hunk.Lines = append(hunk.Lines, protocol.DiffLine{
			Op:    "add",
			OldLn: nil,
			NewLn: &n,
			Text:  l,
		})
		newLn++
	}
	return &protocol.DiffFile{
		FilePath:  filePath,
		Language:  InferLanguage(filePath),
		Additions: len(newLines),
		Deletions: len(oldLines),
		Hunks:     []protocol.DiffHunk{hunk},
	}
}

func splitLinesNonEmptyTrailing(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Split(s, "\n")
}

// InferLanguage guesses a syntax highlighting language tag from a file path extension.
func InferLanguage(filePath string) string {
	idx := strings.LastIndexByte(filePath, '.')
	if idx < 0 || idx == len(filePath)-1 {
		return "text"
	}
	switch strings.ToLower(filePath[idx+1:]) {
	case "go":
		return "go"
	case "swift":
		return "swift"
	case "ts", "tsx":
		return "typescript"
	case "js", "jsx", "mjs":
		return "javascript"
	case "py":
		return "python"
	case "rs":
		return "rust"
	case "json", "jsonl":
		return "json"
	case "yaml", "yml":
		return "yaml"
	case "sql":
		return "sql"
	case "sh", "bash", "zsh":
		return "bash"
	case "md":
		return "markdown"
	case "c", "h":
		return "c"
	case "cpp", "cc", "hpp":
		return "cpp"
	default:
		return "text"
	}
}
