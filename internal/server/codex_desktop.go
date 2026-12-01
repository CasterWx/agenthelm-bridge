package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agenthelm/bridge/internal/config"
	"github.com/klauspost/compress/zstd"
)

// CodexDesktopThread represents an existing local session from Codex Desktop, DeepSeek Harness (~/.dsh), or Claude Code.
type CodexDesktopThread struct {
	ThreadID      string `json:"thread_id"`
	ThreadName    string `json:"thread_name"`
	Source        string `json:"source"` // codex_cli | deepseek_harness | claude_code
	Status        string `json:"status"` // running | waiting_input | idle
	MessageCount  int    `json:"message_count"`
	UpdatedAt     string `json:"updated_at"`
	WorkingDir    string `json:"working_dir,omitempty"`
	RepoName      string `json:"repo_name,omitempty"`
	Model         string `json:"model,omitempty"`
	RolloutPath   string `json:"rollout_path,omitempty"`
	CanControlCLI bool   `json:"can_control_cli"`
}

// CodexThreadMessage represents one historical message, diff, image, tool call, or reasoning step.
type CodexThreadMessage struct {
	ID        string   `json:"id"`
	Index     int      `json:"index"`
	Role      string   `json:"role"` // user | assistant | reasoning | tool | diff
	Title     string   `json:"title,omitempty"`
	Text      string   `json:"text"`
	Timestamp string   `json:"timestamp,omitempty"`
	Diff      string   `json:"diff,omitempty"`
	FilePath  string   `json:"file_path,omitempty"`
	Additions int      `json:"additions,omitempty"`
	Deletions int      `json:"deletions,omitempty"`
	Images    []string `json:"images,omitempty"`
}

// ThreadChangedFile aggregates all edits made to a specific file across a conversation thread.
type ThreadChangedFile struct {
	FilePath   string `json:"file_path"`
	ChangeKind string `json:"change_kind"` // add | update | delete
	Additions  int    `json:"additions"`
	Deletions  int    `json:"deletions"`
	EditCount  int    `json:"edit_count"`
	LatestDiff string `json:"latest_diff"`
}

// CodexThreadMessagesPage returns a paginated slice of conversation history + aggregated changed files.
type CodexThreadMessagesPage struct {
	Messages     []CodexThreadMessage `json:"messages"`
	TotalCount   int                  `json:"total_count"`
	StartIndex   int                  `json:"start_index"`
	HasMore      bool                 `json:"has_more"`
	WorkingDir   string               `json:"working_dir,omitempty"`
	ChangedFiles []ThreadChangedFile  `json:"changed_files,omitempty"`
}

type cachedThreadMsgs struct {
	size         int64
	modUnix      int64
	cwd          string
	messages     []CodexThreadMessage
	changedFiles []ThreadChangedFile
	cachedAt     time.Time
}

var (
	threadMsgCacheMu sync.Mutex
	threadMsgCache   = map[string]cachedThreadMsgs{}
)

// resolveCodexBinary locates the `codex` CLI binary (checking PATH and ChatGPT.app's bundled CodexCLI).
func resolveCodexBinary() string {
	if p, err := exec.LookPath("codex"); err == nil && p != "" {
		return p
	}
	bundled := "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
	if st, err := os.Stat(bundled); err == nil && !st.IsDir() {
		return bundled
	}
	return ""
}

// sqliteEscape escapes single quotes for read-only sqlite3 CLI queries.
func sqliteEscape(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

// runSQLiteJSON executes a read-only SQLite query using macOS's built-in /usr/bin/sqlite3 -readonly -json.
func runSQLiteJSON(dbPath, sql string) ([]byte, error) {
	if _, err := os.Stat(dbPath); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	bin := "/usr/bin/sqlite3"
	if _, err := os.Stat(bin); err != nil {
		bin = "sqlite3"
	}
	cmd := exec.CommandContext(ctx, bin, "-readonly", "-cmd", ".timeout 1500", "-json", dbPath, sql)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return []byte("[]"), nil
	}
	return trimmed, nil
}

// listCodexDesktopThreads aggregates existing sessions across Codex Desktop, DeepSeek Harness (~/.dsh), and Claude Code.
func listCodexDesktopThreads(limit int) []CodexDesktopThread {
	return listLocalThreadsBySource("", limit)
}

func listLocalThreadsBySource(sourceFilter string, limit int) []CodexDesktopThread {
	if limit <= 0 {
		limit = 260
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	hasCodexBin := resolveCodexBinary() != ""
	var all []CodexDesktopThread

	wantCodex := sourceFilter == "" || sourceFilter == "codex_cli"
	wantDSH := sourceFilter == "" || sourceFilter == "deepseek_harness"
	wantClaude := sourceFilter == "" || sourceFilter == "claude_code"

	// --- 1. Codex Desktop / CLI threads ---
	// Prefer ~/.codex/state_5.sqlite (exact 1:1 match with Codex Desktop sidebar: ALL projects & threads in ~8ms!)
	if wantCodex {
		codexCap := limit
		if codexCap < 200 {
			codexCap = 200
		}
		codexThreads := listCodexThreadsFromSQLite(home, hasCodexBin, codexCap)
		if len(codexThreads) == 0 {
			codexThreads = listCodexThreadsFromIndexJSONL(home, hasCodexBin, codexCap)
		}
		all = append(all, codexThreads...)
	}

	// --- 2. DeepSeek Harness (~/.dsh) REAL native desktop sessions ---
	if wantDSH {
		all = append(all, listDSHNativeThreads(home, 80)...)
	}

	// --- 3. Claude Code sessions (~/.claude/projects/*/*.jsonl) ---
	if wantClaude {
		all = append(all, listClaudeLocalThreads(home, 80)...)
	}

	sort.Slice(all, func(i, j int) bool {
		return all[i].UpdatedAt > all[j].UpdatedAt
	})
	if len(all) > limit {
		all = all[:limit]
	}
	return all
}

// listCodexThreadsFromSQLite reads all active Codex Desktop threads directly from ~/.codex/state_5.sqlite.
func listCodexThreadsFromSQLite(home string, hasCodexBin bool, maxCount int) []CodexDesktopThread {
	dbPath := filepath.Join(home, ".codex", "state_5.sqlite")
	sql := fmt.Sprintf(`
SELECT
  t.id AS id,
  COALESCE(NULLIF(t.name, ''), NULLIF(t.title, ''), t.id) AS name,
  COALESCE(t.cwd, '') AS cwd,
  COALESCE(p.name, '') AS project_name,
  COALESCE(t.model, '') AS model,
  COALESCE(t.updated_at, 0) AS updated_at,
  COALESCE(t.rollout_path, '') AS rollout_path,
  COALESCE(t.tokens_used, 0) AS tokens_used
FROM threads t
LEFT JOIN projects p ON t.project_id = p.id
WHERE t.archived = 0
ORDER BY t.updated_at DESC
LIMIT %d;`, maxCount)

	raw, err := runSQLiteJSON(dbPath, sql)
	if err != nil {
		return nil
	}
	var rows []struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Cwd         string `json:"cwd"`
		ProjectName string `json:"project_name"`
		Model       string `json:"model"`
		UpdatedAt   int64  `json:"updated_at"`
		RolloutPath string `json:"rollout_path"`
		TokensUsed  int64  `json:"tokens_used"`
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		return nil
	}

	activeLocks := scanCodexActiveLocks(home)
	out := make([]CodexDesktopThread, 0, len(rows))
	for _, r := range rows {
		if r.ID == "" {
			continue
		}
		updatedISO := ""
		if r.UpdatedAt > 0 {
			updatedISO = time.Unix(r.UpdatedAt, 0).UTC().Format(time.RFC3339)
		}
		repo := strings.TrimSpace(r.ProjectName)
		if repo == "" {
			repo = cleanProjectName(r.Cwd, "")
		}
		status := "idle"
		if activeLocks[r.ID] {
			status = "running"
		} else if r.UpdatedAt > 0 && time.Since(time.Unix(r.UpdatedAt, 0)) < 90*time.Second && r.RolloutPath != "" {
			_, _, liveSt, _ := peekCodexRolloutMetaAndStatus(r.RolloutPath, false)
			status = liveSt
		}
		out = append(out, CodexDesktopThread{
			ThreadID:      r.ID,
			ThreadName:    compactTitle(r.Name),
			Source:        "codex_cli",
			Status:        status,
			MessageCount:  0,
			UpdatedAt:     updatedISO,
			WorkingDir:    strings.TrimSpace(r.Cwd),
			RepoName:      repo,
			Model:         strings.TrimSpace(r.Model),
			RolloutPath:   strings.TrimSpace(r.RolloutPath),
			CanControlCLI: hasCodexBin,
		})
	}
	return out
}

func listCodexThreadsFromIndexJSONL(home string, hasCodexBin bool, maxCount int) []CodexDesktopThread {
	indexPath := filepath.Join(home, ".codex", "session_index.jsonl")
	f, err := os.Open(indexPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	byID := make(map[string]CodexDesktopThread)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 32*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row struct {
			ID         string `json:"id"`
			ThreadName string `json:"thread_name"`
			UpdatedAt  string `json:"updated_at"`
		}
		if json.Unmarshal([]byte(line), &row) != nil || row.ID == "" {
			continue
		}
		byID[row.ID] = CodexDesktopThread{
			ThreadID:      row.ID,
			ThreadName:    strings.TrimSpace(row.ThreadName),
			Source:        "codex_cli",
			Status:        "idle",
			UpdatedAt:     strings.TrimSpace(row.UpdatedAt),
			CanControlCLI: hasCodexBin,
		}
	}

	codexList := make([]CodexDesktopThread, 0, len(byID))
	for _, t := range byID {
		codexList = append(codexList, t)
	}
	sort.Slice(codexList, func(i, j int) bool {
		return codexList[i].UpdatedAt > codexList[j].UpdatedAt
	})
	if len(codexList) > maxCount {
		codexList = codexList[:maxCount]
	}

	needed := make(map[string]int, len(codexList))
	for i, t := range codexList {
		needed[t.ThreadID] = i
	}
	activeLocks := scanCodexActiveLocks(home)
	for _, dir := range []string{
		filepath.Join(home, ".codex", "sessions"),
		filepath.Join(home, ".codex", "archived_sessions"),
	} {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".jsonl") {
				return nil
			}
			for tid, idx := range needed {
				if strings.Contains(d.Name(), tid) {
					codexList[idx].RolloutPath = path
					cwd, model, status, msgCount := peekCodexRolloutMetaAndStatus(path, activeLocks[tid])
					if cwd != "" {
						codexList[idx].WorkingDir = cwd
						codexList[idx].RepoName = cleanProjectName(cwd, "")
					}
					if model != "" {
						codexList[idx].Model = model
					}
					codexList[idx].Status = status
					codexList[idx].MessageCount = msgCount
					delete(needed, tid)
					break
				}
			}
			return nil
		})
	}
	return codexList
}

// listDSHNativeThreads reads real DeepSeek Harness sessions from ~/.dsh/storages/session_projcache/sessions/*.json
// and ~/.dsh/sessions/*/*/session.v4.jsonl.zstd.
func listDSHNativeThreads(home string, maxCount int) []CodexDesktopThread {
	dshRoot := filepath.Join(home, ".dsh")
	sessionsDir := filepath.Join(dshRoot, "sessions")
	projCacheDir := filepath.Join(dshRoot, "storages", "session_projcache", "sessions")

	zstdByID := make(map[string]string)
	_ = filepath.WalkDir(sessionsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "session.v4.jsonl.zstd" {
			return nil
		}
		sid := filepath.Base(filepath.Dir(path))
		if strings.HasPrefix(sid, "session-") {
			zstdByID[sid] = path
		}
		return nil
	})
	if len(zstdByID) == 0 {
		return nil
	}

	var out []CodexDesktopThread
	for sid, zstdPath := range zstdByID {
		t := CodexDesktopThread{
			ThreadID:      sid,
			Source:        "deepseek_harness",
			Status:        "idle",
			Model:         "deepseek/deepseek-flash",
			RolloutPath:   zstdPath,
			CanControlCLI: false,
		}
		if info, err := os.Stat(zstdPath); err == nil {
			t.UpdatedAt = info.ModTime().UTC().Format(time.RFC3339)
		}

		cachePath := filepath.Join(projCacheDir, sid+".json")
		if raw, err := os.ReadFile(cachePath); err == nil && len(raw) > 0 {
			var doc struct {
				Record struct {
					Identity struct {
						CreatedAt int64  `json:"createdAt"`
						Cwd       string `json:"cwd"`
					} `json:"identity"`
					Rows struct {
						Title struct {
							Val string `json:"val"`
						} `json:"title"`
						TitleInput struct {
							Val struct {
								First struct {
									Text string `json:"text"`
								} `json:"first"`
							} `json:"val"`
						} `json:"titleInput"`
						WorkingDirectory struct {
							Val string `json:"val"`
						} `json:"workingDirectory"`
						ModelSelection struct {
							Val struct {
								LastUsed struct {
									Model string `json:"model"`
								} `json:"lastUsed"`
							} `json:"val"`
						} `json:"modelSelection"`
						TurnBoundary struct {
							Val struct {
								OpenTurnStartSeq *int `json:"openTurnStartSeq"`
							} `json:"val"`
						} `json:"turnBoundary"`
						UserQuestions struct {
							Val struct {
								Questions struct {
									Active []json.RawMessage `json:"active"`
								} `json:"questions"`
							} `json:"val"`
						} `json:"userQuestions"`
						SessionStats struct {
							Val struct {
								Turns int `json:"turns"`
								Steps int `json:"steps"`
							} `json:"val"`
						} `json:"sessionStats"`
						TimeContext struct {
							Val struct {
								LastMessageTime int64 `json:"lastMessageTime"`
							} `json:"val"`
						} `json:"timeContext"`
						SessionListMetadata struct {
							Val struct {
								Blank        bool  `json:"blank"`
								LastPromptAt int64 `json:"lastPromptAt"`
							} `json:"val"`
						} `json:"sessionListMetadata"`
					} `json:"rows"`
				} `json:"record"`
			}
			if json.Unmarshal(raw, &doc) == nil {
				r := doc.Record.Rows
				if r.SessionListMetadata.Val.Blank && r.SessionStats.Val.Turns == 0 {
					continue
				}
				cwd := strings.TrimSpace(r.WorkingDirectory.Val)
				if cwd == "" {
					cwd = strings.TrimSpace(doc.Record.Identity.Cwd)
				}
				if cwd != "" {
					t.WorkingDir = cwd
					t.RepoName = cleanProjectName(cwd, "")
				}
				title := strings.TrimSpace(r.Title.Val)
				if title == "" {
					title = strings.TrimSpace(r.TitleInput.Val.First.Text)
				}
				if title != "" {
					t.ThreadName = compactTitle(title)
				}
				if r.ModelSelection.Val.LastUsed.Model != "" {
					t.Model = r.ModelSelection.Val.LastUsed.Model
				}
				if len(r.UserQuestions.Val.Questions.Active) > 0 {
					t.Status = "waiting_input"
				} else if r.TurnBoundary.Val.OpenTurnStartSeq != nil {
					t.Status = "running"
				}
				if r.SessionStats.Val.Steps > 0 {
					t.MessageCount = r.SessionStats.Val.Steps
				} else if r.SessionStats.Val.Turns > 0 {
					t.MessageCount = r.SessionStats.Val.Turns * 2
				}
				tsMs := r.TimeContext.Val.LastMessageTime
				if tsMs <= 0 {
					tsMs = r.SessionListMetadata.Val.LastPromptAt
				}
				if tsMs <= 0 {
					tsMs = doc.Record.Identity.CreatedAt
				}
				if tsMs > 0 {
					t.UpdatedAt = time.UnixMilli(tsMs).UTC().Format(time.RFC3339)
				}
			}
		}

		if t.WorkingDir == "" {
			enc := strings.Trim(filepath.Base(filepath.Dir(filepath.Dir(zstdPath))), "-")
			if enc != "" {
				t.RepoName = cleanProjectName("", enc)
			}
		}
		if t.ThreadName == "" {
			t.ThreadName = sid
		}
		out = append(out, t)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	if len(out) > maxCount {
		out = out[:maxCount]
	}
	return out
}

func scanCodexActiveLocks(home string) map[string]bool {
	out := make(map[string]bool)
	lockDirs := []string{
		filepath.Join(home, ".codex", "thread-writer-locks"),
		filepath.Join(home, ".codex", "tmp", "thread-writer-locks"),
	}
	for _, d := range lockDirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			info, err := e.Info()
			if err != nil || time.Since(info.ModTime()) > 10*time.Minute {
				continue
			}
			name := strings.TrimSuffix(e.Name(), ".lock")
			out[name] = true
		}
	}
	return out
}

func peekCodexRolloutMetaAndStatus(path string, hasWriterLock bool) (cwd string, model string, status string, msgCount int) {
	status = "idle"
	f, err := os.Open(path)
	if err != nil {
		return "", "", status, 0
	}
	defer f.Close()

	info, _ := f.Stat()
	recentlyModified := info != nil && time.Since(info.ModTime()) < 2*time.Minute

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 32*1024), 512*1024)
	for i := 0; i < 45 && sc.Scan(); i++ {
		line := sc.Bytes()
		if !bytes.Contains(line, kwSessionMeta) && !bytes.Contains(line, kwTurnContext) && !bytes.Contains(line, kwThreadSettings) {
			continue
		}
		var env struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(line, &env) != nil {
			continue
		}
		switch env.Type {
		case "session_meta":
			var meta struct {
				Cwd string `json:"cwd"`
			}
			if json.Unmarshal(env.Payload, &meta) == nil && meta.Cwd != "" {
				cwd = meta.Cwd
			}
		case "turn_context":
			var tc struct {
				Cwd   string `json:"cwd"`
				Model string `json:"model"`
			}
			if json.Unmarshal(env.Payload, &tc) == nil {
				if tc.Cwd != "" && cwd == "" {
					cwd = tc.Cwd
				}
				if tc.Model != "" {
					model = tc.Model
				}
			}
		case "event_msg":
			var tsEvt struct {
				ThreadSettings struct {
					Model string `json:"model"`
				} `json:"thread_settings"`
			}
			if json.Unmarshal(env.Payload, &tsEvt) == nil && tsEvt.ThreadSettings.Model != "" {
				model = tsEvt.ThreadSettings.Model
			}
		}
		if cwd != "" && model != "" {
			break
		}
	}

	if info != nil && info.Size() > 0 {
		tailSize := int64(64 * 1024)
		if info.Size() < tailSize {
			tailSize = info.Size()
		}
		buf := make([]byte, tailSize)
		if n, err := f.ReadAt(buf, info.Size()-tailSize); err == nil && n > 0 {
			tailStr := string(buf[:n])
			lastTurnStart := strings.LastIndex(tailStr, `"task_started"`)
			if idx := strings.LastIndex(tailStr, `"turn_started"`); idx > lastTurnStart {
				lastTurnStart = idx
			}
			lastTurnDone := strings.LastIndex(tailStr, `"task_complete"`)
			if idx := strings.LastIndex(tailStr, `"turn_complete"`); idx > lastTurnDone {
				lastTurnDone = idx
			}
			if idx := strings.LastIndex(tailStr, `"turn_aborted"`); idx > lastTurnDone {
				lastTurnDone = idx
			}
			lastApproval := strings.LastIndex(tailStr, `"request_user_input"`)
			if idx := strings.LastIndex(tailStr, `"exec_approval_request"`); idx > lastApproval {
				lastApproval = idx
			}
			if lastApproval > lastTurnDone && (hasWriterLock || recentlyModified) {
				status = "waiting_input"
			} else if (lastTurnStart > lastTurnDone && (hasWriterLock || recentlyModified)) || (hasWriterLock && recentlyModified) {
				status = "running"
			}
		}
		est := int(info.Size() / 3500)
		if est < 2 {
			est = 2
		}
		msgCount = est
	}
	return cwd, model, status, msgCount
}

func listClaudeLocalThreads(home string, maxCount int) []CodexDesktopThread {
	var out []CodexDesktopThread
	hasClaudeBin := false
	if _, err := exec.LookPath("claude"); err == nil {
		hasClaudeBin = true
	} else {
		for _, ag := range config.DetectInstalledAgents() {
			if ag.Key == "claude_code" && ag.Installed {
				hasClaudeBin = true
				break
			}
		}
	}
	claudeProjects := filepath.Join(home, ".claude", "projects")
	dirs, err := os.ReadDir(claudeProjects)
	if err != nil {
		return nil
	}
	type claudeFileCandidate struct {
		path    string
		dirName string
		id      string
		modTime time.Time
		size    int64
	}
	var cands []claudeFileCandidate
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		sub := filepath.Join(claudeProjects, d.Name())
		files, err := os.ReadDir(sub)
		if err != nil {
			continue
		}
		for _, fe := range files {
			if fe.IsDir() || !strings.HasSuffix(fe.Name(), ".jsonl") || strings.HasPrefix(fe.Name(), "agent-") {
				continue
			}
			info, err := fe.Info()
			if err != nil || info.Size() < 120 {
				continue
			}
			cands = append(cands, claudeFileCandidate{
				path:    filepath.Join(sub, fe.Name()),
				dirName: d.Name(),
				id:      strings.TrimSuffix(fe.Name(), ".jsonl"),
				modTime: info.ModTime(),
				size:    info.Size(),
			})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		return cands[i].modTime.After(cands[j].modTime)
	})
	if len(cands) > maxCount {
		cands = cands[:maxCount]
	}

	for _, c := range cands {
		cwd, model, title, msgCount, lastRole := peekClaudeJSONLThread(c.path)
		if msgCount == 0 && title == "" {
			continue
		}
		if title == "" {
			title = cleanProjectName(cwd, c.dirName)
		}
		status := "idle"
		if time.Since(c.modTime) < 90*time.Second {
			if lastRole == "user" {
				status = "running"
			} else {
				status = "waiting_input"
			}
		}
		out = append(out, CodexDesktopThread{
			ThreadID:      "claude:" + c.id,
			ThreadName:    compactTitle(title),
			Source:        "claude_code",
			Status:        status,
			MessageCount:  msgCount,
			UpdatedAt:     c.modTime.UTC().Format(time.RFC3339),
			WorkingDir:    cwd,
			RepoName:      cleanProjectName(cwd, c.dirName),
			Model:         model,
			RolloutPath:   c.path,
			CanControlCLI: hasClaudeBin,
		})
	}
	return out
}

func compactTitle(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " "))
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) > 96 {
		return string(runes[:96]) + "…"
	}
	return s
}

func peekClaudeJSONLThread(path string) (cwd, model, firstTitle string, msgCount int, lastRole string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	forEachLineFast(f, 512*1024, func(line []byte) {
		if len(line) == 0 {
			return
		}
		var row struct {
			Type    string `json:"type"`
			Cwd     string `json:"cwd"`
			Message struct {
				Role    string          `json:"role"`
				Model   string          `json:"model"`
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &row) != nil {
			return
		}
		if row.Cwd != "" && cwd == "" {
			cwd = row.Cwd
		}
		if row.Message.Model != "" {
			model = row.Message.Model
		}
		if row.Type == "user" || row.Message.Role == "user" {
			txt := extractClaudeContentText(row.Message.Content)
			if txt != "" && !strings.HasPrefix(txt, "<command-") && !strings.HasPrefix(txt, "<local-command") {
				msgCount++
				lastRole = "user"
				if firstTitle == "" {
					firstTitle = txt
				}
			}
		} else if row.Type == "assistant" || row.Message.Role == "assistant" {
			txt := extractClaudeContentText(row.Message.Content)
			if txt != "" {
				msgCount++
				lastRole = "assistant"
			}
		}
	})
	return
}

func extractClaudeContentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var asStr string
	if json.Unmarshal(raw, &asStr) == nil {
		return strings.TrimSpace(asStr)
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) == nil {
		var parts []string
		for _, b := range blocks {
			if (b.Type == "text" || b.Type == "input_text" || b.Type == "output_text") && strings.TrimSpace(b.Text) != "" {
				parts = append(parts, strings.TrimSpace(b.Text))
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

// locateRolloutFile finds the session file for a DeepSeek Harness (~/.dsh), Claude Code, or Codex JSONL thread.
func locateRolloutFile(home, threadID string) (path string, kind string) {
	if strings.HasPrefix(threadID, "session-") {
		var found string
		_ = filepath.WalkDir(filepath.Join(home, ".dsh", "sessions"), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() != "session.v4.jsonl.zstd" {
				return nil
			}
			if filepath.Base(filepath.Dir(p)) == threadID {
				found = p
				return io.EOF
			}
			return nil
		})
		if found != "" {
			return found, "dsh"
		}
	}
	if strings.HasPrefix(threadID, "claude:") {
		rawID := strings.TrimPrefix(threadID, "claude:")
		var found string
		_ = filepath.WalkDir(filepath.Join(home, ".claude", "projects"), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if d.Name() == rawID+".jsonl" {
				found = p
				return io.EOF
			}
			return nil
		})
		if found != "" {
			return found, "claude"
		}
	}
	for _, dir := range []string{
		filepath.Join(home, ".codex", "sessions"),
		filepath.Join(home, ".codex", "archived_sessions"),
	} {
		var found string
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".jsonl") {
				return nil
			}
			if strings.Contains(d.Name(), threadID) {
				found = p
				return io.EOF
			}
			return nil
		})
		if found != "" {
			return found, "codex"
		}
	}
	return "", ""
}

// readCodexDesktopThreadMessages preserves compatibility with existing callers/tests.
func readCodexDesktopThreadMessages(threadID string, limit int) ([]CodexThreadMessage, error) {
	page, err := readCodexDesktopThreadMessagesPage(threadID, limit, 0, false)
	if err != nil {
		return nil, err
	}
	return page.Messages, nil
}

// readCodexDesktopThreadMessagesPage returns a paginated window of rich historical messages + per-file changes.
// For Codex threads, queries ~/.codex/thread_history_1.sqlite directly by indexed rollout_ordinal (<15ms even for 500MB threads!).
// For DeepSeek Harness (~/.dsh) and Claude Code, uses cached parsed transcript with upward pagination.
func readCodexDesktopThreadMessagesPage(threadID string, limit int, before int, includeTools bool) (CodexThreadMessagesPage, error) {
	if limit <= 0 {
		limit = 40
	}
	if limit > 120 {
		limit = 120
	}
	tid := strings.TrimSpace(threadID)
	if tid == "" {
		return CodexThreadMessagesPage{}, errors.New("thread_id is required")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return CodexThreadMessagesPage{}, errors.New("cannot locate home dir")
	}

	// Fast SQLite path for Codex Desktop threads (works for ALL 168+ threads including archived/cleaned JSONLs!)
	if !strings.HasPrefix(tid, "session-") && !strings.HasPrefix(tid, "claude:") {
		if page, ok := readCodexMessagesFromSQLite(home, tid, limit, before, includeTools); ok {
			return page, nil
		}
	}

	rolloutPath, kind := locateRolloutFile(home, tid)
	if rolloutPath == "" {
		return CodexThreadMessagesPage{}, errors.New("session transcript file not found on Mac")
	}

	info, err := os.Stat(rolloutPath)
	if err != nil {
		return CodexThreadMessagesPage{}, err
	}

	threadMsgCacheMu.Lock()
	cached, ok := threadMsgCache[tid]
	threadMsgCacheMu.Unlock()

	var allMsgs []CodexThreadMessage
	var workingDir string
	var changedFiles []ThreadChangedFile

	if ok && cached.size == info.Size() && cached.modUnix == info.ModTime().Unix() {
		allMsgs = cached.messages
		workingDir = cached.cwd
		changedFiles = cached.changedFiles
	} else {
		switch kind {
		case "dsh":
			allMsgs, workingDir, err = parseDSHZstdMessages(rolloutPath)
		case "claude":
			allMsgs, workingDir, err = parseClaudeJSONLMessages(rolloutPath)
		default:
			allMsgs, workingDir, err = parseCodexRolloutMessages(rolloutPath)
		}
		if err != nil {
			return CodexThreadMessagesPage{}, err
		}
		for i := range allMsgs {
			allMsgs[i].Index = i
			allMsgs[i].ID = fmt.Sprintf("m-%d", i)
		}
		changedFiles = aggregateChangedFilesFromMessages(allMsgs)

		threadMsgCacheMu.Lock()
		if len(threadMsgCache) >= 24 {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range threadMsgCache {
				if oldestKey == "" || v.cachedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.cachedAt
				}
			}
			if oldestKey != "" {
				delete(threadMsgCache, oldestKey)
			}
		}
		threadMsgCache[tid] = cachedThreadMsgs{
			size:         info.Size(),
			modUnix:      info.ModTime().Unix(),
			cwd:          workingDir,
			messages:     allMsgs,
			changedFiles: changedFiles,
			cachedAt:     time.Now(),
		}
		threadMsgCacheMu.Unlock()
	}

	// Filter to rich visible items when includeTools == false so every page of 40 is 100% real conversation/diffs!
	filtered := allMsgs
	if !includeTools {
		filtered = make([]CodexThreadMessage, 0, len(allMsgs))
		for _, m := range allMsgs {
			if m.Role == "user" || m.Role == "assistant" || m.Role == "diff" {
				filtered = append(filtered, m)
			}
		}
	}

	total := len(filtered)
	end := total
	if before > 0 && before < end {
		end = before
	}
	start := end - limit
	if start < 0 {
		start = 0
	}
	slice := make([]CodexThreadMessage, end-start)
	copy(slice, filtered[start:end])

	var filesPayload []ThreadChangedFile
	if before <= 0 {
		filesPayload = changedFiles
	}

	return CodexThreadMessagesPage{
		Messages:     slice,
		TotalCount:   total,
		StartIndex:   start,
		HasMore:      start > 0,
		WorkingDir:   workingDir,
		ChangedFiles: filesPayload,
	}, nil
}

// readCodexMessagesFromSQLite queries ~/.codex/thread_history_1.sqlite directly by indexed rollout_ordinal.
func readCodexMessagesFromSQLite(home, tid string, limit, before int, includeTools bool) (CodexThreadMessagesPage, bool) {
	histDB := filepath.Join(home, ".codex", "thread_history_1.sqlite")
	if _, err := os.Stat(histDB); err != nil {
		return CodexThreadMessagesPage{}, false
	}
	escTID := sqliteEscape(tid)
	typeFilter := "'userMessage','agentMessage','fileChange','imageView','imageGeneration','plan'"
	if includeTools {
		typeFilter = "'userMessage','agentMessage','fileChange','imageView','imageGeneration','plan','commandExecution','reasoning','mcpToolCall','webSearch'"
	}

	// 1. Count total matching items + lookup cwd from state_5.sqlite
	countSQL := fmt.Sprintf("SELECT COUNT(*) AS cnt FROM thread_items WHERE thread_id='%s' AND item_type IN (%s);", escTID, typeFilter)
	cntRaw, err := runSQLiteJSON(histDB, countSQL)
	if err != nil {
		return CodexThreadMessagesPage{}, false
	}
	var cntRows []struct {
		Cnt int `json:"cnt"`
	}
	if json.Unmarshal(cntRaw, &cntRows) != nil || len(cntRows) == 0 || cntRows[0].Cnt == 0 {
		return CodexThreadMessagesPage{}, false
	}
	totalCount := cntRows[0].Cnt

	// 2. Fetch page (DESC by rollout_ordinal with limit+1 to detect has_more accurately!)
	whereBefore := ""
	if before > 0 {
		whereBefore = fmt.Sprintf(" AND rollout_ordinal < %d", before)
	}
	pageSQL := fmt.Sprintf(`
SELECT rollout_ordinal, created_at_ms, item_type, item_json
FROM thread_items
WHERE thread_id='%s' AND item_type IN (%s)%s
ORDER BY rollout_ordinal DESC
LIMIT %d;`, escTID, typeFilter, whereBefore, limit+1)

	pageRaw, err := runSQLiteJSON(histDB, pageSQL)
	if err != nil {
		return CodexThreadMessagesPage{}, false
	}
	var items []struct {
		Ordinal     int    `json:"rollout_ordinal"`
		CreatedAtMs int64  `json:"created_at_ms"`
		ItemType    string `json:"item_type"`
		ItemJSON    string `json:"item_json"`
	}
	if json.Unmarshal(pageRaw, &items) != nil {
		return CodexThreadMessagesPage{}, false
	}

	hasMore := false
	if len(items) > limit {
		hasMore = true
		items = items[:limit]
	}

	// Reverse into chronological order (oldest -> newest)
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}

	var msgs []CodexThreadMessage
	minOrdinal := 0
	for i, it := range items {
		if i == 0 {
			minOrdinal = it.Ordinal
		}
		ts := ""
		if it.CreatedAtMs > 0 {
			ts = time.UnixMilli(it.CreatedAtMs).UTC().Format(time.RFC3339)
		}
		parsed := parseCodexSQLiteItem(it.Ordinal, it.ItemType, it.ItemJSON, ts)
		msgs = append(msgs, parsed...)
	}

	// 3. On initial page load (before <= 0), also fetch working_dir & full thread changed_files summary
	workingDir := ""
	var changedFiles []ThreadChangedFile
	if before <= 0 {
		stateDB := filepath.Join(home, ".codex", "state_5.sqlite")
		if cwdRaw, err := runSQLiteJSON(stateDB, fmt.Sprintf("SELECT COALESCE(cwd,'') AS cwd FROM threads WHERE id='%s' LIMIT 1;", escTID)); err == nil {
			var cr []struct {
				Cwd string `json:"cwd"`
			}
			if json.Unmarshal(cwdRaw, &cr) == nil && len(cr) > 0 {
				workingDir = cr[0].Cwd
			}
		}
		changedFiles = fetchCodexSQLiteChangedFiles(histDB, escTID)
	}

	return CodexThreadMessagesPage{
		Messages:     msgs,
		TotalCount:   totalCount,
		StartIndex:   minOrdinal,
		HasMore:      hasMore,
		WorkingDir:   workingDir,
		ChangedFiles: changedFiles,
	}, true
}

func parseCodexSQLiteItem(ordinal int, itemType, itemJSON, ts string) []CodexThreadMessage {
	switch itemType {
	case "userMessage":
		var u struct {
			Content []struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				Path     string `json:"path"`
				ImageURL string `json:"imageUrl"`
				URL      string `json:"url"`
			} `json:"content"`
		}
		if json.Unmarshal([]byte(itemJSON), &u) != nil {
			return nil
		}
		var texts, images []string
		for _, c := range u.Content {
			switch c.Type {
			case "text", "input_text":
				if t := strings.TrimSpace(c.Text); t != "" {
					texts = append(texts, t)
				}
			case "localImage", "image", "input_image":
				if c.Path != "" {
					images = append(images, c.Path)
				} else if c.ImageURL != "" && len(c.ImageURL) < 400000 {
					images = append(images, c.ImageURL)
				} else if c.URL != "" && len(c.URL) < 400000 {
					images = append(images, c.URL)
				}
			}
		}
		if len(texts) == 0 && len(images) == 0 {
			return nil
		}
		return []CodexThreadMessage{{
			ID:        fmt.Sprintf("ord-%d", ordinal),
			Index:     ordinal,
			Role:      "user",
			Text:      truncateMsgText(strings.Join(texts, "\n\n"), 12000),
			Images:    images,
			Timestamp: ts,
		}}

	case "agentMessage", "plan":
		var a struct {
			Text string `json:"text"`
		}
		if json.Unmarshal([]byte(itemJSON), &a) != nil || strings.TrimSpace(a.Text) == "" {
			return nil
		}
		return []CodexThreadMessage{{
			ID:        fmt.Sprintf("ord-%d", ordinal),
			Index:     ordinal,
			Role:      "assistant",
			Text:      truncateMsgText(a.Text, 12000),
			Timestamp: ts,
		}}

	case "fileChange":
		var fc struct {
			Changes []struct {
				Path string `json:"path"`
				Kind struct {
					Type string `json:"type"`
				} `json:"kind"`
				Diff string `json:"diff"`
			} `json:"changes"`
		}
		if json.Unmarshal([]byte(itemJSON), &fc) != nil || len(fc.Changes) == 0 {
			return nil
		}
		out := make([]CodexThreadMessage, 0, len(fc.Changes))
		for idx, ch := range fc.Changes {
			fp := strings.TrimSpace(ch.Path)
			diffStr := ch.Diff
			if ch.Kind.Type == "add" && diffStr != "" && !strings.Contains(diffStr, "\n+") && !strings.HasPrefix(diffStr, "+") {
				// Codex stores newly created file content directly in `diff` without '+' prefix
				diffStr = buildSimpleEditDiff(fp, "", diffStr)
			}
			adds, dels := countDiffLines(diffStr)
			title := filepath.Base(fp)
			if title == "" || title == "." {
				title = "fileChange"
			}
			out = append(out, CodexThreadMessage{
				ID:        fmt.Sprintf("ord-%d-%d", ordinal, idx),
				Index:     ordinal,
				Role:      "diff",
				Title:     title,
				Text:      fp,
				Diff:      truncateMsgText(diffStr, 10000),
				FilePath:  fp,
				Additions: adds,
				Deletions: dels,
				Timestamp: ts,
			})
		}
		return out

	case "imageView", "imageGeneration":
		var iv struct {
			Path   string `json:"path"`
			Prompt string `json:"prompt"`
		}
		if json.Unmarshal([]byte(itemJSON), &iv) != nil || strings.TrimSpace(iv.Path) == "" {
			return nil
		}
		caption := iv.Prompt
		if caption == "" {
			caption = filepath.Base(iv.Path)
		}
		return []CodexThreadMessage{{
			ID:        fmt.Sprintf("ord-%d", ordinal),
			Index:     ordinal,
			Role:      "assistant",
			Title:     "Image",
			Text:      caption,
			Images:    []string{strings.TrimSpace(iv.Path)},
			Timestamp: ts,
		}}

	case "commandExecution":
		var ce struct {
			Command string `json:"command"`
		}
		if json.Unmarshal([]byte(itemJSON), &ce) != nil || strings.TrimSpace(ce.Command) == "" {
			return nil
		}
		return []CodexThreadMessage{{
			ID:        fmt.Sprintf("ord-%d", ordinal),
			Index:     ordinal,
			Role:      "tool",
			Title:     "Shell",
			Text:      truncateMsgText(ce.Command, 1000),
			Timestamp: ts,
		}}

	case "reasoning":
		var r struct {
			Summary []string `json:"summary"`
			Content []string `json:"content"`
		}
		if json.Unmarshal([]byte(itemJSON), &r) != nil {
			return nil
		}
		parts := append(r.Summary, r.Content...)
		joined := strings.TrimSpace(strings.Join(parts, "\n"))
		if joined == "" {
			return nil
		}
		return []CodexThreadMessage{{
			ID:        fmt.Sprintf("ord-%d", ordinal),
			Index:     ordinal,
			Role:      "reasoning",
			Title:     "Thinking",
			Text:      truncateMsgText(joined, 3000),
			Timestamp: ts,
		}}

	case "mcpToolCall":
		var mc struct {
			Server string `json:"server"`
			Tool   string `json:"tool"`
			Name   string `json:"name"`
			Query  string `json:"query"`
		}
		_ = json.Unmarshal([]byte(itemJSON), &mc)
		title := "MCP Tool"
		if mc.Server != "" && mc.Tool != "" {
			title = mc.Server + " · " + mc.Tool
		} else if mc.Tool != "" {
			title = mc.Tool
		} else if mc.Name != "" {
			title = mc.Name
		}
		return []CodexThreadMessage{{
			ID:        fmt.Sprintf("ord-%d", ordinal),
			Index:     ordinal,
			Role:      "tool",
			Title:     title,
			Text:      truncateMsgText(mc.Query, 800),
			Timestamp: ts,
		}}

	case "webSearch":
		var ws struct {
			Query string `json:"query"`
			Title string `json:"title"`
		}
		_ = json.Unmarshal([]byte(itemJSON), &ws)
		text := strings.TrimSpace(ws.Query)
		if text == "" {
			text = strings.TrimSpace(ws.Title)
		}
		if text == "" {
			return nil
		}
		return []CodexThreadMessage{{
			ID:        fmt.Sprintf("ord-%d", ordinal),
			Index:     ordinal,
			Role:      "tool",
			Title:     "Web Search",
			Text:      truncateMsgText(text, 800),
			Timestamp: ts,
		}}
	}
	return nil
}

func fetchCodexSQLiteChangedFiles(histDB, escTID string) []ThreadChangedFile {
	sql := fmt.Sprintf(`
SELECT item_json
FROM thread_items
WHERE thread_id='%s' AND item_type='fileChange'
ORDER BY rollout_ordinal DESC
LIMIT 200;`, escTID)
	raw, err := runSQLiteJSON(histDB, sql)
	if err != nil {
		return nil
	}
	var rows []struct {
		ItemJSON string `json:"item_json"`
	}
	if json.Unmarshal(raw, &rows) != nil {
		return nil
	}
	byPath := make(map[string]*ThreadChangedFile)
	var order []string
	for _, r := range rows {
		var fc struct {
			Changes []struct {
				Path string `json:"path"`
				Kind struct {
					Type string `json:"type"`
				} `json:"kind"`
				Diff string `json:"diff"`
			} `json:"changes"`
		}
		if json.Unmarshal([]byte(r.ItemJSON), &fc) != nil {
			continue
		}
		for _, ch := range fc.Changes {
			fp := strings.TrimSpace(ch.Path)
			if fp == "" {
				continue
			}
			diffStr := ch.Diff
			if ch.Kind.Type == "add" && diffStr != "" && !strings.Contains(diffStr, "\n+") && !strings.HasPrefix(diffStr, "+") {
				diffStr = buildSimpleEditDiff(fp, "", diffStr)
			}
			adds, dels := countDiffLines(diffStr)
			entry, exists := byPath[fp]
			if !exists {
				kind := ch.Kind.Type
				if kind == "" {
					kind = "update"
				}
				entry = &ThreadChangedFile{
					FilePath:   fp,
					ChangeKind: kind,
					LatestDiff: truncateMsgText(diffStr, 12000),
				}
				byPath[fp] = entry
				order = append(order, fp)
			}
			entry.Additions += adds
			entry.Deletions += dels
			entry.EditCount++
		}
	}
	out := make([]ThreadChangedFile, 0, len(order))
	for _, fp := range order {
		out = append(out, *byPath[fp])
		if len(out) >= 40 {
			break
		}
	}
	return out
}

func aggregateChangedFilesFromMessages(msgs []CodexThreadMessage) []ThreadChangedFile {
	byPath := make(map[string]*ThreadChangedFile)
	var order []string
	// Iterate newest -> oldest so LatestDiff is always the most recent edit
	for i := len(msgs) - 1; i >= 0; i-- {
		m := msgs[i]
		if m.Role != "diff" || m.FilePath == "" {
			continue
		}
		entry, exists := byPath[m.FilePath]
		if !exists {
			entry = &ThreadChangedFile{
				FilePath:   m.FilePath,
				ChangeKind: "update",
				LatestDiff: m.Diff,
			}
			byPath[m.FilePath] = entry
			order = append(order, m.FilePath)
		}
		entry.Additions += m.Additions
		entry.Deletions += m.Deletions
		entry.EditCount++
	}
	out := make([]ThreadChangedFile, 0, len(order))
	for _, fp := range order {
		out = append(out, *byPath[fp])
		if len(out) >= 40 {
			break
		}
	}
	return out
}

func truncateMsgText(s string, maxChars int) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars]) + "\n… (已截断)"
}

func countDiffLines(diff string) (additions int, deletions int) {
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "@@") {
			continue
		}
		if strings.HasPrefix(line, "+") {
			additions++
		} else if strings.HasPrefix(line, "-") {
			deletions++
		}
	}
	return
}

func buildSimpleEditDiff(filePath, oldStr, newStr string) string {
	var b strings.Builder
	if filePath != "" {
		b.WriteString("--- a/" + filePath + "\n")
		b.WriteString("+++ b/" + filePath + "\n")
	}
	if oldStr != "" {
		for _, l := range strings.Split(oldStr, "\n") {
			b.WriteString("-" + l + "\n")
		}
	}
	if newStr != "" {
		for _, l := range strings.Split(newStr, "\n") {
			b.WriteString("+" + l + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// splitMultiFilePatch splits a multi-file `apply_patch` payload into individual per-file diff messages.
func splitMultiFilePatch(patch, ts string) []CodexThreadMessage {
	lines := strings.Split(patch, "\n")
	type filePatch struct {
		path  string
		lines []string
	}
	var parts []filePatch
	var cur *filePatch
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		var newPath string
		for _, pref := range []string{"*** Update File: ", "*** Add File: ", "*** Delete File: "} {
			if strings.HasPrefix(trim, pref) {
				newPath = strings.TrimSpace(strings.TrimPrefix(trim, pref))
				break
			}
		}
		if newPath != "" {
			parts = append(parts, filePatch{path: newPath, lines: []string{line}})
			cur = &parts[len(parts)-1]
			continue
		}
		if trim == "*** Begin Patch" || trim == "*** End Patch" {
			continue
		}
		if cur != nil {
			cur.lines = append(cur.lines, line)
		}
	}
	if len(parts) == 0 {
		fp := extractFilePathFromPatch(patch)
		adds, dels := countDiffLines(patch)
		title := "apply_patch"
		if fp != "" {
			title = filepath.Base(fp)
		}
		return []CodexThreadMessage{{
			Role:      "diff",
			Title:     title,
			Text:      fp,
			Diff:      truncateMsgText(patch, 10000),
			FilePath:  fp,
			Additions: adds,
			Deletions: dels,
			Timestamp: ts,
		}}
	}
	out := make([]CodexThreadMessage, 0, len(parts))
	for _, p := range parts {
		d := strings.Join(p.lines, "\n")
		adds, dels := countDiffLines(d)
		out = append(out, CodexThreadMessage{
			Role:      "diff",
			Title:     filepath.Base(p.path),
			Text:      p.path,
			Diff:      truncateMsgText(d, 10000),
			FilePath:  p.path,
			Additions: adds,
			Deletions: dels,
			Timestamp: ts,
		})
	}
	return out
}

func extractFilePathFromPatch(patch string) string {
	for _, line := range strings.Split(patch, "\n") {
		line = strings.TrimSpace(line)
		for _, prefix := range []string{"*** Update File: ", "*** Add File: ", "*** Delete File: ", "+++ b/", "+++ "} {
			if strings.HasPrefix(line, prefix) {
				p := strings.TrimSpace(strings.TrimPrefix(line, prefix))
				if p != "" && p != "/dev/null" {
					return p
				}
			}
		}
	}
	return ""
}

// parseDSHZstdMessages natively decompresses ~/.dsh/sessions/*/*/session.v4.jsonl.zstd in pure Go!
func parseDSHZstdMessages(path string) ([]CodexThreadMessage, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()

	dec, err := zstd.NewReader(f)
	if err != nil {
		return nil, "", err
	}
	defer dec.Close()

	var msgs []CodexThreadMessage
	var workingDir string

	forEachLineFast(dec, 2*1024*1024, func(line []byte) {
		if len(line) == 0 {
			return
		}
		var env struct {
			Type string          `json:"type"`
			Time int64           `json:"time"`
			Cwd  string          `json:"cwd"`
			Data json.RawMessage `json:"data"`
		}
		if json.Unmarshal(line, &env) != nil {
			return
		}
		ts := ""
		if env.Time > 0 {
			ts = time.UnixMilli(env.Time).UTC().Format(time.RFC3339)
		}
		if env.Type == "session" && env.Cwd != "" {
			workingDir = env.Cwd
			return
		}

		switch env.Type {
		case "user/message":
			var d struct {
				Source struct {
					Kind string `json:"kind"`
				} `json:"source"`
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
					Path string `json:"path"`
					URL  string `json:"url"`
				} `json:"content"`
			}
			if json.Unmarshal(env.Data, &d) != nil {
				return
			}
			if d.Source.Kind != "" && d.Source.Kind != "user" {
				return
			}
			var texts []string
			var images []string
			for _, c := range d.Content {
				switch c.Type {
				case "text":
					if t := strings.TrimSpace(c.Text); t != "" {
						texts = append(texts, t)
					}
				case "image", "image_url":
					if c.Path != "" {
						images = append(images, c.Path)
					} else if c.URL != "" {
						images = append(images, c.URL)
					}
				}
			}
			if len(texts) > 0 || len(images) > 0 {
				msgs = append(msgs, CodexThreadMessage{
					Role:      "user",
					Text:      truncateMsgText(strings.Join(texts, "\n"), 12000),
					Images:    images,
					Timestamp: ts,
				})
			}

		case "assistant/message":
			var d struct {
				Message struct {
					Content []struct {
						Type      string `json:"type"`
						Text      string `json:"text"`
						Thinking  string `json:"thinking"`
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"content"`
				} `json:"message"`
			}
			if json.Unmarshal(env.Data, &d) != nil {
				return
			}
			var texts []string
			var thinkings []string
			for _, c := range d.Message.Content {
				switch c.Type {
				case "text":
					if t := strings.TrimSpace(c.Text); t != "" {
						texts = append(texts, t)
					}
				case "thinking", "reasoning":
					t := strings.TrimSpace(c.Thinking)
					if t == "" {
						t = strings.TrimSpace(c.Text)
					}
					if t != "" {
						thinkings = append(thinkings, t)
					}
				case "tool-call":
					toolMsgs := buildStructuredToolMessages(c.Name, c.Arguments, ts)
					msgs = append(msgs, toolMsgs...)
				}
			}
			if len(thinkings) > 0 {
				msgs = append(msgs, CodexThreadMessage{
					Role:      "reasoning",
					Title:     "Thinking",
					Text:      truncateMsgText(strings.Join(thinkings, "\n"), 4000),
					Timestamp: ts,
				})
			}
			if len(texts) > 0 {
				msgs = append(msgs, CodexThreadMessage{
					Role:      "assistant",
					Text:      truncateMsgText(strings.Join(texts, "\n\n"), 12000),
					Timestamp: ts,
				})
			}
		}
	})

	return msgs, workingDir, nil
}

func buildStructuredToolMessages(name, argsJSON, ts string) []CodexThreadMessage {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return nil
	}
	var args map[string]any
	_ = json.Unmarshal([]byte(argsJSON), &args)

	strArg := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}

	if strings.Contains(low, "patch") || strings.Contains(low, "edit") || strings.Contains(low, "replace") || strings.Contains(low, "write") {
		filePath := strArg("file_path", "path", "target_file", "filename")
		oldStr := strArg("old_string", "old_str", "old_text", "search")
		newStr := strArg("new_string", "new_str", "new_text", "replace")
		patch := strArg("patch", "diff", "input")

		if patch != "" && strings.Contains(patch, "*** Update File:") {
			return splitMultiFilePatch(patch, ts)
		}
		var diffText string
		if patch != "" && (strings.Contains(patch, "@@") || strings.Contains(patch, "\n+")) {
			diffText = truncateMsgText(patch, 10000)
			if filePath == "" {
				filePath = extractFilePathFromPatch(patch)
			}
		} else if oldStr != "" || newStr != "" {
			diffText = truncateMsgText(buildSimpleEditDiff(filePath, oldStr, newStr), 10000)
		} else if content := strArg("content", "contents"); content != "" && filePath != "" {
			diffText = truncateMsgText(buildSimpleEditDiff(filePath, "", content), 10000)
		}

		if diffText != "" {
			adds, dels := countDiffLines(diffText)
			title := name
			if filePath != "" {
				title = filepath.Base(filePath)
			}
			return []CodexThreadMessage{{
				Role:      "diff",
				Title:     title,
				Text:      filePath,
				Diff:      diffText,
				FilePath:  filePath,
				Additions: adds,
				Deletions: dels,
				Timestamp: ts,
			}}
		}
	}

	preview := strArg("command", "cmd", "file_path", "path", "pattern", "query", "url")
	if preview == "" {
		preview = strings.TrimSpace(argsJSON)
	}
	filePath := strArg("file_path", "path", "target_file")
	return []CodexThreadMessage{{
		Role:      "tool",
		Title:     name,
		Text:      truncateMsgText(preview, 1000),
		FilePath:  filePath,
		Timestamp: ts,
	}}
}

func parseCodexRolloutMessages(rolloutPath string) ([]CodexThreadMessage, string, error) {
	f, err := os.Open(rolloutPath)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()

	var msgs []CodexThreadMessage
	var workingDir string

	forEachLineFast(f, 2*1024*1024, func(line []byte) {
		if len(line) == 0 {
			return
		}
		var env struct {
			Timestamp string          `json:"timestamp"`
			Type      string          `json:"type"`
			Payload   json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(line, &env) != nil {
			return
		}
		if env.Type == "session_meta" {
			var meta struct {
				Cwd string `json:"cwd"`
			}
			if json.Unmarshal(env.Payload, &meta) == nil && meta.Cwd != "" {
				workingDir = meta.Cwd
			}
			return
		}
		if env.Type != "response_item" {
			return
		}

		var item struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Name    string `json:"name"`
			Input   string `json:"input"`
			Args    string `json:"arguments"`
			Content []struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				ImageURL string `json:"image_url"`
			} `json:"content"`
			Summary []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"summary"`
		}
		if json.Unmarshal(env.Payload, &item) != nil {
			return
		}

		switch item.Type {
		case "message":
			if item.Role != "user" && item.Role != "assistant" {
				return
			}
			var parts []string
			var images []string
			for _, c := range item.Content {
				switch c.Type {
				case "input_text", "output_text", "text":
					if t := strings.TrimSpace(c.Text); t != "" {
						parts = append(parts, t)
					}
				case "input_image":
					if c.ImageURL != "" && len(c.ImageURL) < 400000 {
						images = append(images, c.ImageURL)
					}
				}
			}
			text := strings.TrimSpace(strings.Join(parts, "\n\n"))
			if text == "" && len(images) == 0 {
				return
			}
			if item.Role == "user" {
				if strings.HasPrefix(text, "# AGENTS.md instructions") ||
					strings.HasPrefix(text, "<environment_context>") ||
					strings.HasPrefix(text, "<permissions instructions>") ||
					strings.HasPrefix(text, "<collaboration_mode>") ||
					strings.HasPrefix(text, "<skill>") {
					return
				}
			}
			msgs = append(msgs, CodexThreadMessage{
				Role:      item.Role,
				Text:      truncateMsgText(text, 12000),
				Images:    images,
				Timestamp: env.Timestamp,
			})

		case "reasoning":
			var parts []string
			for _, s := range item.Summary {
				if t := strings.TrimSpace(s.Text); t != "" {
					parts = append(parts, t)
				}
			}
			if len(parts) > 0 {
				msgs = append(msgs, CodexThreadMessage{
					Role:      "reasoning",
					Title:     "Thinking",
					Text:      truncateMsgText(strings.Join(parts, "\n"), 3000),
					Timestamp: env.Timestamp,
				})
			}

		case "function_call", "custom_tool_call":
			rawArgs := item.Args
			if rawArgs == "" {
				rawArgs = item.Input
			}
			if item.Name == "apply_patch" && item.Input != "" {
				msgs = append(msgs, splitMultiFilePatch(item.Input, env.Timestamp)...)
			} else {
				msgs = append(msgs, buildStructuredToolMessages(item.Name, rawArgs, env.Timestamp)...)
			}
		}
	})

	return msgs, workingDir, nil
}

func parseClaudeJSONLMessages(path string) ([]CodexThreadMessage, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()

	var msgs []CodexThreadMessage
	var workingDir string

	forEachLineFast(f, 2*1024*1024, func(line []byte) {
		if len(line) == 0 {
			return
		}
		var row struct {
			Type      string `json:"type"`
			Cwd       string `json:"cwd"`
			Timestamp string `json:"timestamp"`
			Message   struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &row) != nil {
			return
		}
		if row.Cwd != "" && workingDir == "" {
			workingDir = row.Cwd
		}
		role := row.Message.Role
		if role == "" {
			role = row.Type
		}
		if role != "user" && role != "assistant" {
			return
		}
		var asStr string
		if json.Unmarshal(row.Message.Content, &asStr) == nil {
			t := strings.TrimSpace(asStr)
			if t == "" || strings.HasPrefix(t, "<command-") || strings.HasPrefix(t, "<local-command") {
				return
			}
			msgs = append(msgs, CodexThreadMessage{
				Role:      role,
				Text:      truncateMsgText(t, 12000),
				Timestamp: row.Timestamp,
			})
			return
		}
		var blocks []struct {
			Type     string          `json:"type"`
			Text     string          `json:"text"`
			Thinking string          `json:"thinking"`
			Name     string          `json:"name"`
			Input    json.RawMessage `json:"input"`
			Source   struct {
				Type      string `json:"type"`
				MediaType string `json:"media_type"`
				Data      string `json:"data"`
			} `json:"source"`
		}
		if json.Unmarshal(row.Message.Content, &blocks) != nil {
			return
		}
		var texts []string
		var images []string
		for _, b := range blocks {
			switch b.Type {
			case "text", "input_text", "output_text":
				if t := strings.TrimSpace(b.Text); t != "" {
					texts = append(texts, t)
				}
			case "image":
				if b.Source.Type == "base64" && b.Source.Data != "" && len(b.Source.Data) < 400000 {
					mime := b.Source.MediaType
					if mime == "" {
						mime = "image/png"
					}
					images = append(images, "data:"+mime+";base64,"+b.Source.Data)
				}
			case "thinking":
				if t := strings.TrimSpace(b.Thinking); t != "" {
					msgs = append(msgs, CodexThreadMessage{
						Role:      "reasoning",
						Title:     "Thinking",
						Text:      truncateMsgText(t, 3000),
						Timestamp: row.Timestamp,
					})
				}
			case "tool_use":
				msgs = append(msgs, buildStructuredToolMessages(b.Name, string(b.Input), row.Timestamp)...)
			}
		}
		if len(texts) > 0 || len(images) > 0 {
			joined := strings.Join(texts, "\n\n")
			if role == "user" && (strings.HasPrefix(joined, "<command-") || strings.HasPrefix(joined, "<local-command")) {
				return
			}
			msgs = append(msgs, CodexThreadMessage{
				Role:      role,
				Text:      truncateMsgText(joined, 12000),
				Images:    images,
				Timestamp: row.Timestamp,
			})
		}
	})

	return msgs, workingDir, nil
}

// queueCodexDesktopMessage pushes a live prompt into an existing Codex Desktop App thread via
// `codex queue --resume --thread <THREAD> --message <TEXT>`.
func queueCodexDesktopMessage(ctx context.Context, threadID, prompt string) (string, error) {
	tid := strings.TrimSpace(threadID)
	msg := strings.TrimSpace(prompt)
	if tid == "" || msg == "" {
		return "", errors.New("thread_id and text are required")
	}
	if strings.HasPrefix(tid, "-") {
		return "", errors.New("invalid thread_id")
	}
	if strings.HasPrefix(tid, "claude:") || strings.HasPrefix(tid, "session-") || strings.HasPrefix(tid, "dsh:") {
		return "", errors.New("queue_message is only supported for Codex Desktop threads")
	}
	bin := resolveCodexBinary()
	if bin == "" {
		return "", errors.New("codex CLI not found on Mac")
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "queue", "--resume", "--thread", tid, "--message", msg)
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return detail, fmt.Errorf("%v: %s", err, detail)
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}
