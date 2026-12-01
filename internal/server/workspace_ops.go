package server

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// WorkspaceFileEntry describes a single file or directory inside a workspace project.
type WorkspaceFileEntry struct {
	Name      string `json:"name"`
	RelPath   string `json:"rel_path"`
	IsDir     bool   `json:"is_dir"`
	SizeBytes int64  `json:"size_bytes"`
}

// WorkspaceTreeResult lists immediate entries of a workspace subfolder.
type WorkspaceTreeResult struct {
	WorkingDir string               `json:"working_dir"`
	RelPath    string               `json:"rel_path"`
	Entries    []WorkspaceFileEntry `json:"entries"`
}

// WorkspaceFileContent holds a safely capped UTF-8 text preview of a workspace file.
type WorkspaceFileContent struct {
	WorkingDir string `json:"working_dir"`
	RelPath    string `json:"rel_path"`
	Content    string `json:"content"`
	SizeBytes  int64  `json:"size_bytes"`
	LineCount  int    `json:"line_count"`
	Truncated  bool   `json:"truncated"`
	IsBinary   bool   `json:"is_binary"`
}

var ignoredTreeDirs = map[string]bool{
	".git":          true,
	"node_modules":  true,
	".build":        true,
	".build-sim":    true,
	".build-device": true,
	"DerivedData":   true,
	".next":         true,
	"dist":          true,
	"target":        true,
	"__pycache__":   true,
	".DS_Store":     true,
}

func resolveSafeSubpath(baseDir, relPath string) (string, string, error) {
	absBase, err := filepath.Abs(filepath.Clean(strings.TrimSpace(baseDir)))
	if err != nil || absBase == "" {
		return "", "", errors.New("invalid base directory")
	}
	cleanRel := filepath.Clean(strings.TrimPrefix(strings.TrimSpace(relPath), "/"))
	if cleanRel == "." {
		cleanRel = ""
	}
	target := absBase
	if cleanRel != "" {
		target = filepath.Join(absBase, cleanRel)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", "", err
	}
	// Block path traversal outside workspace root
	if absTarget != absBase && !strings.HasPrefix(absTarget, absBase+string(os.PathSeparator)) {
		return "", "", errors.New("path outside workspace")
	}
	relOut, err := filepath.Rel(absBase, absTarget)
	if err != nil || relOut == "." {
		relOut = ""
	}
	return absBase, absTarget, nil
}

func listWorkspaceTree(baseDir, relPath string) (WorkspaceTreeResult, error) {
	absBase, absTarget, err := resolveSafeSubpath(baseDir, relPath)
	if err != nil {
		return WorkspaceTreeResult{}, err
	}
	cleanRel, _ := filepath.Rel(absBase, absTarget)
	if cleanRel == "." {
		cleanRel = ""
	}
	dirEntries, err := os.ReadDir(absTarget)
	if err != nil {
		return WorkspaceTreeResult{}, err
	}
	entries := make([]WorkspaceFileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		if ignoredTreeDirs[name] {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		entryRel := name
		if cleanRel != "" {
			entryRel = filepath.ToSlash(filepath.Join(cleanRel, name))
		}
		entries = append(entries, WorkspaceFileEntry{
			Name:      name,
			RelPath:   entryRel,
			IsDir:     de.IsDir(),
			SizeBytes: info.Size(),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	if len(entries) > 150 {
		entries = entries[:150]
	}
	return WorkspaceTreeResult{
		WorkingDir: absBase,
		RelPath:    filepath.ToSlash(cleanRel),
		Entries:    entries,
	}, nil
}

func readWorkspaceFile(baseDir, relPath string) (WorkspaceFileContent, error) {
	// Strip optional :line or :line:col suffix if passed from terminal reference (up to 2 trailing :digits segments)
	cleanedInput := strings.TrimSpace(relPath)
	for stripPass := 0; stripPass < 2; stripPass++ {
		idx := strings.LastIndex(cleanedInput, ":")
		if idx <= 0 {
			break
		}
		suffix := cleanedInput[idx+1:]
		allDigits := len(suffix) > 0
		for _, r := range suffix {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if !allDigits {
			break
		}
		cleanedInput = cleanedInput[:idx]
	}

	absBase, absTarget, err := resolveSafeSubpath(baseDir, cleanedInput)
	if err != nil {
		return WorkspaceFileContent{}, err
	}
	info, err := os.Stat(absTarget)
	if err != nil {
		// Smart suffix/basename lookup within workspace when terminal output prints short paths (e.g. "SessionStreamView.swift")
		if found, ok := findWorkspaceFileBySuffix(absBase, cleanedInput); ok {
			absTarget = found
			info, err = os.Stat(absTarget)
		}
		if err != nil {
			return WorkspaceFileContent{}, err
		}
	}
	if info.IsDir() {
		return WorkspaceFileContent{}, errors.New("path is a directory")
	}
	const maxBytes = 64 * 1024
	f, err := os.Open(absTarget)
	if err != nil {
		return WorkspaceFileContent{}, err
	}
	defer f.Close()

	buf := make([]byte, maxBytes+1)
	n, _ := f.Read(buf)
	data := buf[:n]
	truncated := n > maxBytes || info.Size() > maxBytes
	if n > maxBytes {
		data = buf[:maxBytes]
	}
	cleanRel, _ := filepath.Rel(absBase, absTarget)
	if bytes.IndexByte(data, 0) >= 0 {
		return WorkspaceFileContent{
			WorkingDir: absBase,
			RelPath:    filepath.ToSlash(cleanRel),
			SizeBytes:  info.Size(),
			IsBinary:   true,
		}, nil
	}
	text := string(data)
	lines := strings.Count(text, "\n") + 1
	return WorkspaceFileContent{
		WorkingDir: absBase,
		RelPath:    filepath.ToSlash(cleanRel),
		Content:    text,
		SizeBytes:  info.Size(),
		LineCount:  lines,
		Truncated:  truncated,
		IsBinary:   false,
	}, nil
}

// findWorkspaceFileBySuffix safely resolves a basename or partial relative path inside absBase.
func findWorkspaceFileBySuffix(absBase, query string) (string, bool) {
	want := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(query), "./"))
	if want == "" || strings.Contains(want, "..") {
		return "", false
	}
	wantBase := filepath.Base(want)
	var suffixMatch string
	var baseMatch string
	visited := 0
	const maxVisited = 3500

	_ = filepath.WalkDir(absBase, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != absBase && ignoredTreeDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		visited++
		if visited > maxVisited {
			return filepath.SkipAll
		}
		if d.Name() != wantBase {
			return nil
		}
		rel, rerr := filepath.Rel(absBase, path)
		if rerr != nil {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		if slashRel == want || strings.HasSuffix(slashRel, "/"+want) {
			suffixMatch = path
			return filepath.SkipAll
		}
		if baseMatch == "" {
			baseMatch = path
		}
		return nil
	})

	if suffixMatch != "" {
		return suffixMatch, true
	}
	if baseMatch != "" {
		return baseMatch, true
	}
	return "", false
}

func getMacClipboard() (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("clipboard sync supported on macOS")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "pbpaste").Output()
	if err != nil {
		return "", err
	}
	const maxClip = 64 * 1024
	if len(out) > maxClip {
		out = out[:maxClip]
	}
	return string(out), nil
}

func setMacClipboard(text string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("clipboard sync supported on macOS")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pbcopy")
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}
