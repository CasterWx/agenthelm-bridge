package server

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agenthelm/bridge/internal/parser"
	"github.com/agenthelm/bridge/internal/protocol"
)

// HostTelemetry carries lightweight, read-only local workstation hardware & live status for the mobile deck.
type HostTelemetry struct {
	BatteryPercent int     `json:"battery_percent"` // -1 if desktop/unavailable
	IsCharging     bool    `json:"is_charging"`
	CPUCount       int     `json:"cpu_count"`
	Load1m         float64 `json:"load_1m"`
	OSVersion      string  `json:"os_version"`
	HWModel        string  `json:"hw_model"`       // e.g. "Mac15,6", "MacBookPro18,1", "Mac14,13"
	DeviceKind     string  `json:"device_kind"`    // "macbook" | "macstudio" | "macmini" | "imac" | "macpro" | "linux"
	ChipName       string  `json:"chip_name"`      // e.g. "Apple M3 Pro"
	MemoryGB       int     `json:"memory_gb"`      // e.g. 36
	UptimeSeconds  int64   `json:"uptime_seconds"` // host uptime in seconds
	KeepAwake      bool    `json:"keep_awake"`     // true while caffeinate sleep guard is active
}

// GitChangedFile represents a single modified/untracked file in the local repository.
type GitChangedFile struct {
	Path      string `json:"path"`
	Status    string `json:"status"` // M | A | D | R | ??
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
}

// GitCommitEntry represents a recent commit in the repository log.
type GitCommitEntry struct {
	Hash         string `json:"hash"`
	Message      string `json:"message"`
	Author       string `json:"author"`
	RelativeTime string `json:"relative_time"`
}

// GitWorkspaceStatus describes the live Git state + recent commits of a project directory on the host.
type GitWorkspaceStatus struct {
	IsGitRepo      bool             `json:"is_git_repo"`
	WorkingDir     string           `json:"working_dir"`
	RepoName       string           `json:"repo_name"`
	Branch         string           `json:"branch"`
	Ahead          int              `json:"ahead"`
	Behind         int              `json:"behind"`
	TotalAdditions int              `json:"total_additions"`
	TotalDeletions int              `json:"total_deletions"`
	Files          []GitChangedFile `json:"files"`
	RecentCommits  []GitCommitEntry `json:"recent_commits,omitempty"`
}

// ListeningPort describes a local TCP port listening on the paired Mac (dev servers, databases, bridge).
type ListeningPort struct {
	Port    int    `json:"port"`
	Process string `json:"process"`
	PID     int    `json:"pid"`
	Address string `json:"address"`
}

var (
	pmsetPctRe  = regexp.MustCompile(`(\d+)%`)
	loadAvgRe   = regexp.MustCompile(`\{\s*([0-9.]+)`)
	aheadRe     = regexp.MustCompile(`ahead (\d+)`)
	behindRe    = regexp.MustCompile(`behind (\d+)`)
	boottimeRe  = regexp.MustCompile(`sec\s*=\s*(\d+)`)
	lsofPortRe  = regexp.MustCompile(`:(\d+)$`)

	staticHWOnce   sync.Once
	staticHWModel  string
	staticDevKind  string
	staticChipName string
	staticMemoryGB int
	staticOSVer    string
)

func loadStaticHardwareInfo() {
	staticHWOnce.Do(func() {
		staticOSVer = runtime.GOOS
		staticDevKind = "linux"
		if runtime.GOOS != "darwin" {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()

		if out, err := exec.CommandContext(ctx, "sysctl", "-n", "hw.model").Output(); err == nil {
			staticHWModel = strings.TrimSpace(string(out))
		}
		if out, err := exec.CommandContext(ctx, "sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
			staticChipName = strings.TrimSpace(string(out))
		}
		if out, err := exec.CommandContext(ctx, "sysctl", "-n", "hw.memsize").Output(); err == nil {
			if bytes, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); err == nil {
				staticMemoryGB = int(bytes / (1024 * 1024 * 1024))
			}
		}
		if out, err := exec.CommandContext(ctx, "sw_vers", "-productVersion").Output(); err == nil {
			v := strings.TrimSpace(string(out))
			if v != "" {
				staticOSVer = "macOS " + v
			}
		}
		staticDevKind = inferMacDeviceKind(staticHWModel, ctx)
	})
}

func inferMacDeviceKind(hwModel string, ctx context.Context) string {
	lower := strings.ToLower(hwModel)
	switch {
	case strings.Contains(lower, "macbook"):
		return "macbook"
	case strings.Contains(lower, "imac"):
		return "imac"
	case strings.Contains(lower, "macmini"):
		return "macmini"
	case strings.Contains(lower, "macpro"):
		return "macpro"
	case strings.Contains(lower, "macstudio"):
		return "macstudio"
	}
	// Modern Apple Silicon uses "Mac14,x" / "Mac15,x" / "Mac16,x": check battery presence or marketing name
	if out, err := exec.CommandContext(ctx, "scutil", "--get", "ComputerName").Output(); err == nil {
		cn := strings.ToLower(string(out))
		switch {
		case strings.Contains(cn, "studio"):
			return "macstudio"
		case strings.Contains(cn, "mini"):
			return "macmini"
		case strings.Contains(cn, "imac"):
			return "imac"
		case strings.Contains(cn, "macbook") || strings.Contains(cn, "air") || strings.Contains(cn, "pro"):
			return "macbook"
		}
	}
	return "macbook"
}

func collectHostTelemetry() HostTelemetry {
	loadStaticHardwareInfo()

	t := HostTelemetry{
		BatteryPercent: -1,
		CPUCount:       runtime.NumCPU(),
		OSVersion:      staticOSVer,
		HWModel:        staticHWModel,
		DeviceKind:     staticDevKind,
		ChipName:       staticChipName,
		MemoryGB:       staticMemoryGB,
	}
	if runtime.GOOS != "darwin" {
		return t
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	if out, err := exec.CommandContext(ctx, "pmset", "-g", "batt").Output(); err == nil {
		s := string(out)
		if m := pmsetPctRe.FindStringSubmatch(s); len(m) == 2 {
			if pct, err := strconv.Atoi(m[1]); err == nil {
				t.BatteryPercent = pct
			}
		}
		lower := strings.ToLower(s)
		t.IsCharging = strings.Contains(lower, "ac power") || strings.Contains(lower, "charging;") || strings.Contains(lower, "charged")
	}

	if out, err := exec.CommandContext(ctx, "sysctl", "-n", "vm.loadavg").Output(); err == nil {
		if m := loadAvgRe.FindStringSubmatch(string(out)); len(m) == 2 {
			if v, err := strconv.ParseFloat(m[1], 64); err == nil {
				t.Load1m = v
			}
		}
	}

	if out, err := exec.CommandContext(ctx, "sysctl", "-n", "kern.boottime").Output(); err == nil {
		if m := boottimeRe.FindStringSubmatch(string(out)); len(m) == 2 {
			if bootSec, err := strconv.ParseInt(m[1], 10, 64); err == nil {
				now := time.Now().Unix()
				if now > bootSec {
					t.UptimeSeconds = now - bootSec
				}
			}
		}
	}
	return t
}

func collectGitWorkspaceStatus(dir string) GitWorkspaceStatus {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	res := GitWorkspaceStatus{
		WorkingDir: cleanDir,
		RepoName:   filepath.Base(cleanDir),
	}
	if cleanDir == "" {
		return res
	}
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()

	out, err := exec.CommandContext(ctx, "git", "-c", "core.quotepath=false", "-C", cleanDir, "status", "--porcelain=v1", "-b").Output()
	if err != nil {
		return res
	}
	res.IsGitRepo = true

	// Parse numstat for unstaged + staged line counts
	stats := make(map[string][2]int)
	for _, args := range [][]string{
		{"-c", "core.quotepath=false", "-C", cleanDir, "diff", "--numstat"},
		{"-c", "core.quotepath=false", "-C", cleanDir, "diff", "--cached", "--numstat"},
	} {
		if ns, err := exec.CommandContext(ctx, "git", args...).Output(); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(ns)), "\n") {
				parts := strings.Split(line, "\t")
				if len(parts) < 3 {
					continue
				}
				add, _ := strconv.Atoi(parts[0])
				del, _ := strconv.Atoi(parts[1])
				p := parts[2]
				cur := stats[p]
				stats[p] = [2]int{cur[0] + add, cur[1] + del}
			}
		}
	}

	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if i == 0 && strings.HasPrefix(line, "## ") {
			hdr := strings.TrimPrefix(line, "## ")
			if idx := strings.Index(hdr, "..."); idx >= 0 {
				res.Branch = strings.TrimSpace(hdr[:idx])
			} else if idx := strings.Index(hdr, " "); idx >= 0 {
				res.Branch = strings.TrimSpace(hdr[:idx])
			} else {
				res.Branch = strings.TrimSpace(hdr)
			}
			if m := aheadRe.FindStringSubmatch(hdr); len(m) == 2 {
				res.Ahead, _ = strconv.Atoi(m[1])
			}
			if m := behindRe.FindStringSubmatch(hdr); len(m) == 2 {
				res.Behind, _ = strconv.Atoi(m[1])
			}
			continue
		}
		if len(line) < 4 {
			continue
		}
		code := strings.TrimSpace(line[:2])
		if code == "" {
			code = "M"
		}
		path := strings.TrimSpace(line[3:])
		if idx := strings.Index(path, " -> "); idx >= 0 {
			path = strings.TrimSpace(path[idx+4:])
		}
		path = strings.Trim(path, `"`)
		st := stats[path]
		res.TotalAdditions += st[0]
		res.TotalDeletions += st[1]
		res.Files = append(res.Files, GitChangedFile{
			Path:      path,
			Status:    code,
			Additions: st[0],
			Deletions: st[1],
		})
		if len(res.Files) >= 60 {
			break
		}
	}

	// Recent commits (last 10)
	if logOut, err := exec.CommandContext(ctx, "git", "-C", cleanDir, "log", "-n", "10", "--pretty=format:%h\x1f%s\x1f%an\x1f%ar").Output(); err == nil {
		for _, row := range strings.Split(strings.TrimSpace(string(logOut)), "\n") {
			parts := strings.Split(row, "\x1f")
			if len(parts) < 4 {
				continue
			}
			res.RecentCommits = append(res.RecentCommits, GitCommitEntry{
				Hash:         strings.TrimSpace(parts[0]),
				Message:      strings.TrimSpace(parts[1]),
				Author:       strings.TrimSpace(parts[2]),
				RelativeTime: strings.TrimSpace(parts[3]),
			})
		}
	}
	return res
}

func collectGitFileDiff(dir, filePath string) *protocol.DiffFile {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	cleanPath := strings.TrimSpace(filePath)
	if cleanDir == "" || cleanPath == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()

	var raw []byte
	if out, err := exec.CommandContext(ctx, "git", "-c", "core.quotepath=false", "-C", cleanDir, "diff", "HEAD", "--", cleanPath).Output(); err == nil && len(out) > 0 {
		raw = out
	} else if out, err := exec.CommandContext(ctx, "git", "-c", "core.quotepath=false", "-C", cleanDir, "diff", "--cached", "--", cleanPath).Output(); err == nil && len(out) > 0 {
		raw = out
	} else if out, err := exec.CommandContext(ctx, "git", "-c", "core.quotepath=false", "-C", cleanDir, "diff", "--", cleanPath).Output(); err == nil && len(out) > 0 {
		raw = out
	}
	if len(raw) == 0 {
		// Handle untracked (`??`) new files by synthesizing a unified diff from the file contents.
		absTarget := filepath.Join(cleanDir, cleanPath)
		if rel, err := filepath.Rel(cleanDir, absTarget); err == nil && !strings.HasPrefix(rel, "..") {
			if st, err := os.Stat(absTarget); err == nil && !st.IsDir() && st.Size() <= 48*1024 {
				if content, err := os.ReadFile(absTarget); err == nil {
					text := string(content)
					if !strings.ContainsRune(text, '\x00') {
						fileLines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
						if len(fileLines) == 1 && fileLines[0] == "" {
							fileLines = nil
						}
						var sb strings.Builder
						sb.WriteString(fmt.Sprintf("diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n", cleanPath, cleanPath, cleanPath, len(fileLines)))
						for _, ln := range fileLines {
							sb.WriteString("+" + ln + "\n")
						}
						raw = []byte(sb.String())
					}
				}
			}
		}
	}
	if len(raw) == 0 {
		return nil
	}
	diffs := parser.ExtractUnifiedDiffs(string(raw))
	if len(diffs) == 0 {
		return nil
	}
	d := diffs[0]
	if d.FilePath == "" {
		d.FilePath = cleanPath
	}
	return &d
}

// collectListeningPorts returns active local TCP listening ports (dev servers, databases, bridges).
func collectListeningPorts() []ListeningPort {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	out, err := exec.CommandContext(ctx, "lsof", "-iTCP", "-sTCP:LISTEN", "-P", "-n").Output()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var ports []ListeningPort
	lines := strings.Split(string(out), "\n")
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		procName := fields[0]
		pid, _ := strconv.Atoi(fields[1])
		// Find the field containing ":<port>" (usually second-to-last before "(LISTEN)")
		addrField := fields[len(fields)-2]
		if !strings.Contains(addrField, ":") {
			addrField = fields[len(fields)-1]
		}
		m := lsofPortRe.FindStringSubmatch(addrField)
		if len(m) != 2 {
			continue
		}
		portNum, err := strconv.Atoi(m[1])
		if err != nil || portNum <= 0 {
			continue
		}
		// Skip macOS internal ControlCenter / AirPlay / rapportd noise unless user-facing
		lowerProc := strings.ToLower(procName)
		if lowerProc == "rapportd" || lowerProc == "controlce" || lowerProc == "sharingd" || lowerProc == "identitys" {
			continue
		}
		key := fmt.Sprintf("%d:%s", portNum, procName)
		if seen[key] {
			continue
		}
		seen[key] = true
		ports = append(ports, ListeningPort{
			Port:    portNum,
			Process: procName,
			PID:     pid,
			Address: addrField,
		})
	}
	sort.Slice(ports, func(i, j int) bool {
		return ports[i].Port < ports[j].Port
	})
	if len(ports) > 40 {
		ports = ports[:40]
	}
	return ports
}

// ProcessMetric represents a top CPU-consuming process on the host workstation (read-only).
type ProcessMetric struct {
	PID     int     `json:"pid"`
	CPU     float64 `json:"cpu"`
	Command string  `json:"command"`
}

// SystemMonitorSnapshot provides lightweight live host resource telemetry (read-only).
type SystemMonitorSnapshot struct {
	Telemetry   HostTelemetry   `json:"telemetry"`
	DiskFreeGB  int             `json:"disk_free_gb"`
	DiskTotalGB int             `json:"disk_total_gb"`
	TopProcs    []ProcessMetric `json:"top_procs"`
}

func collectSystemMonitor(base HostTelemetry) SystemMonitorSnapshot {
	snap := SystemMonitorSnapshot{Telemetry: base}
	if runtime.GOOS != "darwin" {
		return snap
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Free & total disk GB on root volume
	if out, err := exec.CommandContext(ctx, "df", "-g", "/").Output(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) >= 2 {
			fields := strings.Fields(lines[1])
			if len(fields) >= 4 {
				snap.DiskTotalGB, _ = strconv.Atoi(fields[1])
				snap.DiskFreeGB, _ = strconv.Atoi(fields[3])
			}
		}
	}

	// Top 6 CPU processes
	if out, err := exec.CommandContext(ctx, "ps", "-Ao", "pid,pcpu,comm", "-r").Output(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		for i, line := range lines {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			pid, _ := strconv.Atoi(fields[0])
			cpu, _ := strconv.ParseFloat(fields[1], 64)
			cmdPath := strings.Join(fields[2:], " ")
			cmdName := filepath.Base(cmdPath)
			if cmdName == "" || cmdName == "ps" {
				continue
			}
			snap.TopProcs = append(snap.TopProcs, ProcessMetric{
				PID:     pid,
				CPU:     cpu,
				Command: cmdName,
			})
			if len(snap.TopProcs) >= 6 {
				break
			}
		}
	}
	return snap
}
