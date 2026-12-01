package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	kwUsage          = []byte(`"usage"`)
	kwToolUse        = []byte(`"tool_use"`)
	kwTokenUsageRec  = []byte(`"token_usage_record"`)
	kwTokenCount     = []byte(`"token_count"`)
	kwSessionMeta    = []byte(`"session_meta"`)
	kwThreadSettings = []byte(`"thread_settings_applied"`)
	kwTurnContext    = []byte(`"turn_context"`)
	kwCustomToolCall = []byte(`"custom_tool_call"`)
	kwFunctionCall   = []byte(`"function_call"`)
)

// DailyUsageBucket represents a single time-series bar (hourly, 2h, 12h, daily, or 2-day depending on window).
type DailyUsageBucket struct {
	Date            string  `json:"date"`
	Label           string  `json:"label"`
	InputTokens     int64   `json:"input_tokens"`
	OutputTokens    int64   `json:"output_tokens"`
	CacheReadTokens int64   `json:"cache_read_tokens"`
	TotalTokens     int64   `json:"total_tokens"`
	Turns           int     `json:"turns"`
	EstimatedUSD    float64 `json:"estimated_usd"`
}

// ModelUsageStat aggregates usage for a specific LLM model.
type ModelUsageStat struct {
	Model           string  `json:"model"`
	Harness         string  `json:"harness"`
	InputTokens     int64   `json:"input_tokens"`
	OutputTokens    int64   `json:"output_tokens"`
	CacheReadTokens int64   `json:"cache_read_tokens"`
	ReasoningTokens int64   `json:"reasoning_tokens"`
	TotalTokens     int64   `json:"total_tokens"`
	Turns           int     `json:"turns"`
	EstimatedUSD    float64 `json:"estimated_usd"`
}

// HarnessUsageStat aggregates usage per coding harness (Claude Code, Codex CLI, DeepSeek Harness, Gemini CLI).
type HarnessUsageStat struct {
	Harness      string  `json:"harness"`
	DisplayName  string  `json:"display_name"`
	TotalTokens  int64   `json:"total_tokens"`
	Turns        int     `json:"turns"`
	Sessions     int     `json:"sessions"`
	EstimatedUSD float64 `json:"estimated_usd"`
}

// ProjectUsageStat aggregates usage per repository/workspace directory.
type ProjectUsageStat struct {
	Project      string  `json:"project"`
	TotalTokens  int64   `json:"total_tokens"`
	Turns        int     `json:"turns"`
	EstimatedUSD float64 `json:"estimated_usd"`
}

// DailyTokenUsage aggregates real local Claude Code, Codex CLI, DeepSeek Harness & Gemini CLI token usage.
type DailyTokenUsage struct {
	WindowDays       int                `json:"window_days"`
	WindowHours      int                `json:"window_hours"`
	InputTokens      int64              `json:"input_tokens"`
	OutputTokens     int64              `json:"output_tokens"`
	CacheReadTokens  int64              `json:"cache_read_tokens"`
	CacheWriteTokens int64              `json:"cache_write_tokens"`
	ReasoningTokens  int64              `json:"reasoning_tokens"`
	TotalTokens      int64              `json:"total_tokens"`
	CacheHitRate     float64            `json:"cache_hit_rate"`
	TurnsToday        int                `json:"turns_today"`
	SessionsToday     int                `json:"sessions_today"`
	ToolCallsCount    int                `json:"tool_calls_count"`
	EstimatedUSD      float64            `json:"estimated_usd"`
	TodayEstimatedUSD float64            `json:"today_estimated_usd"`
	CacheSavingsUSD   float64            `json:"cache_savings_usd"`
	DailySeries      []DailyUsageBucket `json:"daily_series"`
	ByModel          []ModelUsageStat   `json:"by_model"`
	ByHarness        []HarnessUsageStat `json:"by_harness"`
	ByProject        []ProjectUsageStat `json:"by_project"`
}

// Persistent per-file hourly rollup index (~/.agenthelm/usage_index_v2.json).
type hourlyUsageRollup struct {
	HourUnix    int64   `json:"h"`
	Harness     string  `json:"k"`
	HarnessName string  `json:"n"`
	Model       string  `json:"m"`
	Project     string  `json:"p"`
	UncachedIn  int64   `json:"in"`
	Output      int64   `json:"out"`
	CacheRead   int64   `json:"cr"`
	CacheWrite  int64   `json:"cw"`
	Reasoning   int64   `json:"r"`
	Turns       int     `json:"t"`
	ToolCalls   int     `json:"tc"`
	DirectUSD   float64 `json:"usd,omitempty"`
}

type indexedUsageFile struct {
	Size    int64               `json:"sz"`
	ModUnix int64               `json:"mt"`
	Rollups []hourlyUsageRollup `json:"rs"`
}

type usageDiskIndex struct {
	Version int                         `json:"version"`
	Files   map[string]indexedUsageFile `json:"files"`
}

var (
	usageIndexMu     sync.Mutex
	usageIndexLoaded bool
	usageIndexData   = usageDiskIndex{Version: 3, Files: map[string]indexedUsageFile{}}
	usageScanOnce    sync.Once
)

func usageIndexFilePath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".agenthelm", "usage_index_v3.json")
}

func loadUsageIndexLocked() {
	if usageIndexLoaded {
		return
	}
	usageIndexLoaded = true
	p := usageIndexFilePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return
	}
	var idx usageDiskIndex
	if json.Unmarshal(raw, &idx) == nil && idx.Version == 3 && idx.Files != nil {
		usageIndexData = idx
	}
}

func saveUsageIndexSnapshot(snapshot map[string]indexedUsageFile) {
	p := usageIndexFilePath()
	if p == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	payload := usageDiskIndex{Version: 3, Files: snapshot}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

// WarmUsageIndexAsync pre-warms the 30-day usage index in the background at daemon startup
// so the very first request from iPhone returns in < 5ms even with gigabytes of local logs.
func WarmUsageIndexAsync() {
	usageScanOnce.Do(func() {
		go func() {
			_ = collectTokenUsageHours(30 * 24)
		}()
	})
}

type modelPricing struct {
	inPerM         float64
	outPerM        float64
	cacheReadPerM  float64
	cacheWritePerM float64
}

func pricingForModel(model string) modelPricing {
	low := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(low, "opus"):
		return modelPricing{inPerM: 15.0, outPerM: 75.0, cacheReadPerM: 1.50, cacheWritePerM: 18.75}
	case strings.Contains(low, "haiku"):
		return modelPricing{inPerM: 0.80, outPerM: 4.0, cacheReadPerM: 0.08, cacheWritePerM: 1.0}
	case strings.Contains(low, "deepseek"):
		return modelPricing{inPerM: 0.28, outPerM: 0.42, cacheReadPerM: 0.028, cacheWritePerM: 0.28}
	case strings.Contains(low, "gemini") && strings.Contains(low, "flash"):
		return modelPricing{inPerM: 0.15, outPerM: 0.60, cacheReadPerM: 0.0375, cacheWritePerM: 0.15}
	case strings.Contains(low, "gemini"):
		return modelPricing{inPerM: 1.25, outPerM: 10.0, cacheReadPerM: 0.31, cacheWritePerM: 1.25}
	case strings.Contains(low, "gpt-5") || strings.Contains(low, "gpt-6") || strings.Contains(low, "codex") || strings.Contains(low, "o3") || strings.Contains(low, "o4"):
		return modelPricing{inPerM: 2.50, outPerM: 10.0, cacheReadPerM: 0.25, cacheWritePerM: 2.50}
	default:
		return modelPricing{inPerM: 3.0, outPerM: 15.0, cacheReadPerM: 0.30, cacheWritePerM: 3.75}
	}
}

func calcUsageCost(model string, uncachedIn, out, cacheRead, cacheWrite int64) (cost float64, cacheSavings float64) {
	p := pricingForModel(model)
	cost = (float64(uncachedIn)/1_000_000.0)*p.inPerM +
		(float64(out)/1_000_000.0)*p.outPerM +
		(float64(cacheRead)/1_000_000.0)*p.cacheReadPerM +
		(float64(cacheWrite)/1_000_000.0)*p.cacheWritePerM
	if cacheRead > 0 && p.inPerM > p.cacheReadPerM {
		cacheSavings = (float64(cacheRead) / 1_000_000.0) * (p.inPerM - p.cacheReadPerM)
	}
	return cost, cacheSavings
}

func parseRecordTime(ts string, fallback time.Time) time.Time {
	if ts == "" {
		return fallback
	}
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.Local()
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.Local()
	}
	return fallback
}

func cleanProjectName(cwd, fallbackDir string) string {
	p := strings.TrimSpace(cwd)
	if p != "" {
		base := filepath.Base(p)
		if base != "" && base != "." && base != "/" {
			return base
		}
	}
	if fallbackDir != "" {
		parts := strings.Split(strings.Trim(fallbackDir, "-"), "-")
		if len(parts) > 0 {
			last := parts[len(parts)-1]
			if last != "" {
				return last
			}
		}
	}
	return "workspace"
}

// forEachLineFast streams lines from r without ever failing on lines > 8MB (unlike bufio.Scanner).
// Lines larger than maxKeepBytes (e.g. embedded base64 screenshots) are skipped with zero heap spike!
func forEachLineFast(r io.Reader, maxKeepBytes int, fn func(line []byte)) {
	br := bufio.NewReaderSize(r, 128*1024)
	var acc []byte
	for {
		frag, err := br.ReadSlice('\n')
		if err == nil {
			if len(acc) == 0 {
				fn(bytes.TrimRight(frag, "\r\n"))
			} else {
				if len(acc)+len(frag) <= maxKeepBytes {
					acc = append(acc, frag...)
					fn(bytes.TrimRight(acc, "\r\n"))
				}
				acc = acc[:0]
			}
			continue
		}
		if err == bufio.ErrBufferFull {
			if len(acc) < maxKeepBytes {
				acc = append(acc, frag...)
			} else {
				// Drain remainder of oversized line without buffering it
				for err == bufio.ErrBufferFull {
					_, err = br.ReadSlice('\n')
				}
				acc = acc[:0]
			}
			if err == io.EOF {
				break
			}
			continue
		}
		// EOF or other error
		if len(frag) > 0 {
			if len(acc) == 0 {
				fn(bytes.TrimRight(frag, "\r\n"))
			} else if len(acc)+len(frag) <= maxKeepBytes {
				acc = append(acc, frag...)
				fn(bytes.TrimRight(acc, "\r\n"))
			}
		}
		break
	}
}

type rollupBuilder struct {
	m map[string]*hourlyUsageRollup
}

func newRollupBuilder() *rollupBuilder {
	return &rollupBuilder{m: make(map[string]*hourlyUsageRollup, 32)}
}

func (rb *rollupBuilder) add(ts time.Time, harness, harnessName, model, project string, uncachedIn, out, cacheRead, cacheWrite, reasoning int64, turns, toolCalls int, directUSD float64) {
	if uncachedIn < 0 {
		uncachedIn = 0
	}
	if model == "" {
		model = "default"
	}
	if project == "" {
		project = "workspace"
	}
	hourUnix := ts.Truncate(time.Hour).Unix()
	key := fmt.Sprintf("%d|%s|%s|%s", hourUnix, harness, model, project)
	r, ok := rb.m[key]
	if !ok {
		r = &hourlyUsageRollup{
			HourUnix:    hourUnix,
			Harness:     harness,
			HarnessName: harnessName,
			Model:       model,
			Project:     project,
		}
		rb.m[key] = r
	}
	r.UncachedIn += uncachedIn
	r.Output += out
	r.CacheRead += cacheRead
	r.CacheWrite += cacheWrite
	r.Reasoning += reasoning
	r.Turns += turns
	r.ToolCalls += toolCalls
	r.DirectUSD += directUSD
}

func (rb *rollupBuilder) list() []hourlyUsageRollup {
	out := make([]hourlyUsageRollup, 0, len(rb.m))
	for _, v := range rb.m {
		out = append(out, *v)
	}
	return out
}

func indexClaudeFile(path, dirName string, modTime time.Time) []hourlyUsageRollup {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	type claudeMsgSample struct {
		ts         time.Time
		model      string
		project    string
		inTok      int64
		outTok     int64
		cacheRead  int64
		cacheWrite int64
		thinking   int64
		toolCalls  int
	}
	byMsgID := make(map[string]*claudeMsgSample)
	var unkeyed []*claudeMsgSample

	forEachLineFast(f, 2*1024*1024, func(line []byte) {
		if len(line) == 0 || (!bytes.Contains(line, kwUsage) && !bytes.Contains(line, kwToolUse)) {
			return
		}
		var row struct {
			Timestamp string `json:"timestamp"`
			Cwd       string `json:"cwd"`
			Message   struct {
				ID      string            `json:"id"`
				Model   string            `json:"model"`
				Content []json.RawMessage `json:"content"`
				Usage   struct {
					InputTokens              int64 `json:"input_tokens"`
					OutputTokens             int64 `json:"output_tokens"`
					CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
					CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
					OutputTokensDetails      struct {
						ThinkingTokens int64 `json:"thinking_tokens"`
					} `json:"output_tokens_details"`
				} `json:"usage"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &row) != nil {
			return
		}
		cu := row.Message.Usage
		if cu.InputTokens == 0 && cu.OutputTokens == 0 && cu.CacheReadInputTokens == 0 && cu.CacheCreationInputTokens == 0 {
			return
		}
		toolCalls := 0
		for _, raw := range row.Message.Content {
			if bytes.Contains(raw, kwToolUse) {
				toolCalls++
			}
		}
		ts := parseRecordTime(row.Timestamp, modTime)
		sample := &claudeMsgSample{
			ts:         ts,
			model:      row.Message.Model,
			project:    cleanProjectName(row.Cwd, dirName),
			inTok:      cu.InputTokens,
			outTok:     cu.OutputTokens,
			cacheRead:  cu.CacheReadInputTokens,
			cacheWrite: cu.CacheCreationInputTokens,
			thinking:   cu.OutputTokensDetails.ThinkingTokens,
			toolCalls:  toolCalls,
		}
		if row.Message.ID != "" {
			prev, exists := byMsgID[row.Message.ID]
			if !exists || sample.outTok >= prev.outTok {
				if exists && prev.toolCalls > sample.toolCalls {
					sample.toolCalls = prev.toolCalls
				}
				byMsgID[row.Message.ID] = sample
			}
		} else {
			unkeyed = append(unkeyed, sample)
		}
	})

	rb := newRollupBuilder()
	emit := func(s *claudeMsgSample) {
		hKey, hName := "claude_code", "Claude Code"
		if strings.Contains(strings.ToLower(s.model), "deepseek") {
			hKey, hName = "deepseek_harness", "DeepSeek Harness"
		}
		rb.add(s.ts, hKey, hName, s.model, s.project, s.inTok, s.outTok, s.cacheRead, s.cacheWrite, s.thinking, 1, s.toolCalls, 0)
	}
	for _, s := range byMsgID {
		emit(s)
	}
	for _, s := range unkeyed {
		emit(s)
	}
	return rb.list()
}

func indexCodexFile(path string, modTime time.Time) []hourlyUsageRollup {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	currentModel := "gpt-5-codex"
	project := "codex"
	seenResp := make(map[string]bool)
	sawTokenUsageRecords := false

	type codexFallbackRow struct {
		ts        time.Time
		model     string
		project   string
		inTok     int64
		cacheRead int64
		cacheWr   int64
		outTok    int64
		reasoning int64
	}
	var fallbackRows []codexFallbackRow
	var lastSeenTotalTokens int64
	var lastFallbackSig string
	rb := newRollupBuilder()

	// Codex token/meta lines are small (< 64KB); skip giant base64 image / stdout lines cleanly!
	forEachLineFast(f, 512*1024, func(line []byte) {
		if len(line) == 0 {
			return
		}
		hasUsageRec := bytes.Contains(line, kwTokenUsageRec)
		hasTokenCnt := bytes.Contains(line, kwTokenCount)
		hasMeta := bytes.Contains(line, kwSessionMeta)
		hasThreadSet := bytes.Contains(line, kwThreadSettings)
		hasTurnCtx := bytes.Contains(line, kwTurnContext)
		hasCustomTool := bytes.Contains(line, kwCustomToolCall)
		hasFuncCall := bytes.Contains(line, kwFunctionCall)
		if !hasUsageRec && !hasTokenCnt && !hasMeta && !hasThreadSet && !hasTurnCtx && !hasCustomTool && !hasFuncCall {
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
		ts := parseRecordTime(env.Timestamp, modTime)

		switch env.Type {
		case "session_meta":
			var meta struct {
				Cwd string `json:"cwd"`
			}
			if json.Unmarshal(env.Payload, &meta) == nil && meta.Cwd != "" {
				project = cleanProjectName(meta.Cwd, "")
			}
		case "turn_context":
			var tc struct {
				Model string `json:"model"`
				Cwd   string `json:"cwd"`
			}
			if json.Unmarshal(env.Payload, &tc) == nil {
				if tc.Model != "" {
					currentModel = tc.Model
				}
				if tc.Cwd != "" {
					project = cleanProjectName(tc.Cwd, "")
				}
			}
		case "response_item":
			if hasCustomTool || hasFuncCall {
				var item struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(env.Payload, &item) == nil && (item.Type == "custom_tool_call" || item.Type == "function_call") {
					rb.add(ts, "codex_cli", "Codex", currentModel, project, 0, 0, 0, 0, 0, 0, 1, 0)
				}
			}
		case "token_usage_record":
			var rec struct {
				ResponseID string `json:"response_id"`
				Model      string `json:"model"`
				Usage      struct {
					InputTokens           int64 `json:"input_tokens"`
					CachedInputTokens     int64 `json:"cached_input_tokens"`
					CacheWriteInputTokens int64 `json:"cache_write_input_tokens"`
					OutputTokens          int64 `json:"output_tokens"`
					ReasoningOutputTokens int64 `json:"reasoning_output_tokens"`
				} `json:"usage"`
			}
			if json.Unmarshal(env.Payload, &rec) == nil {
				if rec.ResponseID != "" {
					if seenResp[rec.ResponseID] {
						return
					}
					seenResp[rec.ResponseID] = true
				}
				if rec.Model != "" {
					currentModel = rec.Model
				}
				sawTokenUsageRecords = true
				uncachedIn := rec.Usage.InputTokens - rec.Usage.CachedInputTokens
				if uncachedIn < 0 {
					uncachedIn = 0
				}
				rb.add(ts, "codex_cli", "Codex", currentModel, project,
					uncachedIn, rec.Usage.OutputTokens, rec.Usage.CachedInputTokens,
					rec.Usage.CacheWriteInputTokens, rec.Usage.ReasoningOutputTokens, 1, 0, 0)
			}
		case "event_msg":
			if hasThreadSet {
				var tsEvt struct {
					ThreadSettings struct {
						Model string `json:"model"`
					} `json:"thread_settings"`
				}
				if json.Unmarshal(env.Payload, &tsEvt) == nil && tsEvt.ThreadSettings.Model != "" {
					currentModel = tsEvt.ThreadSettings.Model
				}
			} else if !sawTokenUsageRecords && hasTokenCnt {
				var tcEvt struct {
					Type string `json:"type"`
					Info struct {
						TotalTokenUsage struct {
							InputTokens  int64 `json:"input_tokens"`
							OutputTokens int64 `json:"output_tokens"`
							TotalTokens  int64 `json:"total_tokens"`
						} `json:"total_token_usage"`
						LastTokenUsage struct {
							InputTokens           int64 `json:"input_tokens"`
							CachedInputTokens     int64 `json:"cached_input_tokens"`
							CacheWriteInputTokens int64 `json:"cache_write_input_tokens"`
							OutputTokens          int64 `json:"output_tokens"`
							ReasoningOutputTokens int64 `json:"reasoning_output_tokens"`
						} `json:"last_token_usage"`
					} `json:"info"`
				}
				if json.Unmarshal(env.Payload, &tcEvt) == nil && tcEvt.Type == "token_count" {
					cumTotal := tcEvt.Info.TotalTokenUsage.TotalTokens
					if cumTotal <= 0 {
						cumTotal = tcEvt.Info.TotalTokenUsage.InputTokens + tcEvt.Info.TotalTokenUsage.OutputTokens
					}
					lu := tcEvt.Info.LastTokenUsage
					if cumTotal > 0 {
						// Codex emits repeated token_count heartbeats with unchanged total_token_usage;
						// skip duplicates so turns & tokens are never double-counted.
						if cumTotal <= lastSeenTotalTokens {
							return
						}
						lastSeenTotalTokens = cumTotal
					} else {
						sig := fmt.Sprintf("%d:%d:%d:%d", lu.InputTokens, lu.CachedInputTokens, lu.OutputTokens, lu.ReasoningOutputTokens)
						if sig == lastFallbackSig {
							return
						}
						lastFallbackSig = sig
					}
					if lu.InputTokens > 0 || lu.OutputTokens > 0 {
						uncached := lu.InputTokens - lu.CachedInputTokens
						if uncached < 0 {
							uncached = 0
						}
						fallbackRows = append(fallbackRows, codexFallbackRow{
							ts: ts, model: currentModel, project: project,
							inTok: uncached, cacheRead: lu.CachedInputTokens,
							cacheWr: lu.CacheWriteInputTokens, outTok: lu.OutputTokens,
							reasoning: lu.ReasoningOutputTokens,
						})
					}
				}
			}
		}
	})

	if !sawTokenUsageRecords {
		for _, r := range fallbackRows {
			rb.add(r.ts, "codex_cli", "Codex", r.model, r.project,
				r.inTok, r.outTok, r.cacheRead, r.cacheWr, r.reasoning, 1, 0, 0)
		}
	}
	return rb.list()
}

func indexDSHUsageFile(path string) []hourlyUsageRollup {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var doc struct {
		Events []struct {
			TS     int64   `json:"ts"`
			Model  string  `json:"model"`
			Cost   float64 `json:"cost"`
			Tokens int64   `json:"tokens"`
		} `json:"events"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	rb := newRollupBuilder()
	for _, ev := range doc.Events {
		if ev.Tokens <= 0 || ev.TS <= 0 {
			continue
		}
		ts := time.UnixMilli(ev.TS).Local()
		model := ev.Model
		if model == "" {
			model = "deepseek-flash"
		}
		// DSH usage log records total tokens + real USD cost per event
		// Approximate 85% cached input, 10% uncached input, 5% output when split isn't logged
		outTok := ev.Tokens / 20
		inTok := ev.Tokens / 10
		cacheRead := ev.Tokens - outTok - inTok
		rb.add(ts, "deepseek_harness", "DeepSeek Harness", model, "dsh-workspace", inTok, outTok, cacheRead, 0, 0, 1, 0, ev.Cost)
	}
	return rb.list()
}

func indexGeminiFile(path string, modTime time.Time) []hourlyUsageRollup {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var chat struct {
		Messages []struct {
			Timestamp string `json:"timestamp"`
			Model     string `json:"model"`
			Tokens    struct {
				Input    int64 `json:"input"`
				Output   int64 `json:"output"`
				Cached   int64 `json:"cached"`
				Thoughts int64 `json:"thoughts"`
			} `json:"tokens"`
		} `json:"messages"`
	}
	if json.Unmarshal(raw, &chat) != nil {
		return nil
	}
	rb := newRollupBuilder()
	for _, m := range chat.Messages {
		if m.Tokens.Input == 0 && m.Tokens.Output == 0 && m.Tokens.Cached == 0 {
			continue
		}
		ts := parseRecordTime(m.Timestamp, modTime)
		modelName := m.Model
		if modelName == "" {
			modelName = "gemini-2.5-pro"
		}
		uncached := m.Tokens.Input - m.Tokens.Cached
		if uncached < 0 {
			uncached = m.Tokens.Input
		}
		rb.add(ts, "gemini_cli", "Gemini CLI", modelName, "gemini", uncached, m.Tokens.Output, m.Tokens.Cached, 0, m.Tokens.Thoughts, 1, 0, 0)
	}
	return rb.list()
}

func collectDailyTokenUsage() DailyTokenUsage {
	return collectTokenUsageHours(7 * 24)
}

func collectTokenUsage(windowDays int) DailyTokenUsage {
	if windowDays <= 0 {
		windowDays = 7
	}
	return collectTokenUsageHours(windowDays * 24)
}

func collectTokenUsageHours(windowHours int) DailyTokenUsage {
	if windowHours <= 0 {
		windowHours = 7 * 24
	}
	if windowHours > 90*24 {
		windowHours = 90 * 24
	}
	windowDays := (windowHours + 23) / 24
	if windowDays < 1 {
		windowDays = 1
	}

	now := time.Now().Local()
	cutoff := now.Add(-time.Duration(windowHours) * time.Hour)
	// Always scan up to cutoff (plus small 2h grace) so 6H/24H NEVER scans 3GB of week-old files!
	scanCutoff := cutoff.Add(-2 * time.Hour)

	u := DailyTokenUsage{
		WindowDays:  windowDays,
		WindowHours: windowHours,
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return u
	}

	type scanJob struct {
		kind    string // claude, codex, dsh, gemini
		path    string
		dirName string
		modTime time.Time
		size    int64
	}
	var allJobs []scanJob

	// 1. Claude Code JSONL files
	claudeProjects := filepath.Join(home, ".claude", "projects")
	if dirs, err := os.ReadDir(claudeProjects); err == nil {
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
				if fe.IsDir() || !strings.HasSuffix(fe.Name(), ".jsonl") {
					continue
				}
				if info, err := fe.Info(); err == nil && info.ModTime().After(scanCutoff) {
					allJobs = append(allJobs, scanJob{
						kind: "claude", path: filepath.Join(sub, fe.Name()),
						dirName: d.Name(), modTime: info.ModTime(), size: info.Size(),
					})
				}
			}
		}
	}

	// 2. Codex CLI / Desktop JSONL files
	codexRoot := filepath.Join(home, ".codex", "sessions")
	_ = filepath.WalkDir(codexRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".jsonl") {
			return nil
		}
		if info, err := d.Info(); err == nil && info.ModTime().After(scanCutoff) {
			allJobs = append(allJobs, scanJob{
				kind: "codex", path: path, modTime: info.ModTime(), size: info.Size(),
			})
		}
		return nil
	})

	// 3. DeepSeek Harness (.dsh/.dshw-usage.json)
	dshUsagePath := filepath.Join(home, ".dsh", ".dshw-usage.json")
	if info, err := os.Stat(dshUsagePath); err == nil && !info.IsDir() {
		allJobs = append(allJobs, scanJob{
			kind: "dsh", path: dshUsagePath, modTime: info.ModTime(), size: info.Size(),
		})
	}

	// 4. Gemini CLI chats
	geminiRoot := filepath.Join(home, ".gemini", "tmp")
	if geminiMatches, _ := filepath.Glob(filepath.Join(geminiRoot, "*", "chats", "*.json")); len(geminiMatches) > 0 {
		for _, gp := range geminiMatches {
			if info, err := os.Stat(gp); err == nil && !info.IsDir() && info.ModTime().After(scanCutoff) {
				allJobs = append(allJobs, scanJob{
					kind: "gemini", path: gp, modTime: info.ModTime(), size: info.Size(),
				})
			}
		}
	}

	// Load persistent index and figure out which files need scanning
	usageIndexMu.Lock()
	loadUsageIndexLocked()
	var toScan []scanJob
	cachedResults := make(map[string][]hourlyUsageRollup, len(allJobs))
	for _, job := range allJobs {
		if entry, ok := usageIndexData.Files[job.path]; ok && entry.Size == job.size && entry.ModUnix == job.modTime.Unix() {
			cachedResults[job.path] = entry.Rollups
		} else {
			toScan = append(toScan, job)
		}
	}
	usageIndexMu.Unlock()

	// Parallel scan of only unindexed/changed files
	if len(toScan) > 0 {
		workers := runtime.NumCPU()
		if workers > 8 {
			workers = 8
		}
		if workers > len(toScan) {
			workers = len(toScan)
		}
		jobCh := make(chan scanJob, len(toScan))
		for _, j := range toScan {
			jobCh <- j
		}
		close(jobCh)

		type scanOut struct {
			job     scanJob
			rollups []hourlyUsageRollup
		}
		outCh := make(chan scanOut, len(toScan))
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					var rs []hourlyUsageRollup
					switch j.kind {
					case "claude":
						rs = indexClaudeFile(j.path, j.dirName, j.modTime)
					case "codex":
						rs = indexCodexFile(j.path, j.modTime)
					case "dsh":
						rs = indexDSHUsageFile(j.path)
					case "gemini":
						rs = indexGeminiFile(j.path, j.modTime)
					}
					outCh <- scanOut{job: j, rollups: rs}
				}
			}()
		}
		wg.Wait()
		close(outCh)

		usageIndexMu.Lock()
		for res := range outCh {
			cachedResults[res.job.path] = res.rollups
			usageIndexData.Files[res.job.path] = indexedUsageFile{
				Size:    res.job.size,
				ModUnix: res.job.modTime.Unix(),
				Rollups: res.rollups,
			}
		}
		// Prune stale index entries whose source files were deleted
		if len(usageIndexData.Files) > len(allJobs)+50 {
			for k := range usageIndexData.Files {
				if _, err := os.Stat(k); err != nil {
					delete(usageIndexData.Files, k)
				}
			}
		}
		// Copy map for async disk persistence
		snap := make(map[string]indexedUsageFile, len(usageIndexData.Files))
		for k, v := range usageIndexData.Files {
			snap[k] = v
		}
		usageIndexMu.Unlock()
		go saveUsageIndexSnapshot(snap)
	}

	// Build adaptive chart buckets matching windowHours
	type bucketSlot struct {
		start  time.Time
		end    time.Time
		bucket DailyUsageBucket
	}
	var slots []bucketSlot
	switch {
	case windowHours <= 6:
		// 6 hourly slots
		curHour := now.Truncate(time.Hour)
		for i := 5; i >= 0; i-- {
			st := curHour.Add(-time.Duration(i) * time.Hour)
			slots = append(slots, bucketSlot{
				start: st, end: st.Add(time.Hour),
				bucket: DailyUsageBucket{Date: st.Format("2006-01-02 15:00"), Label: st.Format("15h")},
			})
		}
	case windowHours <= 24:
		// 12 two-hour slots
		curHour := now.Truncate(time.Hour)
		for i := 11; i >= 0; i-- {
			end := curHour.Add(time.Hour).Add(-time.Duration(i*2) * time.Hour)
			st := end.Add(-2 * time.Hour)
			slots = append(slots, bucketSlot{
				start: st, end: end,
				bucket: DailyUsageBucket{Date: st.Format("2006-01-02 15:00"), Label: st.Format("15h")},
			})
		}
	case windowHours <= 72:
		// 6 twelve-hour slots across 3 days
		baseDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
		endSlot := baseDay.Add(24 * time.Hour)
		if now.Hour() < 12 {
			endSlot = baseDay.Add(12 * time.Hour)
		}
		for i := 5; i >= 0; i-- {
			end := endSlot.Add(-time.Duration(i*12) * time.Hour)
			st := end.Add(-12 * time.Hour)
			lbl := st.Format("01/02")
			if st.Hour() >= 12 {
				lbl = "12h"
			}
			slots = append(slots, bucketSlot{
				start: st, end: end,
				bucket: DailyUsageBucket{Date: st.Format("2006-01-02 15:00"), Label: lbl},
			})
		}
	case windowHours <= 336:
		// Daily slots (7D = 7 bars, 14D = 14 bars)
		nDays := windowDays
		for i := nDays - 1; i >= 0; i-- {
			d := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -i)
			slots = append(slots, bucketSlot{
				start: d, end: d.AddDate(0, 0, 1),
				bucket: DailyUsageBucket{Date: d.Format("2006-01-02"), Label: d.Format("01/02")},
			})
		}
	default:
		// 30D -> 15 two-day slots
		endDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, 1)
		for i := 14; i >= 0; i-- {
			end := endDay.AddDate(0, 0, -i*2)
			st := end.AddDate(0, 0, -2)
			slots = append(slots, bucketSlot{
				start: st, end: end,
				bucket: DailyUsageBucket{Date: st.Format("2006-01-02"), Label: st.Format("01/02")},
			})
		}
	}

	modelStats := make(map[string]*ModelUsageStat)
	harnessStats := make(map[string]*HarnessUsageStat)
	projectStats := make(map[string]*ProjectUsageStat)

	ensureHarness := func(key, display string) *HarnessUsageStat {
		hs, ok := harnessStats[key]
		if !ok {
			hs = &HarnessUsageStat{Harness: key, DisplayName: display}
			harnessStats[key] = hs
		}
		return hs
	}

	// Align KPI cutoff with chart slot start so Hero totals always match chart bar sums,
	// and compute TodayEstimatedUSD strictly from local midnight 00:00 regardless of selected window.
	todayMidnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	slotStart := cutoff
	if len(slots) > 0 {
		slotStart = slots[0].start
	}

	// Aggregate rollups from all matching files
	for _, job := range allJobs {
		rollups := cachedResults[job.path]
		if len(rollups) == 0 {
			continue
		}
		sessionHarnesses := make(map[string]string)
		for _, r := range rollups {
			ts := time.Unix(r.HourUnix, 0).Local()
			total := r.UncachedIn + r.Output + r.CacheRead + r.CacheWrite
			if total <= 0 && r.ToolCalls <= 0 {
				continue
			}
			cost, savings := calcUsageCost(r.Model, r.UncachedIn, r.Output, r.CacheRead, r.CacheWrite)
			if r.DirectUSD > 0 {
				cost = r.DirectUSD
				savings = 0
			}
			if !ts.Before(todayMidnight) {
				u.TodayEstimatedUSD += cost
			}
			if ts.Before(slotStart) {
				continue
			}

			u.InputTokens += r.UncachedIn
			u.OutputTokens += r.Output
			u.CacheReadTokens += r.CacheRead
			u.CacheWriteTokens += r.CacheWrite
			u.ReasoningTokens += r.Reasoning
			u.TotalTokens += total
			u.TurnsToday += r.Turns
			u.ToolCallsCount += r.ToolCalls
			u.EstimatedUSD += cost
			u.CacheSavingsUSD += savings

			if total > 0 {
				sessionHarnesses[r.Harness] = r.HarnessName
			}

			// Feed chart slot
			for si := range slots {
				if !ts.Before(slots[si].start) && ts.Before(slots[si].end) {
					slots[si].bucket.InputTokens += r.UncachedIn + r.CacheWrite
					slots[si].bucket.OutputTokens += r.Output
					slots[si].bucket.CacheReadTokens += r.CacheRead
					slots[si].bucket.TotalTokens += total
					slots[si].bucket.Turns += r.Turns
					slots[si].bucket.EstimatedUSD += cost
					break
				}
			}

			if total > 0 {
				mKey := r.Harness + "::" + r.Model
				ms, ok := modelStats[mKey]
				if !ok {
					ms = &ModelUsageStat{Model: r.Model, Harness: r.Harness}
					modelStats[mKey] = ms
				}
				ms.InputTokens += r.UncachedIn + r.CacheWrite
				ms.OutputTokens += r.Output
				ms.CacheReadTokens += r.CacheRead
				ms.ReasoningTokens += r.Reasoning
				ms.TotalTokens += total
				ms.Turns += r.Turns
				ms.EstimatedUSD += cost

				hs := ensureHarness(r.Harness, r.HarnessName)
				hs.TotalTokens += total
				hs.Turns += r.Turns
				hs.EstimatedUSD += cost

				if r.Project != "" {
					ps, ok := projectStats[r.Project]
					if !ok {
						ps = &ProjectUsageStat{Project: r.Project}
						projectStats[r.Project] = ps
					}
					ps.TotalTokens += total
					ps.Turns += r.Turns
					ps.EstimatedUSD += cost
				}
			}
		}
		if len(sessionHarnesses) > 0 {
			u.SessionsToday++
			for hk, hn := range sessionHarnesses {
				ensureHarness(hk, hn).Sessions++
			}
		}
	}

	totalPromptIn := u.InputTokens + u.CacheReadTokens + u.CacheWriteTokens
	if totalPromptIn > 0 {
		u.CacheHitRate = (float64(u.CacheReadTokens) / float64(totalPromptIn)) * 100.0
	}

	u.DailySeries = make([]DailyUsageBucket, 0, len(slots))
	for _, sl := range slots {
		u.DailySeries = append(u.DailySeries, sl.bucket)
	}

	u.ByModel = make([]ModelUsageStat, 0, len(modelStats))
	for _, ms := range modelStats {
		u.ByModel = append(u.ByModel, *ms)
	}
	sort.Slice(u.ByModel, func(i, j int) bool { return u.ByModel[i].TotalTokens > u.ByModel[j].TotalTokens })
	if len(u.ByModel) > 6 {
		u.ByModel = u.ByModel[:6]
	}

	u.ByHarness = make([]HarnessUsageStat, 0, len(harnessStats))
	for _, hs := range harnessStats {
		u.ByHarness = append(u.ByHarness, *hs)
	}
	sort.Slice(u.ByHarness, func(i, j int) bool { return u.ByHarness[i].TotalTokens > u.ByHarness[j].TotalTokens })

	u.ByProject = make([]ProjectUsageStat, 0, len(projectStats))
	for _, ps := range projectStats {
		u.ByProject = append(u.ByProject, *ps)
	}
	sort.Slice(u.ByProject, func(i, j int) bool { return u.ByProject[i].TotalTokens > u.ByProject[j].TotalTokens })
	if len(u.ByProject) > 5 {
		u.ByProject = u.ByProject[:5]
	}

	return u
}

// saveUploadedImage decodes a Noise_XX-encrypted base64 photo from iPhone into /tmp/agenthelm-inbox/.
func saveUploadedImage(base64Data, ext string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(base64Data))
	if err != nil {
		return "", errors.New("invalid base64 image data")
	}
	const maxBytes = 6 * 1024 * 1024
	if len(raw) == 0 || len(raw) > maxBytes {
		return "", errors.New("image size out of bounds (max 6MB)")
	}
	cleanExt := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
	switch cleanExt {
	case "jpg", "jpeg", "png", "webp":
	default:
		cleanExt = "jpg"
	}
	dir := filepath.Join(os.TempDir(), "agenthelm-inbox")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	fileName := fmt.Sprintf("img_%s.%s", time.Now().Format("20060102_150405"), cleanExt)
	fullPath := filepath.Join(dir, fileName)
	if err := os.WriteFile(fullPath, raw, 0o600); err != nil {
		return "", err
	}
	return fullPath, nil
}

// readWorkspaceImage reads a local image attachment (PNG/JPG/WebP/GIF/HEIC) safely and returns base64 for E2EE mobile display.
func readWorkspaceImage(rawPath string) (dataBase64 string, mime string, err error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", "", errors.New("empty image path")
	}
	home, _ := os.UserHomeDir()
	if strings.HasPrefix(trimmed, "~/") && home != "" {
		trimmed = filepath.Join(home, strings.TrimPrefix(trimmed, "~/"))
	}
	p := filepath.Clean(trimmed)
	ext := strings.ToLower(filepath.Ext(p))
	switch ext {
	case ".png":
		mime = "image/png"
	case ".jpg", ".jpeg":
		mime = "image/jpeg"
	case ".webp":
		mime = "image/webp"
	case ".gif":
		mime = "image/gif"
	case ".heic", ".heif":
		mime = "image/heic"
	default:
		return "", "", errors.New("unsupported image format")
	}
	// Resolve symlinks before validating root confinement so symlinks cannot escape allowed dirs
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", "", errors.New("image not found")
	}
	resolvedHome := home
	if home != "" {
		if rh, err := filepath.EvalSymlinks(home); err == nil {
			resolvedHome = rh
		}
	}
	resolvedTmp := os.TempDir()
	if rt, err := filepath.EvalSymlinks(resolvedTmp); err == nil {
		resolvedTmp = rt
	}
	allowed := (resolvedHome != "" && strings.HasPrefix(resolved, resolvedHome+string(filepath.Separator))) ||
		strings.HasPrefix(resolved, "/tmp/") || strings.HasPrefix(resolved, "/private/tmp/") ||
		(resolvedTmp != "" && strings.HasPrefix(resolved, resolvedTmp))
	if !allowed {
		return "", "", errors.New("image path outside allowed roots")
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", "", errors.New("image not found")
	}
	const maxRead = 3 * 1024 * 1024
	if info.Size() > maxRead {
		return "", "", errors.New("image exceeds 3MB preview limit")
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(raw), mime, nil
}

// createGitCheckpoint creates a non-destructive stash snapshot.
func createGitCheckpoint(dir string) (string, error) {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	if cleanDir == "" {
		return "", errors.New("missing working_dir")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "git", "-C", cleanDir, "stash", "create", "agenthelm-checkpoint").Output()
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(out))
	if sha == "" {
		return "", errors.New("working tree has no tracked changes to snapshot")
	}
	msg := fmt.Sprintf("agenthelm-checkpoint-%s", time.Now().Format("15:04:05"))
	_ = exec.CommandContext(ctx, "git", "-C", cleanDir, "stash", "store", "-m", msg, sha).Run()
	return sha[:min(8, len(sha))], nil
}

// revertGitFile safely reverts a single tracked file back to HEAD.
func revertGitFile(dir, relPath string) error {
	cleanDir := filepath.Clean(strings.TrimSpace(dir))
	cleanRel := strings.TrimSpace(relPath)
	if cleanDir == "" || cleanRel == "" {
		return errors.New("missing working_dir or file_path")
	}
	if _, _, err := resolveSafeSubpath(cleanDir, cleanRel); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "git", "-C", cleanDir, "checkout", "HEAD", "--", cleanRel).Run()
}
