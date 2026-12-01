package adapter

import (
	"encoding/json"
	"fmt"
	"strings"
)

// InteractiveQuestionOption represents a single selectable option in AskUserQuestion / ExitPlanMode.
type InteractiveQuestionOption struct {
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// InteractiveQuestion represents one structured question presented by an AI coding agent.
type InteractiveQuestion struct {
	Header      string                      `json:"header,omitempty"`
	Question    string                      `json:"question"`
	MultiSelect bool                        `json:"multi_select,omitempty"`
	Options     []InteractiveQuestionOption `json:"options,omitempty"`
}

// InteractiveQuestionPayload is serialized into collapsible_body for kind="question" timeline events.
type InteractiveQuestionPayload struct {
	ToolName  string                `json:"tool_name"`
	Questions []InteractiveQuestion `json:"questions"`
}

// PlanChecklistItem represents a single step inside TodoWrite / update_plan.
type PlanChecklistItem struct {
	Content string `json:"content"`
	Status  string `json:"status"` // pending | in_progress | completed
}

// PlanChecklistPayload is serialized into collapsible_body for kind="plan" timeline events.
type PlanChecklistPayload struct {
	Items []PlanChecklistItem `json:"items"`
}

func isAskQuestionTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "askuserquestion", "ask_user_question", "request_user_input", "request_user_input_async", "ask_question", "askuser", "exitplanmode", "exit_plan_mode":
		return true
	default:
		return false
	}
}

func isPlanChecklistTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "todowrite", "todo_write", "update_plan":
		return true
	default:
		return false
	}
}

func parseAskUserQuestionPayload(toolName string, rawInput json.RawMessage) (title, summary, normalizedJSON string, ok bool) {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	if !isAskQuestionTool(lower) {
		return "", "", "", false
	}

	if lower == "exitplanmode" || lower == "exit_plan_mode" {
		var planIn struct {
			Plan string `json:"plan"`
		}
		_ = json.Unmarshal(rawInput, &planIn)
		qText := "Agent 已完成方案设计，是否批准并开始执行？"
		if p := strings.TrimSpace(planIn.Plan); p != "" {
			qText = firstLine(p, qText)
		}
		payload := InteractiveQuestionPayload{
			ToolName: toolName,
			Questions: []InteractiveQuestion{
				{
					Header:   "Plan Approval",
					Question: qText,
					Options: []InteractiveQuestionOption{
						{Label: "批准并开始执行", Description: "按当前方案直接修改代码"},
						{Label: "需要调整方案", Description: "先不修改，继续沟通细节"},
					},
				},
			},
		}
		b, _ := json.Marshal(payload)
		return "方案确认", qText, string(b), true
	}

	var multi struct {
		Questions []struct {
			Header      string            `json:"header"`
			Title       string            `json:"title"`
			Question    string            `json:"question"`
			Prompt      string            `json:"prompt"`
			MultiSelect bool              `json:"multiSelect"`
			MultiAlt    bool              `json:"multi_select"`
			Options     []json.RawMessage `json:"options"`
		} `json:"questions"`
		// Single-question flat fallback
		Header      string            `json:"header"`
		Title       string            `json:"title"`
		Question    string            `json:"question"`
		Prompt      string            `json:"prompt"`
		MultiSelect bool              `json:"multiSelect"`
		MultiAlt    bool              `json:"multi_select"`
		Options     []json.RawMessage `json:"options"`
	}
	_ = json.Unmarshal(rawInput, &multi)

	parseOpts := func(raws []json.RawMessage) []InteractiveQuestionOption {
		var out []InteractiveQuestionOption
		for _, r := range raws {
			var str string
			if err := json.Unmarshal(r, &str); err == nil && strings.TrimSpace(str) != "" {
				out = append(out, InteractiveQuestionOption{Label: strings.TrimSpace(str)})
				continue
			}
			var obj struct {
				Label       string `json:"label"`
				Title       string `json:"title"`
				Value       string `json:"value"`
				Description string `json:"description"`
			}
			if err := json.Unmarshal(r, &obj); err == nil {
				lbl := strings.TrimSpace(obj.Label)
				if lbl == "" {
					lbl = strings.TrimSpace(obj.Title)
				}
				if lbl == "" {
					lbl = strings.TrimSpace(obj.Value)
				}
				if lbl != "" {
					out = append(out, InteractiveQuestionOption{
						Label:       lbl,
						Description: strings.TrimSpace(obj.Description),
					})
				}
			}
		}
		return out
	}

	var questions []InteractiveQuestion
	for _, q := range multi.Questions {
		qStr := strings.TrimSpace(q.Question)
		if qStr == "" {
			qStr = strings.TrimSpace(q.Prompt)
		}
		if qStr == "" {
			qStr = strings.TrimSpace(q.Title)
		}
		if qStr == "" {
			continue
		}
		questions = append(questions, InteractiveQuestion{
			Header:      strings.TrimSpace(q.Header),
			Question:    qStr,
			MultiSelect: q.MultiSelect || q.MultiAlt,
			Options:     parseOpts(q.Options),
		})
	}
	if len(questions) == 0 {
		qStr := strings.TrimSpace(multi.Question)
		if qStr == "" {
			qStr = strings.TrimSpace(multi.Prompt)
		}
		if qStr == "" {
			qStr = strings.TrimSpace(multi.Title)
		}
		if qStr != "" {
			questions = append(questions, InteractiveQuestion{
				Header:      strings.TrimSpace(multi.Header),
				Question:    qStr,
				MultiSelect: multi.MultiSelect || multi.MultiAlt,
				Options:     parseOpts(multi.Options),
			})
		}
	}
	if len(questions) == 0 {
		return "", "", "", false
	}

	payload := InteractiveQuestionPayload{
		ToolName:  toolName,
		Questions: questions,
	}
	b, _ := json.Marshal(payload)
	hdr := questions[0].Header
	if hdr == "" {
		hdr = "需要你的选择"
	}
	return hdr, questions[0].Question, string(b), true
}

func parsePlanChecklistPayload(toolName string, rawInput json.RawMessage) (title, summary, normalizedJSON string, ok bool) {
	if !isPlanChecklistTool(toolName) {
		return "", "", "", false
	}
	var in struct {
		Todos []struct {
			Content string `json:"content"`
			Status  string `json:"status"`
		} `json:"todos"`
		Plan []struct {
			Step   string `json:"step"`
			Status string `json:"status"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(rawInput, &in); err != nil {
		return "", "", "", false
	}
	var items []PlanChecklistItem
	for _, t := range in.Todos {
		if c := strings.TrimSpace(t.Content); c != "" {
			items = append(items, PlanChecklistItem{Content: c, Status: normalizePlanStatus(t.Status)})
		}
	}
	for _, p := range in.Plan {
		if s := strings.TrimSpace(p.Step); s != "" {
			items = append(items, PlanChecklistItem{Content: s, Status: normalizePlanStatus(p.Status)})
		}
	}
	if len(items) == 0 {
		return "", "", "", false
	}
	done := 0
	for _, it := range items {
		if it.Status == "completed" {
			done++
		}
	}
	b, _ := json.Marshal(PlanChecklistPayload{Items: items})
	return "任务清单", fmt.Sprintf("已完成 %d/%d 项步骤", done, len(items)), string(b), true
}

func normalizePlanStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "completed", "done":
		return "completed"
	case "in_progress", "in-progress", "active":
		return "in_progress"
	default:
		return "pending"
	}
}
