package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/agenthelm/bridge/internal/adapter"
	"github.com/agenthelm/bridge/internal/config"
	"github.com/agenthelm/bridge/internal/discovery"
)

type menuItem struct {
	Label  string
	Hint   string
	Action func()
}

func runInteractiveMenu() {
	agents := config.DetectInstalledAgents()
	claudePath, _ := config.DefaultClaudeSettingsPath()
	hasHooks := claudePath != "" && config.HasClaudeHooks(claudePath)
	eps := discovery.DetectEndpoints(7890)
	cwd, _ := os.Getwd()

	var items []menuItem

	items = append(items,
		menuItem{
			Label: "安装/重启后台常驻服务（推荐：关终端不断连）",
			Hint:  "agenthelm service install",
			Action: func() {
				runServiceCommand([]string{"install"})
			},
		},
		menuItem{
			Label: "显示手机扫码配对二维码",
			Hint:  "agenthelm pair",
			Action: func() {
				runPair(nil)
			},
		},
	)

	// Dynamically surface locally installed agents!
	for _, ag := range agents {
		if !ag.Installed {
			continue
		}
		agentCopy := ag
		items = append(items, menuItem{
			Label: fmt.Sprintf("启动 %s（双端直控）", agentCopy.DisplayName),
			Hint:  fmt.Sprintf("agenthelm %s", shortSubcommand(agentCopy.Key)),
			Action: func() {
				bin := agentCopy.Path
				if bin == "" {
					bin = agentCopy.Binary
				}
				launchDualControlAgent(adapter.ParseAgentKind(agentCopy.Key), []string{bin}, ":7890", true)
			},
		})
	}

	items = append(items,
		menuItem{
			Label: "启动 DeepSeek Harness（输入自定义命令）",
			Hint:  "agenthelm deepseek <cmd>",
			Action: func() {
				fmt.Print("\n请输入 DeepSeek Harness 启动命令（例如 deepseek-harness）: ")
				line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				parts := strings.Fields(strings.TrimSpace(line))
				if len(parts) == 0 {
					fmt.Println("已取消。")
					return
				}
				launchDualControlAgent(adapter.AgentDeepSeekHarness, parts, ":7890", false)
			},
		},
		menuItem{
			Label: "启动常驻 Hook 守护模式（同时监听 Claude / DeepSeek / Codex / Gemini）",
			Hint:  "agenthelm start",
			Action: func() {
				runStart([]string{"--addr", ":7890", "--hook-addr", "127.0.0.1:7891"})
			},
		},
		menuItem{
			Label: hookToggleLabel(hasHooks),
			Hint:  "agenthelm setup",
			Action: func() {
				if hasHooks {
					runSetup([]string{"--remove"})
				} else {
					runSetup(nil)
				}
			},
		},
		menuItem{
			Label: "环境体检（查看已安装 Agent / 局域网 IP / Hook 状态）",
			Hint:  "agenthelm doctor",
			Action: func() {
				runDoctor()
			},
		},
		menuItem{
			Label: "启动离线演练靶机（含完整 Diff 与高危审批剧本）",
			Hint:  "agenthelm mock",
			Action: func() {
				runMock([]string{"--addr", ":7890"})
			},
		},
	)

	if !adapter.IsTerminal(os.Stdin.Fd()) {
		printUsage()
		return
	}

	selected := 0
	for {
		renderMenu(cwd, eps.All(), hasHooks, items, selected)
		key, err := adapter.ReadSingleKey()
		if err != nil || key == "CTRL_C" || key == "q" || key == "ESC" {
			fmt.Print("\r\n")
			return
		}
		switch key {
		case "UP", "k":
			selected = (selected - 1 + len(items)) % len(items)
		case "DOWN", "j":
			selected = (selected + 1) % len(items)
		case "ENTER":
			fmt.Print("\033[2J\033[H") // clear screen cleanly before running action
			items[selected].Action()
			return
		default:
			if len(key) == 1 && key[0] >= '1' && key[0] <= '9' {
				idx := int(key[0] - '1')
				if idx < len(items) {
					fmt.Print("\033[2J\033[H")
					items[idx].Action()
					return
				}
			}
		}
	}
}

func renderMenu(cwd string, endpoints []string, hasHooks bool, items []menuItem, selected int) {
	fmt.Print("\033[2J\033[H")
	fmt.Printf("\033[1;37mAgentHelm\033[0m  \033[90m%s · 零云端端到端直连\033[0m\n", version)
	fmt.Printf("\033[90m目录: %s\033[0m\n", cwd)
	if len(endpoints) > 0 {
		fmt.Printf("\033[90m端点: %s   Claude Hook: %s\033[0m\n\n", strings.Join(endpoints, ", "), boolBadge(hasHooks))
	} else {
		fmt.Printf("\033[90mClaude Hook: %s\033[0m\n\n", boolBadge(hasHooks))
	}

	for i, it := range items {
		if i == selected {
			fmt.Printf("  \033[1;32m❯ %d. %s\033[0m  \033[90m(%s)\033[0m\n", i+1, it.Label, it.Hint)
		} else {
			fmt.Printf("    \033[37m%d. %s\033[0m  \033[90m(%s)\033[0m\n", i+1, it.Label, it.Hint)
		}
	}
	fmt.Printf("\n\033[90m↑/↓ 或数字键选择 · Enter 确认 · q 退出\033[0m\n")
}

func hookToggleLabel(installed bool) string {
	if installed {
		return "移除 Claude Code 本地 Hook（~/.claude/settings.json）"
	}
	return "一键配置 Claude Code 本地 Hook（~/.claude/settings.json）"
}

func boolBadge(ok bool) string {
	if ok {
		return "\033[32m已配置\033[0m"
	}
	return "\033[33m未配置\033[0m"
}

func shortSubcommand(agentKey string) string {
	switch agentKey {
	case "claude_code":
		return "claude"
	case "codex_cli":
		return "codex"
	case "gemini_cli":
		return "gemini"
	case "deepseek_harness":
		return "deepseek"
	default:
		return "run --agent " + agentKey
	}
}
