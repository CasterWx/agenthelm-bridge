//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const launchAgentLabel = "com.xiaohuwang.agenthelm.bridge"

func launchAgentPlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("cannot resolve home dir: %w", err)
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist"), nil
}

func runServiceCommand(args []string) {
	sub := "status"
	if len(args) > 0 {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
	}
	switch sub {
	case "install", "start", "enable":
		installAndStartLaunchAgent()
	case "restart", "reload":
		stopLaunchAgent(true)
		installAndStartLaunchAgent()
	case "stop", "disable":
		stopLaunchAgent(false)
	case "uninstall", "remove":
		stopLaunchAgent(true)
		if p, err := launchAgentPlistPath(); err == nil {
			_ = os.Remove(p)
		}
		fmt.Println("✓ 已卸载 AgentHelm 后台常驻服务。")
	case "status":
		printLaunchAgentStatus()
	default:
		fmt.Println("用法: agenthelm service <install|start|restart|stop|status|uninstall>")
	}
}

func installAndStartLaunchAgent() {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "无法定位 agenthelm 可执行文件: %v\n", err)
		os.Exit(1)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	// Prefer /opt/homebrew/bin/agenthelm when installed there so updates persist cleanly
	if st, err := os.Stat("/opt/homebrew/bin/agenthelm"); err == nil && !st.IsDir() {
		exe = "/opt/homebrew/bin/agenthelm"
	}

	home, _ := os.UserHomeDir()
	logDir := filepath.Join(home, ".agenthelm")
	_ = os.MkdirAll(logDir, 0o700)
	logFile := filepath.Join(logDir, "bridge.log")

	plistPath, err := launchAgentPlistPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "生成 LaunchAgent 路径失败: %v\n", err)
		os.Exit(1)
	}
	_ = os.MkdirAll(filepath.Dir(plistPath), 0o755)

	// Include common macOS developer PATHs so claude/codex/gemini/git are always found in background mode
	envPath := strings.Join([]string{
		filepath.Join(home, ".npm-global", "bin"),
		"/opt/homebrew/bin",
		"/usr/local/bin",
		filepath.Join(home, ".local", "bin"),
		"/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS",
		"/usr/bin",
		"/bin",
		"/usr/sbin",
		"/sbin",
	}, ":")

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
        <string>start</string>
    </array>
    <key>WorkingDirectory</key>
    <string>%s</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>%s</string>
        <key>HOME</key>
        <string>%s</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
</dict>
</plist>
`, launchAgentLabel, exe, home, envPath, home, logFile, logFile)

	if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "写入 LaunchAgent 配置失败: %v\n", err)
		os.Exit(1)
	}

	uid := strconv.Itoa(os.Getuid())
	domain := "gui/" + uid
	_ = exec.Command("launchctl", "bootout", domain+"/"+launchAgentLabel).Run()
	// Gracefully stop any foreground `agenthelm start` process holding :7890/:7891
	stopForegroundBridgeProcesses()
	if out, err := exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput(); err != nil {
		// Fallback to legacy load if bootstrap reports already loaded
		if out2, err2 := exec.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); err2 != nil {
			fmt.Fprintf(os.Stderr, "启动后台服务失败: %v\n%s\n%s\n", err, string(out), string(out2))
			os.Exit(1)
		}
	}
	_ = exec.Command("launchctl", "kickstart", "-k", domain+"/"+launchAgentLabel).Run()

	fmt.Println("\033[1;32m✓ AgentHelm 后台常驻服务已安装并启动！\033[0m")
	fmt.Println("  · 关掉所有终端窗口、甚至重启 Mac 后都会在后台安静常驻，手机随时直连。")
	fmt.Printf("  · 服务配置 : %s\n", plistPath)
	fmt.Printf("  · 运行日志 : %s\n", logFile)
	fmt.Println("  · 扫码配对 : 随时运行 \033[1;36magenthelm pair\033[0m 即可弹出二维码（不会打断后台服务）")
	fmt.Println("  · 停止服务 : \033[90magenthelm service stop\033[0m")
}

func stopLaunchAgent(quiet bool) {
	uid := strconv.Itoa(os.Getuid())
	domain := "gui/" + uid
	_ = exec.Command("launchctl", "bootout", domain+"/"+launchAgentLabel).Run()
	if p, err := launchAgentPlistPath(); err == nil {
		_ = exec.Command("launchctl", "unload", p).Run()
	}
	if !quiet {
		fmt.Println("✓ AgentHelm 后台常驻服务已停止。")
	}
}

func printLaunchAgentStatus() {
	uid := strconv.Itoa(os.Getuid())
	out, err := exec.Command("launchctl", "print", "gui/"+uid+"/"+launchAgentLabel).CombinedOutput()
	if err != nil {
		fmt.Println("AgentHelm 后台常驻服务: 未运行")
		fmt.Println("运行 `agenthelm service install` 即可一键安装后台常驻（关终端不断连）。")
		return
	}
	state := "运行中"
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "pid = ") {
			state = "运行中 (" + strings.TrimSpace(line) + ")"
			break
		}
	}
	fmt.Printf("\033[1;32m✓\033[0m AgentHelm 后台常驻服务: %s\n", state)
	fmt.Println("  扫码配对 : agenthelm pair")
	fmt.Println("  重启服务 : agenthelm service restart")
	fmt.Println("  停止服务 : agenthelm service stop")
}

// stopForegroundBridgeProcesses terminates any stray foreground `agenthelm start`
// instances (excluding our own PID) so the LaunchAgent can bind :7890 and :7891 cleanly.
func stopForegroundBridgeProcesses() {
	out, err := exec.Command("pgrep", "-f", "agenthelm start").Output()
	if err != nil || len(out) == 0 {
		return
	}
	selfPID := os.Getpid()
	killedAny := false
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		if proc, err := os.FindProcess(pid); err == nil {
			_ = proc.Signal(os.Interrupt)
			killedAny = true
		}
	}
	if killedAny {
		time.Sleep(450 * time.Millisecond)
	}
}
