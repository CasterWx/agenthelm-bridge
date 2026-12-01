//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const systemdServiceName = "agenthelm-bridge.service"

func systemdUnitPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("cannot resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "systemd", "user", systemdServiceName), nil
}

func runServiceCommand(args []string) {
	sub := "status"
	if len(args) > 0 {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
	}
	switch sub {
	case "install", "start", "enable":
		installAndStartSystemdUserService()
	case "restart", "reload":
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "--user", "restart", systemdServiceName).Run()
		}
		installAndStartSystemdUserService()
	case "stop", "disable":
		stopSystemdUserService(false)
	case "uninstall", "remove":
		stopSystemdUserService(true)
		if p, err := systemdUnitPath(); err == nil {
			_ = os.Remove(p)
		}
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		}
		fmt.Println("✓ 已卸载 AgentHelm Linux 后台常驻服务。")
	case "status":
		printSystemdUserStatus()
	default:
		fmt.Println("用法: agenthelm service <install|start|restart|stop|status|uninstall>")
	}
}

func installAndStartSystemdUserService() {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "无法定位 agenthelm 可执行文件: %v\n", err)
		os.Exit(1)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}

	home, _ := os.UserHomeDir()
	logDir := filepath.Join(home, ".agenthelm")
	_ = os.MkdirAll(logDir, 0o700)
	logFile := filepath.Join(logDir, "bridge.log")

	unitPath, err := systemdUnitPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "生成 systemd 单元路径失败: %v\n", err)
		os.Exit(1)
	}
	_ = os.MkdirAll(filepath.Dir(unitPath), 0o755)

	envPath := strings.Join([]string{
		filepath.Join(home, ".npm-global", "bin"),
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".bun", "bin"),
		filepath.Join(home, ".cargo", "bin"),
		filepath.Join(home, ".volta", "bin"),
		"/usr/local/bin",
		"/usr/bin",
		"/bin",
	}, ":")

	unit := fmt.Sprintf(`[Unit]
Description=AgentHelm Encrypted AI Agent Bridge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s start
WorkingDirectory=%s
Environment=PATH=%s
Environment=HOME=%s
Restart=always
RestartSec=3
StandardOutput=append:%s
StandardError=append:%s

[Install]
WantedBy=default.target
`, exe, home, envPath, home, logFile, logFile)

	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "写入 systemd 服务文件失败: %v\n", err)
		os.Exit(1)
	}

	if _, err := exec.LookPath("systemctl"); err != nil {
		fmt.Printf("✓ 已写入服务配置到 %s\n", unitPath)
		fmt.Println("  当前环境未检测到 systemctl（如容器内），可使用后台命令运行：")
		fmt.Printf("  nohup %s start > %s 2>&1 &\n", exe, logFile)
		return
	}

	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	if out, err := exec.Command("systemctl", "--user", "enable", "--now", systemdServiceName).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "启用 systemd 用户服务失败（若在无 systemd 容器或 SSH 会话中，可改用 nohup/tmux）:\n%v\n%s\n", err, string(out))
		fmt.Printf("  备选启动: nohup %s start > %s 2>&1 &\n", exe, logFile)
		return
	}

	fmt.Println("\033[1;32m✓ AgentHelm Linux 后台常驻服务 (systemd --user) 已安装并启动！\033[0m")
	fmt.Printf("  · 服务配置 : %s\n", unitPath)
	fmt.Printf("  · 运行日志 : %s\n", logFile)
	fmt.Println("  · 扫码配对 : 运行 \033[1;36magenthelm pair\033[0m 弹出二维码")
	fmt.Println("  · 保持登出后常驻（可选）: \033[90mloginctl enable-linger $USER\033[0m")
}

func stopSystemdUserService(quiet bool) {
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = exec.Command("systemctl", "--user", "disable", "--now", systemdServiceName).Run()
	}
	if !quiet {
		fmt.Println("✓ AgentHelm 后台服务已停止。")
	}
}

func printSystemdUserStatus() {
	if _, err := exec.LookPath("systemctl"); err != nil {
		fmt.Println("未检测到 systemctl；可通过 `pgrep -af 'agenthelm start'` 检查运行状态。")
		return
	}
	out, err := exec.Command("systemctl", "--user", "is-active", systemdServiceName).CombinedOutput()
	state := strings.TrimSpace(string(out))
	if err == nil && state == "active" {
		fmt.Println("\033[1;32m✓\033[0m AgentHelm Linux 后台常驻服务: 运行中 (systemd --user)")
		fmt.Println("  扫码配对 : agenthelm pair")
		fmt.Println("  重启服务 : agenthelm service restart")
		fmt.Println("  停止服务 : agenthelm service stop")
	} else {
		fmt.Printf("AgentHelm Linux 后台常驻服务: 未运行 (%s)\n", state)
		fmt.Println("运行 `agenthelm service install` 即可一键安装 systemd --user 常驻服务。")
	}
}
