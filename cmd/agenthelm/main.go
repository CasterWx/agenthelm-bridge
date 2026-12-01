package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/agenthelm/bridge/internal/adapter"
	"github.com/agenthelm/bridge/internal/config"
	ahcrypto "github.com/agenthelm/bridge/internal/crypto"
	"github.com/agenthelm/bridge/internal/discovery"
	"github.com/agenthelm/bridge/internal/mock"
	"github.com/agenthelm/bridge/internal/server"
)

const version = "0.4.0"

func main() {
	if len(os.Args) < 2 {
		runInteractiveMenu()
		return
	}

	switch os.Args[1] {
	// Zero-flag shortcuts!
	case "claude":
		launchShortcut(adapter.AgentClaudeCode, "claude", os.Args[2:])
	case "codex":
		launchShortcut(adapter.AgentCodexCLI, "codex", os.Args[2:])
	case "gemini":
		launchShortcut(adapter.AgentGeminiCLI, "gemini", os.Args[2:])
	case "deepseek":
		if len(os.Args) >= 3 && !isFlag(os.Args[2]) {
			launchDualControlAgent(adapter.AgentDeepSeekHarness, os.Args[2:], ":7890", false)
		} else {
			launchShortcut(adapter.AgentDeepSeekHarness, "deepseek-harness", os.Args[2:])
		}
	case "start":
		runStart(os.Args[2:])
	case "service", "daemon":
		if os.Args[1] == "daemon" && len(os.Args) < 3 {
			runServiceCommand([]string{"install"})
		} else {
			runServiceCommand(os.Args[2:])
		}
	case "pair":
		runPair(os.Args[2:])
	case "run":
		runWrappedCommand(os.Args[2:])
	case "attach":
		runAttachTmux(os.Args[2:])
	case "setup", "init":
		runSetup(os.Args[2:])
	case "doctor":
		runDoctor()
	case "install":
		runSelfInstall()
	case "mock":
		runMock(os.Args[2:])
	case "help", "-h", "--help":
		printUsage()
	case "version", "-v", "--version":
		fmt.Printf("agenthelm %s (Noise_XX_25519_ChaChaPoly_SHA256)\n", version)
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func isFlag(s string) bool { return len(s) > 0 && s[0] == '-' }

func printUsage() {
	fmt.Printf("AgentHelm (%s) — 零云端端到端加密 AI 编程遥控台\n\n", version)
	fmt.Println("最简用法：")
	fmt.Println("  agenthelm service install  安装并启动 macOS 后台常驻服务（推荐，关掉终端手机也能随时连）")
	fmt.Println("  agenthelm service status   查看后台服务状态（支持 start / stop / restart / uninstall）")
	fmt.Println("  agenthelm pair             单独打印手机扫码配对二维码（自动复用运行中的后台服务）")
	fmt.Println("  agenthelm claude           一键托管本机 Claude Code")
	fmt.Println("  agenthelm codex            一键托管本机 Codex CLI")
	fmt.Println("  agenthelm gemini           一键托管本机 Gemini CLI")
	fmt.Println("  agenthelm deepseek <cmd>   一键托管 DeepSeek Harness")
	fmt.Println("  agenthelm start            前台运行守护进程（调试用）")
	fmt.Println("  agenthelm setup            一键无损配置 ~/.claude/settings.json 本地 Hook（--remove 移除）")
	fmt.Println("  agenthelm doctor           检测本机已安装 Agent、局域网/Tailscale 地址与 Hook 状态")
	fmt.Println("  agenthelm attach <tmux>    零重启附着已有 tmux 会话")
}

// runPair is a dedicated standalone QR pairing command:
// if the background daemon is already listening on 127.0.0.1:7891, it mints a fresh 15-min QR token
// and exits immediately without colliding on :7890; otherwise starts foreground pairing mode.
func runPair(args []string) {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	hookAddr := fs.String("hook-addr", "127.0.0.1:7891", "Running daemon loopback hook address")
	_ = fs.Parse(args)

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Post("http://"+strings.TrimSpace(*hookAddr)+"/admin/pair", "application/json", strings.NewReader("{}"))
	if err == nil && resp != nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var info server.BridgeInfo
			if json.NewDecoder(resp.Body).Decode(&info) == nil && info.PairingURI != "" {
				printCompactQRBanner(info, "后台常驻服务 (已运行)")
				fmt.Println("\033[1;32m✓\033[0m 二维码 15 分钟内有效，用 iPhone 打开 AgentHelm 扫码即可完成配对。")
				return
			}
		}
	}

	fmt.Println("\033[90m未检测到后台常驻服务，正在临时启动配对服务（建议配对后运行 `agenthelm service install` 设为后台常驻）...\033[0m")
	runStart(append([]string{"--qr"}, args...))
}

func launchShortcut(kind adapter.AgentKind, defaultBin string, extraArgs []string) {
	forceQR := false
	var filtered []string
	for _, a := range extraArgs {
		if a == "--qr" {
			forceQR = true
			continue
		}
		filtered = append(filtered, a)
	}
	if _, err := exec.LookPath(defaultBin); err != nil {
		fmt.Fprintf(os.Stderr, "未在 PATH 中找到 `%s`，请确认已安装或使用 `agenthelm run --agent %s -- <完整路径>`。\n", defaultBin, kind)
		os.Exit(1)
	}
	cmdArgs := append([]string{defaultBin}, filtered...)
	launchDualControlAgent(kind, cmdArgs, ":7890", !forceQR)
}

// launchDualControlAgent starts Noise_XX Bridge, displays the pairing QR only for first-time pairing
// (or when --qr is explicitly passed), then attaches bidirectional local stdin/stdout passthrough so
// both Mac terminal and iPhone 15 control the exact same live agent process seamlessly.
func launchDualControlAgent(kind adapter.AgentKind, cmdArgs []string, listenAddr string, skipWaitIfPaired bool) {
	cwd, _ := os.Getwd()
	hostID, staticKP, _ := config.LoadOrCreateHostIdentity()
	srv, err := server.NewBridgeServer(server.BridgeOptions{
		ListenAddr:            listenAddr,
		HookAddr:              "127.0.0.1:0",
		HostID:                hostID,
		HostName:              hostnameOrDefault(),
		WorkingDir:            cwd,
		StaticKey:             staticKP,
		AuthorizedClientsPath: config.AuthorizedClientsPath(),
		EnableMDNS:            true,
		PreventSleep:          true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "bridge 初始化失败: %v\n", err)
		os.Exit(1)
	}

	info, err := srv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bridge 启动失败: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()

	interactiveTTY := adapter.IsTerminal(os.Stdin.Fd()) && adapter.IsTerminal(os.Stdout.Fd())
	alreadyPaired := srv.HasPairedClients()

	if alreadyPaired && skipWaitIfPaired {
		fmt.Printf("\033[1;32m✓\033[0m \033[1;37mAgentHelm\033[0m %v · 已配对 iPhone 将自动重连 \033[90m(加 --qr 重新扫码)\033[0m\n", info.Endpoints)
	} else {
		printCompactQRBanner(info, fmt.Sprintf("%s (%s)", kind, cmdArgs[0]))
		if interactiveTTY && !skipWaitIfPaired {
			fmt.Print("\033[1;32m手机扫码配对后按 Enter 启动终端（或直接按 Enter 立即启动）...\033[0m ")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		} else if interactiveTTY && !alreadyPaired {
			fmt.Print("\033[1;32m首次配对请用 iPhone AgentHelm 扫码，完成后按 Enter 启动终端...\033[0m ")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		}
	}

	cols, rows, _ := adapter.GetTerminalSize(os.Stdout.Fd())
	ptyAd := adapter.NewGenericPTYAdapter(adapter.GenericPTYConfig{
		AgentKind:   kind,
		WorkingDir:  cwd,
		Command:     cmdArgs,
		InitialCols: cols,
		InitialRows: rows,
		LocalOutput: os.Stdout,
	}, srv.Broker())

	if err := srv.RegisterAdapter(ptyAd); err != nil {
		fmt.Fprintf(os.Stderr, "启动 %v 失败: %v\n", cmdArgs, err)
		os.Exit(1)
	}

	// Put local terminal in raw mode and relay local keystrokes + SIGWINCH to the PTY.
	var oldState *adapter.TTYState
	if interactiveTTY {
		if st, err := adapter.MakeRaw(os.Stdin.Fd()); err == nil {
			oldState = st
			defer adapter.Restore(os.Stdin.Fd(), oldState)
		}
		winchCh := make(chan os.Signal, 1)
		signal.Notify(winchCh, syscall.SIGWINCH)
		defer signal.Stop(winchCh)
		go func() {
			for range winchCh {
				if c, r, ok := adapter.GetTerminalSize(os.Stdout.Fd()); ok {
					_ = ptyAd.ResizePTY(c, r)
				}
			}
		}()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, err := os.Stdin.Read(buf)
				if n > 0 {
					_ = ptyAd.WritePTY(buf[:n])
				}
				if err != nil {
					return
				}
			}
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-ptyAd.Done():
	case <-sigCh:
	}
	if oldState != nil {
		adapter.Restore(os.Stdin.Fd(), oldState)
	}
	fmt.Println("\n[AgentHelm] 会话已结束。")
}

func runStart(args []string) {
	fs := flag.NewFlagSet("start", flag.ExitOnError)
	addr := fs.String("addr", ":7890", "Noise_XX WebSocket listen address")
	hookAddr := fs.String("hook-addr", "127.0.0.1:7891", "Loopback-only HTTP Hook address")
	hostName := fs.String("name", hostnameOrDefault(), "Host display name")
	openCodeURL := fs.String("opencode", "", "Optional OpenCode serve URL (e.g. http://127.0.0.1:4096)")
	noMDNS := fs.Bool("no-mdns", false, "Disable Bonjour _agenthelm._tcp announcement")
	preventSleep := fs.Bool("prevent-sleep", true, "Keep macOS awake while agents run (caffeinate -i)")
	relayURL := fs.String("relay-url", "", "Optional zero-knowledge Cloudflare Worker wake relay URL")
	forceQR := fs.Bool("qr", false, "Always display pairing QR")
	_ = fs.Parse(args)

	cwd, _ := os.Getwd()
	hostID, staticKP, _ := config.LoadOrCreateHostIdentity()
	srv, err := server.NewBridgeServer(server.BridgeOptions{
		ListenAddr:            *addr,
		HookAddr:              *hookAddr,
		HostID:                hostID,
		HostName:              *hostName,
		WorkingDir:            cwd,
		StaticKey:             staticKP,
		AuthorizedClientsPath: config.AuthorizedClientsPath(),
		EnableMDNS:            !*noMDNS,
		PreventSleep:          *preventSleep,
		RelayURL:              *relayURL,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "bridge init failed: %v\n", err)
		os.Exit(1)
	}

	claude := adapter.NewClaudeCodeAdapter(adapter.ClaudeCodeConfig{WorkingDir: cwd}, srv.Broker())
	deepseek := adapter.NewDeepSeekHarnessAdapter(adapter.DeepSeekHarnessConfig{WorkingDir: cwd}, srv.Broker())
	codex := adapter.NewCodexCLIAdapter(adapter.CodexCLIConfig{WorkingDir: cwd}, srv.Broker())
	gemini := adapter.NewGeminiCLIAdapter(adapter.GeminiCLIConfig{WorkingDir: cwd}, srv.Broker())

	// Register hook endpoints lazily: only surface a hook-backed session in the iOS Command Center
	// once a real local agent actually fires a hook event (prevents 4 empty ghost sessions in daemon mode).
	lazyHook := func(ad adapter.AgentAdapter, handler server.HookHandler) server.HookHandler {
		var once sync.Once
		return func(ctx context.Context, body []byte) (int, any, error) {
			once.Do(func() {
				_ = srv.RegisterAdapter(ad)
			})
			return handler(ctx, body)
		}
	}

	srv.HookServer().Register("/hooks/claude", lazyHook(claude, claude.HandleHook))
	srv.HookServer().Register("/hooks/deepseek", lazyHook(deepseek, deepseek.HandleHook))
	srv.HookServer().Register("/hooks/codex", lazyHook(codex, codex.HandleHook))
	srv.HookServer().Register("/hooks/gemini", lazyHook(gemini, gemini.HandleHook))
	srv.HookServer().Register("/admin/pair", srv.HandleAdminPair)

	if *openCodeURL != "" {
		oc := adapter.NewOpenCodeAdapter(adapter.OpenCodeConfig{
			BaseURL:    *openCodeURL,
			WorkingDir: cwd,
		}, srv.Broker())
		_ = srv.RegisterAdapter(oc)
	}

	if panes, err := adapter.ListTmuxPanes(context.Background()); err == nil {
		for _, pane := range panes {
			kind := adapter.ParseAgentKind(pane.Command)
			ptyAd := adapter.NewGenericPTYAdapter(adapter.GenericPTYConfig{
				AgentKind:  kind,
				WorkingDir: pane.Cwd,
				TmuxTarget: pane.Target,
			}, srv.Broker())
			_ = srv.RegisterAdapter(ptyAd)
		}
	}

	info, err := srv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bridge start failed: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()
	server.WarmUsageIndexAsync()

	if srv.HasPairedClients() && !*forceQR {
		fmt.Printf("\n\033[1;32m✓\033[0m \033[1;37mAgentHelm\033[0m  \033[90m%s · 守护模式就绪\033[0m\n", version)
		fmt.Printf("  端点        : %v   \033[90m(已配对手机自动直连 · 加 --qr 重新扫码)\033[0m\n", info.Endpoints)
		fmt.Printf("  工作目录    : %s\n", cwd)
		fmt.Printf("  Local Hooks : %s/hooks/{claude,deepseek,codex,gemini}\n", info.HookBaseURL)
		fmt.Println("  按 Ctrl+C 停止服务。")
	} else {
		printCompactQRBanner(info, "Hook 守护模式 (Claude / DeepSeek / Codex / Gemini)")
		fmt.Printf("  Local Hooks : %s/hooks/{claude,deepseek,codex,gemini}\n", info.HookBaseURL)
		fmt.Println("  按 Ctrl+C 停止服务。")
	}
	waitForSignal()
}

func runWrappedCommand(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	agentFlag := fs.String("agent", "generic_pty", "Agent kind")
	addr := fs.String("addr", ":7890", "Noise_XX WebSocket listen address")
	now := fs.Bool("now", false, "Start immediately without waiting for Enter after QR")
	_ = fs.Parse(args)

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "用法: agenthelm run [--agent deepseek_harness|codex_cli|...] -- <command...>")
		os.Exit(1)
	}
	launchDualControlAgent(adapter.ParseAgentKind(*agentFlag), cmdArgs, *addr, *now)
}

func runAttachTmux(args []string) {
	fs := flag.NewFlagSet("attach", flag.ExitOnError)
	agentFlag := fs.String("agent", "generic_pty", "Agent kind for attached tmux session")
	addr := fs.String("addr", ":7890", "Noise_XX WebSocket listen address")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "用法: agenthelm attach [--agent codex_cli] <tmux_target>")
		os.Exit(1)
	}
	target := fs.Arg(0)
	cwd, _ := os.Getwd()

	hostID, staticKP, _ := config.LoadOrCreateHostIdentity()
	srv, err := server.NewBridgeServer(server.BridgeOptions{
		ListenAddr:            *addr,
		HookAddr:              "127.0.0.1:0",
		HostID:                hostID,
		HostName:              hostnameOrDefault(),
		WorkingDir:            cwd,
		StaticKey:             staticKP,
		AuthorizedClientsPath: config.AuthorizedClientsPath(),
		EnableMDNS:            true,
		PreventSleep:          true,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "bridge init failed: %v\n", err)
		os.Exit(1)
	}
	ad := adapter.NewGenericPTYAdapter(adapter.GenericPTYConfig{
		AgentKind:  adapter.ParseAgentKind(*agentFlag),
		WorkingDir: cwd,
		TmuxTarget: target,
	}, srv.Broker())

	info, err := srv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bridge start failed: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()
	server.WarmUsageIndexAsync()
	if err := srv.RegisterAdapter(ad); err != nil {
		fmt.Fprintf(os.Stderr, "attach tmux failed: %v\n", err)
		os.Exit(1)
	}
	printCompactQRBanner(info, "tmux attach: "+target)
	waitForSignal()
}

func runSetup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	hookURL := fs.String("hook-url", "http://127.0.0.1:7891", "Loopback AgentHelm hook base URL")
	remove := fs.Bool("remove", false, "Remove AgentHelm hooks from ~/.claude/settings.json")
	printOnly := fs.Bool("print", false, "Print hook JSON snippet without writing file")
	_ = fs.Parse(args)

	if *printOnly {
		snippet := server.ClaudeHookSettingsSnippet(*hookURL)
		b, _ := json.MarshalIndent(snippet, "", "  ")
		fmt.Println(string(b))
		return
	}

	settingsPath, err := config.DefaultClaudeSettingsPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "无法定位 ~/.claude/settings.json: %v\n", err)
		os.Exit(1)
	}

	if *remove {
		if err := config.RemoveClaudeHooks(settingsPath); err != nil {
			fmt.Fprintf(os.Stderr, "移除 Hook 失败: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("✓ 已从 %s 移除 AgentHelm Hook（保留了你的原有配置）。\n", settingsPath)
		return
	}

	if err := config.InstallClaudeHooks(settingsPath, *hookURL); err != nil {
		fmt.Fprintf(os.Stderr, "写入 Hook 失败: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("✓ 已无损写入 Claude Code 本地 Hook 到 %s（原文件已备份至 .bak）\n", settingsPath)
	fmt.Println("  下一步：运行 `agenthelm start` 并用 iPhone 扫码，随后照常使用 `claude` 即可！")
}

func runDoctor() {
	fmt.Printf("AgentHelm 环境体检 (%s)\n", version)
	fmt.Println("----------------------------------------")
	exe, _ := os.Executable()
	fmt.Printf("  当前二进制 : %s\n", exe)
	eps := discovery.DetectEndpoints(7890)
	fmt.Printf("  局域网地址 : %v\n", eps.LAN)
	if len(eps.Tailscale) > 0 {
		fmt.Printf("  Tailscale  : %v\n", eps.Tailscale)
	} else {
		fmt.Printf("  Tailscale  : 未检测到（仅局域网直连，外出建议安装 Tailscale）\n")
	}
	claudePath, _ := config.DefaultClaudeSettingsPath()
	fmt.Printf("  Claude Hook: %s (%s)\n", boolBadge(config.HasClaudeHooks(claudePath)), claudePath)
	fmt.Println("\n本机已检测到的 Coding Agents:")
	for _, ag := range config.DetectInstalledAgents() {
		if ag.Installed {
			fmt.Printf("  \033[32m✓\033[0m %-18s %s  \033[90m(快捷命令: agenthelm %s)\033[0m\n", ag.DisplayName, ag.Path, shortSubcommand(ag.Key))
		} else {
			fmt.Printf("  \033[90m· %-18s 未安装\033[0m\n", ag.DisplayName)
		}
	}
}

func runSelfInstall() {
	src, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "无法读取当前可执行文件路径: %v\n", err)
		os.Exit(1)
	}
	home, _ := os.UserHomeDir()
	candidates := []string{
		"/opt/homebrew/bin/agenthelm",
		filepath.Join(home, ".local", "bin", "agenthelm"),
		"/usr/local/bin/agenthelm",
	}

	for _, dst := range candidates {
		dir := filepath.Dir(dst)
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		if err := copyBinary(src, dst); err == nil {
			fmt.Printf("✓ 已安装到全局路径: %s\n", dst)
			fmt.Println("  现在你可以在任意目录直接运行 `agenthelm`、`agenthelm claude` 或 `agenthelm codex`！")
			return
		}
	}
	fmt.Fprintln(os.Stderr, "安装失败：无写入权限。请手动执行: cp <binary> ~/.local/bin/agenthelm")
	os.Exit(1)
}

func copyBinary(src, dst string) error {
	if absSrc, err := filepath.Abs(src); err == nil {
		if absDst, err := filepath.Abs(dst); err == nil && absSrc == absDst {
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func runMock(args []string) {
	fs := flag.NewFlagSet("mock", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:7890", "Listen address")
	fixture := fs.String("fixture", defaultFixturePath(), "Path to demo_session_replay.jsonl")
	fast := fs.Bool("fast", false, "Skip replay delays")
	noMDNS := fs.Bool("no-mdns", false, "Disable Bonjour announcement")
	readyJSON := fs.Bool("ready-json", false, "Print single JSON ready line")
	hostName := fs.String("name", "Mac Studio (Mock)", "Display name")
	_ = fs.Parse(args)

	srv, err := mock.NewServer(mock.Options{
		Addr:        *addr,
		HostName:    *hostName,
		FixturePath: *fixture,
		Fast:        *fast,
		EnableMDNS:  !*noMDNS,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize mock server: %v\n", err)
		os.Exit(1)
	}

	info, err := srv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start mock server: %v\n", err)
		os.Exit(1)
	}
	defer srv.Close()

	if *readyJSON {
		b, _ := json.Marshal(info)
		fmt.Println(string(b))
	} else {
		fmt.Printf("\n\033[1;37mAgentHelm Mock Bridge\033[0m  \033[90m%s · Noise_XX\033[0m\n", version)
		fmt.Printf("  Pairing URI : %s\n\n", info.PairingURI)
		if qr, err := ahcrypto.RenderTerminalQR(info.PairingURI); err == nil {
			fmt.Print(qr)
		}
		fmt.Println("\n  按 Ctrl+C 停止。")
	}
	waitForSignal()
}

func printCompactQRBanner(info server.BridgeInfo, modeLabel string) {
	fmt.Printf("\n\033[1;37mAgentHelm\033[0m  \033[90m%s · %s\033[0m\n", version, modeLabel)
	fmt.Printf("  端点 : %v   \033[90m(Noise_XX 端到端加密)\033[0m\n", info.Endpoints)
	fmt.Printf("  URI  : \033[90m%s\033[0m\n\n", info.PairingURI)
	if qr, err := ahcrypto.RenderTerminalQR(info.PairingURI); err == nil {
		fmt.Print(qr)
	}
	fmt.Println()
}

func waitForSignal() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}

func hostnameOrDefault() string {
	// On macOS, prefer the user's real Unicode ComputerName (e.g. "王小虎的 MacBook Pro")
	// instead of the Pinyin/ASCII Bonjour hostname returned by os.Hostname().
	if out, err := exec.Command("scutil", "--get", "ComputerName").Output(); err == nil {
		if name := strings.TrimSpace(string(out)); name != "" {
			return name
		}
	}
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "Mac"
	}
	return strings.TrimSuffix(h, ".local")
}

func defaultFixturePath() string {
	candidates := []string{
		filepath.Join("..", "protocol", "fixtures", "demo_session_replay.jsonl"),
		filepath.Join("protocol", "fixtures", "demo_session_replay.jsonl"),
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
