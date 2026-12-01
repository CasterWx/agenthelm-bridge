# AgentHelm Bridge

**Zero-cloud, end-to-end encrypted (`Noise_XX_25519_ChaChaPoly_SHA256`) workstation daemon for the AgentHelm iOS app.**

Control your local **Codex**, **Claude Code**, **DeepSeek Harness**, **Gemini CLI**, and terminal sessions directly from your iPhone over LAN Wi-Fi or Tailscale — with zero cloud relays and zero plaintext leaves your machine.

---

## Quick Install (macOS & Linux)

### Option 1: One-Line Installer (Recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/CasterWx/agenthelm-bridge/main/install.sh | sh
```

The installer verifies SHA256 checksums, installs `agenthelm`, sets up the background service (`launchd` on macOS / `systemd --user` on Linux), and displays your QR code for immediate iPhone pairing.

### Option 2: Homebrew (macOS)

```bash
brew install casterwx/tap/agenthelm
agenthelm service install
agenthelm pair
```

---

## Common Commands

| Command | Description |
| --- | --- |
| `agenthelm service install` | Install & start persistent background service (macOS LaunchAgent / Linux `systemd --user`) |
| `agenthelm service status` | Check background daemon status (`start` / `stop` / `restart` / `uninstall`) |
| `agenthelm pair` | Print a fresh 15-minute pairing QR code (reuses running daemon, supports multi-device pairing) |
| `agenthelm setup` | Install non-destructive Claude Code hooks into `~/.claude/settings.json` (`--remove` to uninstall) |
| `agenthelm doctor` | Check detected AI coding agents, LAN/Tailscale endpoints, and Hook status |
| `agenthelm claude` / `codex` / `gemini` | Launch dual-control interactive PTY sessions |

## Remote Access (Outside LAN)

Install [Tailscale](https://tailscale.com) on both your workstation and iPhone. `agenthelm pair` automatically embeds your LAN IP, `.local` Bonjour hostname, Tailscale IP (`100.x.x.x`), and MagicDNS (`*.ts.net`) inside the pairing QR code for seamless LAN-first / Tailscale failover.

## Security Model

- **End-to-End Encrypted**: Every control RPC, diff, code view, and raw PTY stream is encrypted with **Noise_XX (`X25519` + `ChaCha20-Poly1305` + `SHA256`)**.
- **Single-Use QR Pairing**: Each QR code carries a single-use expiring token + host static public key fingerprint (`SAS`).
- **Loopback-Only Hooks**: Local HTTP hooks bind strictly to `127.0.0.1:7891`.

## License

MIT
