package discovery

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// BonjourServiceType is the mDNS service type declared in iOS Info.plist NSBonjourServices.
const BonjourServiceType = "_agenthelm._tcp"

// MDNSAdvertiser manages a Bonjour service advertisement lifecycle,
// automatically re-advertising if the Mac's DHCP LAN IP changes (e.g. Wi-Fi switch or wake from sleep).
type MDNSAdvertiser struct {
	cancel context.CancelFunc
	mu     sync.Mutex
	cmd    *exec.Cmd
}

// LocalMDNSHostname returns macOS's stable `<LocalHostName>.local` address (immune to DHCP IP changes).
func LocalMDNSHostname() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "scutil", "--get", "LocalHostName").Output()
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(string(out))
	if name == "" {
		return ""
	}
	return name + ".local"
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	var out strings.Builder
	for _, r := range s {
		if out.Len()+len(string(r)) > maxBytes {
			break
		}
		out.WriteRune(r)
	}
	return out.String()
}

// StartBonjour advertises `_agenthelm._tcp` with TXT keys (`hid`, `pv`, `ip`, `host`, `port`)
// so already-paired iPhones auto-heal instantly whenever the Mac's DHCP LAN IP changes.
func StartBonjour(parent context.Context, instanceName, hostID string, port int) (*MDNSAdvertiser, error) {
	if runtime.GOOS != "darwin" {
		return &MDNSAdvertiser{}, nil
	}
	if _, err := exec.LookPath("dns-sd"); err != nil {
		return &MDNSAdvertiser{}, nil
	}
	safeName := truncateUTF8Bytes(instanceName, 60)
	if safeName == "" {
		safeName = "AgentHelm"
	}
	ctx, cancel := context.WithCancel(parent)
	adv := &MDNSAdvertiser{cancel: cancel}

	startChild := func(ip, localHost string) (*exec.Cmd, <-chan struct{}, error) {
		args := []string{
			"-R",
			safeName,
			BonjourServiceType,
			"local.",
			fmt.Sprintf("%d", port),
			fmt.Sprintf("hid=%s", hostID),
			"pv=1",
			fmt.Sprintf("port=%d", port),
		}
		if ip != "" {
			args = append(args, "ip="+ip)
		}
		if localHost != "" {
			args = append(args, "host="+localHost)
		}
		cmd := exec.CommandContext(ctx, "dns-sd", args...)
		if err := cmd.Start(); err != nil {
			return nil, nil, err
		}
		exited := make(chan struct{})
		go func(c *exec.Cmd, ch chan struct{}) {
			_ = c.Wait()
			close(ch)
		}(cmd, exited)
		return cmd, exited, nil
	}

	curIP := primaryLANIPv4()
	curHost := LocalMDNSHostname()
	cmd, exited, err := startChild(curIP, curHost)
	if err != nil {
		cancel()
		return nil, err
	}
	adv.cmd = cmd

	// Watch for DHCP LAN IP changes OR unexpected dns-sd exit and refresh Bonjour TXT automatically
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		curExited := exited
		for {
			select {
			case <-ctx.Done():
				return
			case <-curExited:
				// dns-sd exited unexpectedly (e.g. mDNSResponder restart); wait briefly then re-register
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				curIP = primaryLANIPv4()
				curHost = LocalMDNSHostname()
				if nextCmd, nextExited, err := startChild(curIP, curHost); err == nil {
					adv.mu.Lock()
					adv.cmd = nextCmd
					adv.mu.Unlock()
					curExited = nextExited
				} else {
					ch := make(chan struct{})
					curExited = ch
				}
			case <-ticker.C:
				newIP := primaryLANIPv4()
				newHost := LocalMDNSHostname()
				if newIP == curIP && newHost == curHost {
					continue
				}
				curIP = newIP
				curHost = newHost
				adv.mu.Lock()
				old := adv.cmd
				adv.cmd = nil
				adv.mu.Unlock()
				if old != nil && old.Process != nil {
					_ = old.Process.Kill()
				}
				if nextCmd, nextExited, err := startChild(curIP, curHost); err == nil {
					adv.mu.Lock()
					adv.cmd = nextCmd
					adv.mu.Unlock()
					curExited = nextExited
				}
			}
		}
	}()

	return adv, nil
}

// Close stops advertising the Bonjour service.
func (a *MDNSAdvertiser) Close() {
	if a == nil {
		return
	}
	if a.cancel != nil {
		a.cancel()
	}
	a.mu.Lock()
	cmd := a.cmd
	a.cmd = nil
	a.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
