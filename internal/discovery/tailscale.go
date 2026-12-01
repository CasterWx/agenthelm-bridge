package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// Endpoints holds detected LAN and Tailscale reachable addresses for the Bridge.
type Endpoints struct {
	LAN       []string
	Tailscale []string
}

// All returns LAN endpoints first (for Happy Eyeballs preference) followed by Tailscale endpoints.
func (e Endpoints) All() []string {
	out := make([]string, 0, len(e.LAN)+len(e.Tailscale))
	out = append(out, e.LAN...)
	out = append(out, e.Tailscale...)
	return out
}

func isVirtualOrTunnelIface(name string) bool {
	low := strings.ToLower(name)
	for _, prefix := range []string{"utun", "tun", "tap", "bridge", "vmnet", "vmenet", "feth", "docker", "awdl", "llw", "anpi", "gif", "stf", "ap", "lo"} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

func isFakeIPOrBenchmark(ip4 net.IP) bool {
	// 198.18.0.0/15 is used by Clash/Surge/Mihomo Fake-IP TUN adapters
	return len(ip4) == 4 && ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)
}

// DetectEndpoints enumerates non-loopback LAN IPv4s, Tailscale CGNAT (100.64.0.0/10) IPs,
// and optionally the Tailscale MagicDNS hostname.
func DetectEndpoints(port int) Endpoints {
	var eps Endpoints
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			isVirt := isVirtualOrTunnelIface(iface.Name)
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				ipNet, ok := addr.(*net.IPNet)
				if !ok {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || isFakeIPOrBenchmark(ip4) {
					continue
				}
				ep := fmt.Sprintf("%s:%d", ip4.String(), port)
				if cgnat != nil && cgnat.Contains(ip4) {
					// Tailscale commonly binds CGNAT 100.64.0.0/10 on utun*
					eps.Tailscale = append(eps.Tailscale, ep)
				} else if !isVirt {
					eps.LAN = append(eps.LAN, ep)
				}
			}
		}
	}

	if localHost := LocalMDNSHostname(); localHost != "" {
		eps.LAN = append(eps.LAN, fmt.Sprintf("%s:%d", localHost, port))
	}
	if dnsName := detectTailscaleMagicDNS(); dnsName != "" {
		eps.Tailscale = append(eps.Tailscale, fmt.Sprintf("%s:%d", dnsName, port))
	}
	if len(eps.LAN) == 0 && len(eps.Tailscale) == 0 {
		eps.LAN = append(eps.LAN, fmt.Sprintf("127.0.0.1:%d", port))
	}
	return eps
}

// primaryLANIPv4 returns the first active physical non-loopback, non-CGNAT LAN IPv4 address (e.g. 192.168.18.221).
func primaryLANIPv4() string {
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isVirtualOrTunnelIface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || isFakeIPOrBenchmark(ip4) {
				continue
			}
			if cgnat != nil && cgnat.Contains(ip4) {
				continue
			}
			return ip4.String()
		}
	}
	return ""
}

func detectTailscaleMagicDNS() string {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
	if err != nil {
		return ""
	}
	var status struct {
		Self struct {
			DNSName string `json:"DNSName"`
		} `json:"Self"`
	}
	if err := json.Unmarshal(out, &status); err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.TrimSpace(status.Self.DNSName), ".")
}
