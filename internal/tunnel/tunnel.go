package tunnel

import (
	"net"
	"strings"

	"ipcaster/internal/output"
)

func Test() *output.TunnelResult {
	res := &output.TunnelResult{}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, i := range ifaces {
			res.Interfaces = append(res.Interfaces, i.Name)
			name := strings.ToLower(i.Name)

			// ZeroTier
			if strings.HasPrefix(name, "zt") || strings.Contains(name, "zerotier") {
				res.HasZeroTier = true
				res.DetectedTunnels = append(res.DetectedTunnels, "ZeroTier ("+i.Name+")")
			}
			// WireGuard
			if strings.HasPrefix(name, "wg") {
				res.HasWireGuard = true
				res.DetectedTunnels = append(res.DetectedTunnels, "WireGuard ("+i.Name+")")
			}
			// Tailscale
			if strings.HasPrefix(name, "tailscale") {
				res.HasTailscale = true
				res.DetectedTunnels = append(res.DetectedTunnels, "Tailscale ("+i.Name+")")
			}
			// OpenVPN / generic TUN/TAP
			if strings.HasPrefix(name, "tun") || strings.HasPrefix(name, "tap") {
				res.HasOpenVPN = true // Assuming tun/tap is OpenVPN for simple heuristics
				res.DetectedTunnels = append(res.DetectedTunnels, "TUN/TAP/OpenVPN ("+i.Name+")")
			}
			// IPSec
			if strings.HasPrefix(name, "ipsec") {
				res.HasIPSec = true
				res.DetectedTunnels = append(res.DetectedTunnels, "IPSec ("+i.Name+")")
			}
			// macOS generic VPN (utun)
			if strings.HasPrefix(name, "utun") {
				res.DetectedTunnels = append(res.DetectedTunnels, "macOS VPN / utun ("+i.Name+")")
			}
		}
	}

	return res
}
