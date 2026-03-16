package unicast

import (
	"net"
	"time"

	"ipcaster/internal/output"
)

// Test performs unicast connectivity checks (TCP connect only for unprivileged support)
// For a robust tool we would use ICMP but that often requires root or special sysctl.
// We'll stick to TCP Connect to port 80/443 or UDP for now as a "ping" substitute.
func Test(target string) *output.UnicastResult {
	res := &output.UnicastResult{
		Target: target,
	}

	start := time.Now()
	// Try TCP connection to port 443 first
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(target, "443"), 2*time.Second)
	if err == nil {
		conn.Close()
		res.Reachable = true
		res.Protocol = "TCP/443"
	} else {
		// Fallback to port 80
		conn, err = net.DialTimeout("tcp", net.JoinHostPort(target, "80"), 2*time.Second)
		if err == nil {
			conn.Close()
			res.Reachable = true
			res.Protocol = "TCP/80"
		} else {
			res.Reachable = false
			res.Protocol = "None"
		}
	}
	
	duration := time.Since(start)
	if res.Reachable {
		res.LatencyMs = float64(duration.Milliseconds())
	}

	return res
}
