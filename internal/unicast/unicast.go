package unicast

import (
	"net"
	"time"

	"ipcaster/internal/network"
	"ipcaster/internal/output"
)

// Test performs unicast connectivity checks using ICMP ping with a fallback to TCP
func Test(target string) *output.UnicastResult {
	res := &output.UnicastResult{
		Target: target,
	}

	// Try ICMP Ping first (5 packets, 1s timeout each)
	stats, err := network.Ping(target, 5, time.Second)
	if err == nil && stats.Received > 0 {
		res.Reachable = true
		res.Protocol = stats.Protocol
		res.PacketLoss = stats.PacketLoss
		res.LatencyMs = stats.AvgLatencyMs
		res.MinLatencyMs = stats.MinLatencyMs
		res.MaxLatencyMs = stats.MaxLatencyMs
		res.JitterMs = stats.JitterMs
		return res
	}
	if stats != nil {
		// Preserve the ICMP loss figure even when TCP proves the host reachable.
		res.PacketLoss = stats.PacketLoss
	}

	// If ICMP ping failed or 100% loss, fallback to TCP (maybe blocked by firewall)
	// For fallback, we only calculate basic Reachable and LatencyMs
	fallback := runTCPFallback(target)
	if fallback != nil {
		res.Reachable = fallback.Reachable
		res.Protocol = fallback.Protocol
		res.LatencyMs = fallback.LatencyMs
	} else {
		res.Reachable = false
		res.Protocol = "None"
		res.PacketLoss = 100.0
	}

	return res
}

func runTCPFallback(target string) *output.UnicastResult {
	res := &output.UnicastResult{}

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
			return nil
		}
	}
	
	duration := time.Since(start)
	res.LatencyMs = float64(duration.Milliseconds())
	return res
}
