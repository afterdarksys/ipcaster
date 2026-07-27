package network

import (
	"fmt"
	"math"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type PingStats struct {
	Target       string
	IP           net.IP
	Sent         int
	Received     int
	PacketLoss   float64
	MinLatencyMs float64
	MaxLatencyMs float64
	AvgLatencyMs float64
	JitterMs     float64
	Protocol     string
}

// Ping sends ICMP echo requests to the target
func Ping(target string, count int, timeout time.Duration) (*PingStats, error) {
	ips, err := net.LookupIP(target)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("failed to resolve target %s: %w", target, err)
	}

	ip := ips[0]
	isIPv6 := ip.To4() == nil

	network := "ip4:icmp"
	if isIPv6 {
		network = "ip6:ipv6-icmp"
	}

	// Try privileged ICMP first
	bindAddr := "0.0.0.0"
	if isIPv6 {
		bindAddr = "::"
	}
	conn, err := icmp.ListenPacket(network, bindAddr)
	if err != nil {
		// Fallback to unprivileged datagram ICMP if supported (macOS/Linux)
		network = "udp4"
		if isIPv6 {
			network = "udp6"
		}
		conn, err = icmp.ListenPacket(network, bindAddr)
		if err != nil {
			return nil, fmt.Errorf("failed to listen for ICMP (requires root or unprivileged ICMP support): %w", err)
		}
	}
	defer conn.Close()

	stats := &PingStats{
		Target:       target,
		IP:           ip,
		MinLatencyMs: math.MaxFloat64,
		MaxLatencyMs: 0,
		Protocol:     "ICMP",
	}

	if isIPv6 {
		stats.Protocol = "ICMPv6"
	}

	var latencies []float64

	for i := 0; i < count; i++ {
		stats.Sent++
		var msgType icmp.Type = ipv4.ICMPTypeEcho
		if isIPv6 {
			msgType = ipv6.ICMPTypeEchoRequest
		}

		msg := icmp.Message{
			Type: msgType,
			Code: 0,
			Body: &icmp.Echo{
				ID:   os.Getpid() & 0xffff,
				Seq:  i + 1,
				Data: []byte("IPCASTER-PING-TEST"),
			},
		}

		b, err := msg.Marshal(nil)
		if err != nil {
			continue
		}

		var dst net.Addr = &net.IPAddr{IP: ip}
		if network == "udp4" || network == "udp6" {
			dst = &net.UDPAddr{IP: ip}
		}

		start := time.Now()
		if _, err := conn.WriteTo(b, dst); err != nil {
			continue
		}

		conn.SetReadDeadline(time.Now().Add(timeout))
		reply := make([]byte, 1500)
		n, peer, err := conn.ReadFrom(reply)
		if err != nil {
			continue
		}

		// Verify peer IP
		var peerIP net.IP
		switch p := peer.(type) {
		case *net.IPAddr:
			peerIP = p.IP
		case *net.UDPAddr:
			peerIP = p.IP
		}

		if !peerIP.Equal(ip) {
			continue
		}

		var rm *icmp.Message
		if isIPv6 {
			rm, err = icmp.ParseMessage(58, reply[:n]) // Protocol 58 for IPv6-ICMP
		} else {
			rm, err = icmp.ParseMessage(1, reply[:n]) // Protocol 1 for ICMP
		}
		if err != nil {
			continue
		}

		if rm.Type != ipv4.ICMPTypeEchoReply && rm.Type != ipv6.ICMPTypeEchoReply {
			continue
		}
		echo, ok := rm.Body.(*icmp.Echo)
		if !ok || echo.ID != os.Getpid()&0xffff || echo.Seq != i+1 {
			continue
		}

		rtt := time.Since(start).Seconds() * 1000
		latencies = append(latencies, rtt)
		stats.Received++
		if rtt < stats.MinLatencyMs {
			stats.MinLatencyMs = rtt
		}
		if rtt > stats.MaxLatencyMs {
			stats.MaxLatencyMs = rtt
		}

		time.Sleep(100 * time.Millisecond)
	}

	if stats.Sent > 0 {
		stats.PacketLoss = 100.0 * (float64(stats.Sent-stats.Received) / float64(stats.Sent))
	}

	if stats.Received > 0 {
		var sum float64
		for _, l := range latencies {
			sum += l
		}
		stats.AvgLatencyMs = sum / float64(len(latencies))

		// Calculate Jitter
		if len(latencies) > 1 {
			var diffSum float64
			for i := 1; i < len(latencies); i++ {
				diffSum += math.Abs(latencies[i] - latencies[i-1])
			}
			stats.JitterMs = diffSum / float64(len(latencies)-1)
		}
	} else {
		stats.MinLatencyMs = 0
	}

	return stats, nil
}
