package network

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"ipcaster/internal/output"
)

type TracerouteConfig struct {
	Target   string
	Protocol string // "icmp", "udp", "tcp"
	MaxHops  int
	Timeout  time.Duration
}

// Traceroute performs a multi-protocol traceroute
func Traceroute(cfg TracerouteConfig) ([]output.Hop, error) {
	ips, err := net.LookupIP(cfg.Target)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("failed to resolve target %s: %w", cfg.Target, err)
	}

	ip := ips[0]
	isIPv6 := ip.To4() == nil

	if cfg.MaxHops == 0 {
		cfg.MaxHops = 30
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}

	var hops []output.Hop

	switch cfg.Protocol {
	case "icmp":
		hops, err = traceICMP(ip, isIPv6, cfg)
	case "tcp":
		hops, err = traceTCP(ip, isIPv6, cfg)
	case "udp":
		hops, err = traceUDP(ip, isIPv6, cfg)
	default:
		// Default to ICMP
		hops, err = traceICMP(ip, isIPv6, cfg)
	}

	return hops, err
}

func traceICMP(ip net.IP, isIPv6 bool, cfg TracerouteConfig) ([]output.Hop, error) {
	network := "ip4:icmp"
	if isIPv6 {
		network = "ip6:ipv6-icmp"
	}

	// Try privileged ICMP
	bindAddr := "0.0.0.0"
	if isIPv6 {
		bindAddr = "::"
	}
	conn, err := icmp.ListenPacket(network, bindAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen for ICMP: %w", err)
	}
	defer conn.Close()

	var pconn4 *ipv4.PacketConn
	var pconn6 *ipv6.PacketConn
	if !isIPv6 {
		pconn4 = conn.IPv4PacketConn()
	} else {
		pconn6 = conn.IPv6PacketConn()
	}

	var hops []output.Hop

	for ttl := 1; ttl <= cfg.MaxHops; ttl++ {
		if !isIPv6 {
			if err := pconn4.SetTTL(ttl); err != nil {
				return nil, err
			}
		} else {
			if err := pconn6.SetHopLimit(ttl); err != nil {
				return nil, err
			}
		}

		var msgType icmp.Type = ipv4.ICMPTypeEcho
		if isIPv6 {
			msgType = ipv6.ICMPTypeEchoRequest
		}

		msg := icmp.Message{
			Type: msgType,
			Code: 0,
			Body: &icmp.Echo{
				ID:   os.Getpid() & 0xffff,
				Seq:  ttl,
				Data: []byte("IPCASTER-TRACE"),
			},
		}

		b, err := msg.Marshal(nil)
		if err != nil {
			continue
		}

		start := time.Now()
		if _, err := conn.WriteTo(b, &net.IPAddr{IP: ip}); err != nil {
			continue
		}

		hop := output.Hop{TTL: ttl, Timeout: true}

		conn.SetReadDeadline(time.Now().Add(cfg.Timeout))
		reply := make([]byte, 1500)
		n, peer, err := conn.ReadFrom(reply)

		if err == nil {
			var peerIP string
			switch p := peer.(type) {
			case *net.IPAddr:
				peerIP = p.IP.String()
			case *net.UDPAddr:
				peerIP = p.IP.String()
			}

			hop.IP = peerIP
			hop.RTTMs = float64(time.Since(start).Milliseconds())
			hop.Timeout = false

			// Simple ASN/Host lookup - in a real app this would use a fast library or API
			names, _ := net.LookupAddr(peerIP)
			if len(names) > 0 {
				hop.Host = names[0]
			}
		}

		hops = append(hops, hop)

		// Did we reach the target?
		if !hop.Timeout && hop.IP == ip.String() {
			break
		}

		// Parse message to see if it's echo reply (reached target) or time exceeded
		if err == nil {
			var rm *icmp.Message
			if isIPv6 {
				rm, err = icmp.ParseMessage(58, reply[:n])
			} else {
				rm, err = icmp.ParseMessage(1, reply[:n])
			}
			if err == nil {
				if echo, ok := rm.Body.(*icmp.Echo); ok && echo.ID == os.Getpid()&0xffff && echo.Seq == ttl && (rm.Type == ipv4.ICMPTypeEchoReply || rm.Type == ipv6.ICMPTypeEchoReply) {
					break
				}
			}
		}
	}

	return hops, nil
}

func traceUDP(ip net.IP, isIPv6 bool, cfg TracerouteConfig) ([]output.Hop, error) {
	network := "ip4:icmp"
	if isIPv6 {
		network = "ip6:ipv6-icmp"
	}

	// Try privileged ICMP Listener to catch Time Exceeded
	bindAddr := "0.0.0.0"
	if isIPv6 {
		bindAddr = "::"
	}
	conn, err := icmp.ListenPacket(network, bindAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen for ICMP (required for UDP traceroute): %w", err)
	}
	defer conn.Close()

	var hops []output.Hop
	port := 33434

	for ttl := 1; ttl <= cfg.MaxHops; ttl++ {
		// Create a UDP connection
		udpNetwork := "udp4"
		if isIPv6 {
			udpNetwork = "udp6"
		}

		targetAddr := net.JoinHostPort(ip.String(), strconv.Itoa(port+ttl))
		udpConn, err := net.Dial(udpNetwork, targetAddr)
		if err != nil {
			return nil, err
		}

		// Set TTL
		if !isIPv6 {
			if err := ipv4.NewConn(udpConn).SetTTL(ttl); err != nil {
				udpConn.Close()
				return nil, err
			}
		} else {
			if err := ipv6.NewConn(udpConn).SetHopLimit(ttl); err != nil {
				udpConn.Close()
				return nil, err
			}
		}

		start := time.Now()
		_, err = udpConn.Write([]byte("IPCASTER-UDP-TRACE"))
		udpConn.Close()

		if err != nil {
			continue
		}

		hop := output.Hop{TTL: ttl, Timeout: true}

		conn.SetReadDeadline(time.Now().Add(cfg.Timeout))
		reply := make([]byte, 1500)
		for {
			n, peer, err := conn.ReadFrom(reply)
			if err != nil {
				break
			}

			// Parse ICMP
			var rm *icmp.Message
			if isIPv6 {
				rm, err = icmp.ParseMessage(58, reply[:n])
			} else {
				rm, err = icmp.ParseMessage(1, reply[:n])
			}

			if err != nil {
				continue
			}

			// We are looking for TimeExceeded or DestinationUnreachable
			isMatch := false
			if rm.Type == ipv4.ICMPTypeTimeExceeded || rm.Type == ipv6.ICMPTypeTimeExceeded {
				isMatch = true
			} else if rm.Type == ipv4.ICMPTypeDestinationUnreachable || rm.Type == ipv6.ICMPTypeDestinationUnreachable {
				isMatch = true
			}

			if isMatch {
				var peerIP string
				switch p := peer.(type) {
				case *net.IPAddr:
					peerIP = p.IP.String()
				case *net.UDPAddr:
					peerIP = p.IP.String()
				}

				hop.IP = peerIP
				hop.RTTMs = float64(time.Since(start).Milliseconds())
				hop.Timeout = false

				names, _ := net.LookupAddr(peerIP)
				if len(names) > 0 {
					hop.Host = names[0]
				}
				break
			}
		}

		hops = append(hops, hop)

		// Did we reach the target?
		if !hop.Timeout && hop.IP == ip.String() {
			break
		}
	}

	return hops, nil
}

func traceTCP(ip net.IP, isIPv6 bool, cfg TracerouteConfig) ([]output.Hop, error) {
	if isIPv6 {
		return nil, fmt.Errorf("TCP traceroute for IPv6 not yet implemented")
	}

	// Try privileged ICMP Listener to catch Time Exceeded
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("failed to listen for ICMP: %w", err)
	}
	defer conn.Close()

	// Create IP raw socket to send TCP packets
	tcpConn, err := net.ListenPacket("ip4:tcp", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("failed to create raw TCP socket (requires root): %w", err)
	}
	defer tcpConn.Close()

	rawConn, err := ipv4.NewRawConn(tcpConn)
	if err != nil {
		return nil, err
	}

	// Find local IP for pseudo header
	localIP := getLocalIP(ip)
	if localIP == nil {
		return nil, fmt.Errorf("could not determine local IP for routing to %s", ip)
	}

	var hops []output.Hop
	dstPort := uint16(80)

	for ttl := 1; ttl <= cfg.MaxHops; ttl++ {
		srcPort := uint16(33434 + ttl)
		tcpHeader := buildTCPSYN(localIP, ip, srcPort, dstPort, uint32(ttl*1000))

		ipHeader := &ipv4.Header{
			Version:  ipv4.Version,
			Len:      ipv4.HeaderLen,
			TotalLen: ipv4.HeaderLen + len(tcpHeader),
			TTL:      ttl,
			Protocol: 6, // TCP
			Dst:      ip,
			Src:      localIP,
		}

		start := time.Now()
		if err := rawConn.WriteTo(ipHeader, tcpHeader, nil); err != nil {
			return nil, err
		}

		hop := output.Hop{TTL: ttl, Timeout: true}

		conn.SetReadDeadline(time.Now().Add(cfg.Timeout))
		reply := make([]byte, 1500)

		for {
			n, peer, err := conn.ReadFrom(reply)
			if err != nil {
				break
			}

			rm, err := icmp.ParseMessage(1, reply[:n])
			if err != nil {
				continue
			}

			isMatch := false
			if rm.Type == ipv4.ICMPTypeTimeExceeded || rm.Type == ipv4.ICMPTypeDestinationUnreachable || rm.Type == ipv4.ICMPTypeEchoReply {
				isMatch = true
			}

			if isMatch {
				var peerIP string
				switch p := peer.(type) {
				case *net.IPAddr:
					peerIP = p.IP.String()
				}

				hop.IP = peerIP
				hop.RTTMs = float64(time.Since(start).Milliseconds())
				hop.Timeout = false

				names, _ := net.LookupAddr(peerIP)
				if len(names) > 0 {
					hop.Host = names[0]
				}
				break
			}
		}

		hops = append(hops, hop)

		// If we reached the target, we should also look for SYN-ACK or RST.
		// Since we didn't listen on the TCP socket for the response to avoid complexity
		// we rely on ICMP Time Exceeded. If we don't get it, we assume we hit the end or timeout.
		if !hop.Timeout && hop.IP == ip.String() {
			break
		}
	}

	return hops, nil
}

func getLocalIP(dst net.IP) net.IP {
	conn, err := net.Dial("udp", fmt.Sprintf("%s:80", dst.String()))
	if err != nil {
		return net.ParseIP("0.0.0.0")
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).IP
}

func buildTCPSYN(src, dst net.IP, srcPort, dstPort uint16, seq uint32) []byte {
	tcp := make([]byte, 20)
	tcp[0] = byte(srcPort >> 8)
	tcp[1] = byte(srcPort)
	tcp[2] = byte(dstPort >> 8)
	tcp[3] = byte(dstPort)
	tcp[4] = byte(seq >> 24)
	tcp[5] = byte(seq >> 16)
	tcp[6] = byte(seq >> 8)
	tcp[7] = byte(seq)
	// ack is 0
	tcp[12] = 0x50 // 5 << 4, header len 20
	tcp[13] = 0x02 // SYN flag
	tcp[14] = 0xfa // Window size 64000
	tcp[15] = 0x00

	// Pseudo header for checksum
	pseudo := make([]byte, 12+len(tcp))
	copy(pseudo[0:4], src.To4())
	copy(pseudo[4:8], dst.To4())
	pseudo[9] = 6 // Protocol TCP
	pseudo[10] = byte(len(tcp) >> 8)
	pseudo[11] = byte(len(tcp))
	copy(pseudo[12:], tcp)

	checksum := calculateChecksum(pseudo)
	tcp[16] = byte(checksum >> 8)
	tcp[17] = byte(checksum)

	return tcp
}

func calculateChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ChecksumValid reports whether an Internet checksum-protected packet is valid.
// It accepts an even or odd-length packet and is useful for validating captured
// ICMP/TCP/UDP probes before classifying a response.
func ChecksumValid(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	return calculateChecksum(data) == 0
}
