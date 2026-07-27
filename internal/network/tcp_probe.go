package network

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// TCPProbeType is the flag combination used for a raw TCP port probe.
type TCPProbeType string

const (
	TCPProbeSYN  TCPProbeType = "syn"
	TCPProbeFIN  TCPProbeType = "fin"
	TCPProbeXMAS TCPProbeType = "xmas"
	TCPProbeNULL TCPProbeType = "null"
)

// ProbeTCP sends one TCP probe and classifies its reply. Raw sockets normally
// require root (or CAP_NET_RAW on Linux).  Silence for FIN/XMAS/NULL is
// intentionally reported as open|filtered, as TCP cannot distinguish those.
func ProbeTCP(target string, port int, kind TCPProbeType, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	remote, local, err := probeAddresses(target, port)
	if err != nil {
		return "", err
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid TCP port %d", port)
	}

	var rawNetwork string
	if remote.IP.To4() == nil {
		rawNetwork = "ip6:tcp"
	} else {
		rawNetwork = "ip4:tcp"
	}
	conn, err := net.ListenIP(rawNetwork, &net.IPAddr{IP: local})
	if err != nil {
		return "", fmt.Errorf("open raw TCP socket (%s): %w", rawNetwork, err)
	}
	defer conn.Close()

	srcPort, err := randomPort()
	if err != nil {
		return "", err
	}
	seq := randomUint32()
	packet := buildTCPPacket(local, remote.IP, srcPort, uint16(port), seq, tcpFlags(kind))
	if _, err := conn.WriteToIP(packet, remote); err != nil {
		return "", fmt.Errorf("send %s probe: %w", kind, err)
	}

	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromIP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if kind == TCPProbeSYN {
					return "filtered", nil
				}
				return "open|filtered", nil
			}
			return "", fmt.Errorf("read %s probe response: %w", kind, err)
		}
		if !from.IP.Equal(remote.IP) || n < 20 {
			continue
		}
		// An IPConn for an IP protocol returns the transport payload: TCP starts
		// at byte zero, for both IPv4 and IPv6.
		if binary.BigEndian.Uint16(buf[0:2]) != uint16(port) || binary.BigEndian.Uint16(buf[2:4]) != srcPort {
			continue
		}
		flags := buf[13]
		if flags&0x04 != 0 { // RST
			return "closed", nil
		}
		if kind == TCPProbeSYN && flags&0x12 == 0x12 { // SYN|ACK
			return "open", nil
		}
	}
}

func probeAddresses(target string, port int) (*net.IPAddr, net.IP, error) {
	remote, err := net.ResolveIPAddr("ip", target)
	if err != nil || remote.IP == nil {
		return nil, nil, fmt.Errorf("resolve target %q: %w", target, err)
	}
	// A UDP dial selects the correct source address without sending a packet.
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: remote.IP, Port: port, Zone: remote.Zone})
	if err != nil {
		return nil, nil, fmt.Errorf("select source address for %q: %w", target, err)
	}
	defer c.Close()
	local := c.LocalAddr().(*net.UDPAddr).IP
	return remote, local, nil
}

func tcpFlags(kind TCPProbeType) byte {
	switch kind {
	case TCPProbeSYN:
		return 0x02
	case TCPProbeFIN:
		return 0x01
	case TCPProbeXMAS:
		return 0x29 // FIN, PSH, URG
	case TCPProbeNULL:
		return 0
	default:
		return 0
	}
}

func buildTCPPacket(src, dst net.IP, srcPort, dstPort uint16, seq uint32, flags byte) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(src, dst, tcp))
	return tcp
}

func tcpChecksum(src, dst net.IP, tcp []byte) uint16 {
	pseudo := make([]byte, 0, 40+len(tcp))
	if src4, dst4 := src.To4(), dst.To4(); src4 != nil && dst4 != nil {
		pseudo = append(pseudo, src4...)
		pseudo = append(pseudo, dst4...)
		pseudo = append(pseudo, 0, 6, byte(len(tcp)>>8), byte(len(tcp)))
	} else {
		pseudo = append(pseudo, src.To16()...)
		pseudo = append(pseudo, dst.To16()...)
		pseudo = append(pseudo, byte(len(tcp)>>24), byte(len(tcp)>>16), byte(len(tcp)>>8), byte(len(tcp)))
		pseudo = append(pseudo, 0, 0, 0, 6)
	}
	pseudo = append(pseudo, tcp...)
	var sum uint32
	for i := 0; i < len(pseudo); i += 2 {
		word := uint32(pseudo[i]) << 8
		if i+1 < len(pseudo) {
			word |= uint32(pseudo[i+1])
		}
		sum += word
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func randomPort() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return 49152 + binary.BigEndian.Uint16(b[:])%16384, nil
}

func randomUint32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint32(b[:])
	}
	return uint32(time.Now().UnixNano())
}
