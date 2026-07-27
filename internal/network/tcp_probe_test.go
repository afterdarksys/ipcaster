package network

import (
	"net"
	"testing"
)

func TestTCPProbeFlags(t *testing.T) {
	tests := map[TCPProbeType]byte{
		TCPProbeSYN:  0x02,
		TCPProbeFIN:  0x01,
		TCPProbeXMAS: 0x29,
		TCPProbeNULL: 0x00,
	}
	for kind, want := range tests {
		if got := tcpFlags(kind); got != want {
			t.Errorf("tcpFlags(%q) = %#x, want %#x", kind, got, want)
		}
	}
}

func TestTCPPacketChecksums(t *testing.T) {
	tests := []struct {
		name, src, dst string
	}{
		{"ipv4", "192.0.2.10", "198.51.100.20"},
		{"ipv6", "2001:db8::10", "2001:db8::20"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src, dst := net.ParseIP(tt.src), net.ParseIP(tt.dst)
			packet := buildTCPPacket(src, dst, 53000, 443, 12345, tcpFlags(TCPProbeSYN))
			if got := tcpChecksum(src, dst, packet); got != 0 {
				t.Fatalf("checksum validation = %#x, want 0", got)
			}
		})
	}
}
