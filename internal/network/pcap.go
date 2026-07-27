package network

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
)

type PCAPPacket struct {
	TimestampSec, TimestampUSec uint32
	Data                        []byte
}

// ReadPCAP reads classic libpcap files (microsecond or nanosecond timestamps).
func ReadPCAP(path string) ([]PCAPPacket, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var h [24]byte
	if _, err = io.ReadFull(f, h[:]); err != nil {
		return nil, err
	}
	var order binary.ByteOrder = binary.LittleEndian
	magic := binary.LittleEndian.Uint32(h[:4])
	if magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1 {
		order = binary.BigEndian
	}
	if magic != 0xa1b2c3d4 && magic != 0xd4c3b2a1 && magic != 0xa1b23c4d && magic != 0x4d3cb2a1 {
		return nil, fmt.Errorf("unsupported pcap format")
	}
	var out []PCAPPacket
	for {
		var ph [16]byte
		if _, err = io.ReadFull(f, ph[:]); err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		n := order.Uint32(ph[8:12])
		if n > 64<<20 {
			return nil, fmt.Errorf("pcap packet too large: %d", n)
		}
		data := make([]byte, n)
		if _, err = io.ReadFull(f, data); err != nil {
			return nil, err
		}
		out = append(out, PCAPPacket{order.Uint32(ph[:4]), order.Uint32(ph[4:8]), data})
	}
	return out, nil
}

// ReplayPCAP replays IPv4 packets through a raw IP socket. It requires the
// platform's raw-socket privilege and intentionally does not alter captures.
func ReplayPCAP(path string) error {
	packets, err := ReadPCAP(path)
	if err != nil {
		return err
	}
	c, err := net.ListenPacket("ip4:ip", "0.0.0.0")
	if err != nil {
		return fmt.Errorf("pcap replay requires raw socket privilege: %w", err)
	}
	defer c.Close()
	for _, p := range packets {
		if len(p.Data) < 20 {
			continue
		}
		dst := net.IP(p.Data[16:20])
		if _, err = c.WriteTo(p.Data, &net.IPAddr{IP: dst}); err != nil {
			return err
		}
	}
	return nil
}
