package capture

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func fixture(t *testing.T, ng bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var write func(gopacket.CaptureInfo, []byte) error
	var flush func() error
	if ng {
		writer, err := pcapgo.NewNgWriter(&buf, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatal(err)
		}
		write = writer.WritePacket
		flush = writer.Flush
	} else {
		writer := pcapgo.NewWriterNanos(&buf)
		if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			t.Fatal(err)
		}
		write = writer.WritePacket
	}
	frame := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: make(net.HardwareAddr, 6), DstMAC: make(net.HardwareAddr, 6), EthernetType: layers.EthernetTypeDot1Q},
		&layers.Dot1Q{VLANIdentifier: 12, Type: layers.EthernetTypeIPv6},
		&layers.IPv6{Version: 6, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2"), HopLimit: 60, NextHeader: layers.IPProtocolTCP},
		&layers.TCP{SrcPort: 4321, DstPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	for i, data := range [][]byte{frame.Bytes(), frame.Bytes(), {1, 2}} {
		if err := write(gopacket.CaptureInfo{Timestamp: time.Unix(10, 123), CaptureLength: len(data), Length: len(frame.Bytes()) + i/2}, data); err != nil {
			t.Fatal(err)
		}
	}
	if flush != nil {
		if err := flush(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestRead(t *testing.T) {
	for _, ng := range []bool{false, true} {
		data := fixture(t, ng)
		r, err := Read(bytes.NewReader(data), Options{Limit: 5, InitialTTL: 64})
		if err != nil {
			t.Fatal(err)
		}
		if r.LimitReached || r.Protocols["TCP"] != 2 || r.Duplicates != 1 || r.Truncated != 1 || r.DecodeErrors != 1 {
			t.Fatalf("ng=%t: %+v", ng, r)
		}
		row := r.Packets[0]
		if row["vlan"] != "12" || row["hops"] != "4" || row["dst"] != "[2001:db8::2]:443" || row["time"] != "1970-01-01T00:00:10.000000123Z" {
			t.Fatal(row)
		}
		r, err = Read(bytes.NewReader(data), Options{Limit: 1})
		if err != nil || !r.LimitReached || len(r.Packets) != 1 {
			t.Fatal(r, err)
		}
		if _, err := Read(bytes.NewReader(data[:len(data)-1]), Options{Limit: 5}); err == nil {
			t.Fatal("accepted incomplete capture")
		}
	}
}

func TestInvalid(t *testing.T) {
	data := fixture(t, true)
	binary.LittleEndian.PutUint32(data[4:], maxBlock+4)
	for _, b := range [][]byte{nil, []byte("invalid capture"), data} {
		if _, err := Read(bytes.NewReader(b), Options{Limit: 5}); err == nil {
			t.Fatal("invalid capture accepted")
		}
	}
	for _, opt := range []Options{{}, {Limit: 100001}, {Limit: 2, InitialTTL: 256}, {Limit: 2, Filter: "tcp and ("}} {
		if _, err := Read(bytes.NewReader(fixture(t, false)), opt); err == nil {
			t.Fatal(opt)
		}
	}
}
