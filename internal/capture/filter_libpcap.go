//go:build libpcap && cgo

package capture

import (
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func compile(link layers.LinkType, expr string) (matcher, error) {
	// LINKTYPE_RAW on disk differs from the host's DLT_RAW value.
	if link == layers.LinkTypeRaw {
		link = layers.LinkType(pcap.DatalinkNameToVal("RAW"))
	}
	b, err := pcap.NewBPF(link, maxBlock, expr)
	if err != nil {
		return nil, err
	}
	return b.Matches, nil
}
