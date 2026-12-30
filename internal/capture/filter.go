//go:build !libpcap || !cgo

package capture

import (
	"errors"
	"github.com/google/gopacket/layers"
)

func compile(_ layers.LinkType, _ string) (matcher, error) {
	return nil, errors.New("rebuild with CGO enabled and -tags libpcap to use --pcap-filter")
}
