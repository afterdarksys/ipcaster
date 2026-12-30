//go:build libpcap && cgo

package capture

import (
	"bytes"
	"testing"

	"github.com/google/gopacket/layers"
)

func TestBPF(t *testing.T) {
	for _, ng := range []bool{true, false} {
		for filter, n := range map[string]int{"vlan and tcp": 2, "vlan and udp": 0} {
			r, err := Read(bytes.NewReader(fixture(t, ng)), Options{Limit: 10, Filter: filter})
			if err != nil || len(r.Packets) != n {
				t.Fatal(r, err)
			}
		}
	}
}

func TestRawFilter(t *testing.T) {
	if _, err := compile(layers.LinkTypeRaw, "udp"); err != nil {
		t.Fatal(err)
	}
}
