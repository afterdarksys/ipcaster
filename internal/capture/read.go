// Package capture reads offline captures without opening a network connection.
package capture

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"ipcaster/internal/analysis"
)

type Options struct {
	Limit      int
	InitialTTL int
	Filter     string
}

type Result struct {
	analysis.Report
	Protocols    map[string]int `json:"protocols" toml:"protocols"`
	Duplicates   int            `json:"duplicates" toml:"duplicates"`
	Truncated    int            `json:"truncated" toml:"truncated"`
	DecodeErrors int            `json:"decode_errors" toml:"decode_errors"`
	LimitReached bool           `json:"limit_reached" toml:"limit_reached"`
}

type matcher func(gopacket.CaptureInfo, []byte) bool
type reader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
}

const maxBlock = 4 << 20

func openReader(src io.Reader) (reader, error) {
	b := bufio.NewReader(src)
	magic, err := b.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("missing capture header: %w", err)
	}
	if string(magic) == "\x0a\x0d\x0d\x0a" {
		return pcapgo.NewNgReader(&ngBlocks{src: b}, pcapgo.NgReaderOptions{WantMixedLinkType: true})
	}
	r, err := pcapgo.NewReader(b)
	if err != nil {
		return nil, err
	}
	r.SetSnaplen(min(r.Snaplen(), maxBlock))
	return r, nil
}

// Read stops at the matching packet limit without waiting for another frame on stdin.
func Read(src io.Reader, opts Options) (out *Result, err error) {
	// Some malformed interface options can panic in the PCAPNG decoder.
	defer func() {
		if recover() != nil {
			out = nil
			err = fmt.Errorf("invalid capture data")
		}
	}()
	if opts.Limit < 1 || opts.Limit > 100000 {
		return nil, fmt.Errorf("packet limit must be 1 through 100000")
	}
	a, err := analysis.New(opts.InitialTTL, false)
	if err != nil {
		return nil, err
	}
	r, err := openReader(src)
	if err != nil {
		return nil, fmt.Errorf("open capture: %w", err)
	}
	filters := map[layers.LinkType]matcher{}
	if opts.Filter != "" {
		// Classic PCAP has a single known link type even with zero frames.
		if classic, ok := r.(*pcapgo.Reader); ok {
			link := classic.LinkType()
			filters[link], err = compile(link, opts.Filter)
			if err != nil {
				return nil, fmt.Errorf("BPF filter: %w", err)
			}
		}
	}
	count := 0
	for count < opts.Limit {
		data, ci, err := r.ReadPacketData()
		if err == io.EOF && ci.CaptureLength == 0 {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read packet: %w", err)
		}
		link := r.LinkType()
		if len(ci.AncillaryData) > 0 {
			link = ci.AncillaryData[0].(layers.LinkType)
		}
		if opts.Filter != "" {
			if filters[link] == nil {
				filters[link], err = compile(link, opts.Filter)
				if err != nil {
					return nil, fmt.Errorf("BPF filter: %w", err)
				}
			}
			if len(data) == 0 || !filters[link](ci, data) {
				continue
			}
		}
		a.Add(data, ci, link)
		count++
	}
	if opts.Filter != "" && len(filters) == 0 {
		return nil, fmt.Errorf("cannot apply a BPF filter without a packet link type")
	}
	result := &Result{Report: a.Finish(), Protocols: map[string]int{}, LimitReached: count == opts.Limit}
	for _, row := range result.Packets {
		result.Protocols[row["protocol"]]++
		if row["duplicate_of"] != "" {
			result.Duplicates++
		}
		if row["truncated"] != "" {
			result.Truncated++
		}
		if row["decode_error"] != "" {
			result.DecodeErrors++
		}
	}
	return result, nil
}

// pcapgo allocates from packet lengths before checking the enclosing NG block.
// Validate framing and bound allocations before passing blocks to the decoder.
type ngBlocks struct {
	src          io.Reader
	order        binary.ByteOrder
	pending      []byte
	firstSnaplen uint32
	hasInterface bool
}

func (b *ngBlocks) Read(p []byte) (int, error) {
	if len(b.pending) == 0 {
		var h [12]byte
		if _, err := io.ReadFull(b.src, h[:]); err != nil {
			return 0, err
		}
		if string(h[:4]) == "\x0a\x0d\x0d\x0a" {
			switch binary.BigEndian.Uint32(h[8:]) {
			case 0x1a2b3c4d:
				b.order = binary.BigEndian
			case 0x4d3c2b1a:
				b.order = binary.LittleEndian
			default:
				return 0, fmt.Errorf("invalid section byte order")
			}
		}
		u := b.order.Uint32
		n := u(h[4:])
		if n < 12 || n%4 != 0 || n > maxBlock {
			return 0, fmt.Errorf("invalid block length %d", n)
		}
		block := make([]byte, n)
		copy(block, h[:])
		if _, err := io.ReadFull(b.src, block[12:]); err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		if u(block[n-4:]) != n {
			return 0, fmt.Errorf("mismatched block lengths")
		}
		switch u(block) {
		case 0x0a0d0d0a:
			if n < 28 {
				return 0, fmt.Errorf("invalid section length")
			}
			b.hasInterface = false
		case 1:
			if n < 20 {
				return 0, fmt.Errorf("invalid interface length")
			}
			if !b.hasInterface {
				b.firstSnaplen = u(block[12:])
				b.hasInterface = true
			}
		case 5:
			if n < 24 {
				return 0, fmt.Errorf("invalid interface statistics length")
			}
		case 2, 6:
			if n < 32 || u(block[20:]) > n-32 || u(block[20:]) > u(block[24:]) {
				return 0, fmt.Errorf("invalid packet length")
			}
		case 3:
			length := u(block[8:])
			if b.firstSnaplen != 0 {
				length = min(length, b.firstSnaplen)
			}
			if !b.hasInterface || n < 16 || length > n-16 {
				return 0, fmt.Errorf("invalid simple packet length")
			}
		}
		b.pending = block
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}
