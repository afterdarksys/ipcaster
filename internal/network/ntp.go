package network

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

const (
	ntpPacketSize  = 48
	ntpEpochOffset = 2_208_988_800
)

// NTPConfig controls a single, bounded NTP client request.
type NTPConfig struct {
	Server  string
	Port    int
	Timeout time.Duration
}

// NTPResult contains the server metadata and the clock measurements calculated
// from the four timestamps defined by RFC 5905.
type NTPResult struct {
	Server        string
	Port          int
	Version       int
	Stratum       int
	LeapIndicator int
	ReferenceID   string
	ServerTime    time.Time
	Offset        time.Duration
	RoundTrip     time.Duration
}

// QueryNTP asks an NTP server for the current time. It uses an unprivileged UDP
// socket and verifies the response origin timestamp before calculating clock
// offset and network round-trip time.
func QueryNTP(cfg NTPConfig) (*NTPResult, error) {
	if cfg.Server == "" {
		return nil, fmt.Errorf("NTP server is required")
	}
	if cfg.Port == 0 {
		cfg.Port = 123
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("invalid NTP port %d", cfg.Port)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}

	conn, err := net.DialTimeout("udp", net.JoinHostPort(cfg.Server, fmt.Sprint(cfg.Port)), cfg.Timeout)
	if err != nil {
		return nil, fmt.Errorf("dial NTP server: %w", err)
	}
	defer conn.Close()

	request := make([]byte, ntpPacketSize)
	request[0] = 0x23 // no leap warning, version 4, client mode
	t1 := time.Now()
	putNTPTime(request[40:48], t1)
	if _, err := conn.Write(request); err != nil {
		return nil, fmt.Errorf("send NTP request: %w", err)
	}
	if err := conn.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		return nil, fmt.Errorf("set NTP deadline: %w", err)
	}
	response := make([]byte, ntpPacketSize)
	n, err := conn.Read(response)
	t4 := time.Now()
	if err != nil {
		return nil, fmt.Errorf("read NTP response: %w", err)
	}
	if n < ntpPacketSize {
		return nil, fmt.Errorf("short NTP response: got %d bytes, want at least %d", n, ntpPacketSize)
	}

	mode := response[0] & 0x7
	if mode != 4 && mode != 5 {
		return nil, fmt.Errorf("invalid NTP response mode %d", mode)
	}
	stratum := int(response[1])
	if stratum == 0 {
		return nil, fmt.Errorf("NTP server returned a kiss-of-death response (%q)", string(response[12:16]))
	}
	if stratum > 15 {
		return nil, fmt.Errorf("invalid NTP stratum %d", stratum)
	}
	if got := binary.BigEndian.Uint64(response[24:32]); got != binary.BigEndian.Uint64(request[40:48]) {
		return nil, fmt.Errorf("NTP response origin timestamp does not match request")
	}

	t2 := parseNTPTime(response[32:40])
	t3 := parseNTPTime(response[40:48])
	if t2.IsZero() || t3.IsZero() {
		return nil, fmt.Errorf("NTP response omitted receive or transmit timestamp")
	}
	offset := (t2.Sub(t1) + t3.Sub(t4)) / 2
	roundTrip := t4.Sub(t1) - t3.Sub(t2)
	if roundTrip < 0 {
		roundTrip = 0
	}

	return &NTPResult{
		Server:        cfg.Server,
		Port:          cfg.Port,
		Version:       int(response[0]>>3) & 0x7,
		Stratum:       stratum,
		LeapIndicator: int(response[0] >> 6),
		ReferenceID:   formatNTPReferenceID(response[12:16], stratum),
		ServerTime:    t3,
		Offset:        offset,
		RoundTrip:     roundTrip,
	}, nil
}

func putNTPTime(dst []byte, t time.Time) {
	seconds := uint64(t.Unix()) + ntpEpochOffset
	fraction := uint64(t.Nanosecond()) << 32 / uint64(time.Second)
	binary.BigEndian.PutUint32(dst[:4], uint32(seconds))
	binary.BigEndian.PutUint32(dst[4:8], uint32(fraction))
}

func parseNTPTime(src []byte) time.Time {
	seconds := binary.BigEndian.Uint32(src[:4])
	fraction := binary.BigEndian.Uint32(src[4:8])
	if seconds == 0 && fraction == 0 {
		return time.Time{}
	}
	nanos := int64(uint64(fraction) * uint64(time.Second) >> 32)
	return time.Unix(int64(seconds)-ntpEpochOffset, nanos)
}

func formatNTPReferenceID(refID []byte, stratum int) string {
	if stratum == 1 {
		return string(refID)
	}
	return net.IP(refID).String()
}
