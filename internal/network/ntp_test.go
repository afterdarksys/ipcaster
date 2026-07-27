package network

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestQueryNTP(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		skipIfLoopbackUnavailable(t, err)
	}
	defer server.Close()

	serverTime := time.Now().UTC().Add(150 * time.Millisecond)
	go func() {
		request := make([]byte, ntpPacketSize)
		n, peer, err := server.ReadFromUDP(request)
		if err != nil || n < ntpPacketSize {
			return
		}
		response := make([]byte, ntpPacketSize)
		response[0] = 0x24 // version 4, server mode
		response[1] = 2
		copy(response[12:16], net.ParseIP("192.0.2.1").To4())
		copy(response[24:32], request[40:48])
		putNTPTime(response[32:40], serverTime)
		putNTPTime(response[40:48], serverTime.Add(time.Millisecond))
		_, _ = server.WriteToUDP(response, peer)
	}()

	result, err := QueryNTP(NTPConfig{Server: "127.0.0.1", Port: server.LocalAddr().(*net.UDPAddr).Port, Timeout: time.Second})
	if err != nil {
		t.Fatalf("QueryNTP() error = %v", err)
	}
	if result.Version != 4 || result.Stratum != 2 || result.ReferenceID != "192.0.2.1" {
		t.Fatalf("unexpected NTP metadata: %#v", result)
	}
	if delta := result.ServerTime.Sub(serverTime.Add(time.Millisecond)); delta < -time.Microsecond || delta > time.Microsecond {
		t.Errorf("ServerTime delta = %v, want within 1µs", delta)
	}
	if result.RoundTrip < 0 {
		t.Errorf("RoundTrip = %v, want non-negative", result.RoundTrip)
	}
}

func TestQueryNTPRejectsMismatchedOriginTimestamp(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		skipIfLoopbackUnavailable(t, err)
	}
	defer server.Close()

	go func() {
		request := make([]byte, ntpPacketSize)
		_, peer, err := server.ReadFromUDP(request)
		if err != nil {
			return
		}
		response := make([]byte, ntpPacketSize)
		response[0], response[1] = 0x24, 2
		putNTPTime(response[32:40], time.Now())
		putNTPTime(response[40:48], time.Now())
		_, _ = server.WriteToUDP(response, peer)
	}()

	_, err = QueryNTP(NTPConfig{Server: "127.0.0.1", Port: server.LocalAddr().(*net.UDPAddr).Port, Timeout: time.Second})
	if err == nil || err.Error() != "NTP response origin timestamp does not match request" {
		t.Fatalf("QueryNTP() error = %v, want origin timestamp error", err)
	}
}

func TestNTPTimeRoundTrip(t *testing.T) {
	want := time.Unix(1_700_000_000, 123_456_789).UTC()
	encoded := make([]byte, 8)
	putNTPTime(encoded, want)
	got := parseNTPTime(encoded)
	if delta := got.Sub(want); delta < -time.Nanosecond || delta > time.Nanosecond {
		t.Errorf("parseNTPTime() = %s, want %s (delta %s)", got, want, delta)
	}
	if binary.BigEndian.Uint32(encoded[:4]) == 0 {
		t.Fatal("encoded NTP seconds unexpectedly zero")
	}
}
