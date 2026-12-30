package network

import (
	"bytes"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestDecodeHexPayload(t *testing.T) {
	got, err := DecodeHexPayload("00ff41")
	if err != nil || !bytes.Equal(got, []byte{0, 255, 'A'}) {
		t.Fatalf("DecodeHexPayload() = %x, %v", got, err)
	}
	if _, err := DecodeHexPayload("not hex"); err == nil {
		t.Fatal("expected invalid hex error")
	}
}

func TestNetcatTCPClientPayload(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		skipIfLoopbackUnavailable(t, err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, len("ping"))
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
			t.Errorf("request = %q, err = %v", buf, err)
			return
		}
		_, _ = conn.Write([]byte("pong"))
	}()
	var output bytes.Buffer
	port := listener.Addr().(*net.TCPAddr).Port
	err = Netcat(NetcatConfig{Host: "127.0.0.1", Port: port, Payload: []byte("ping"), Output: &output, Timeout: time.Second, ReadTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "pong" {
		t.Fatalf("output = %q, want pong", got)
	}
}

func TestNetcatUDPClientPayload(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		skipIfLoopbackUnavailable(t, err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 16)
		n, peer, err := server.ReadFromUDP(buf)
		if err == nil && string(buf[:n]) == "ping" {
			_, _ = server.WriteToUDP([]byte("pong"), peer)
		}
	}()
	var output bytes.Buffer
	err = Netcat(NetcatConfig{Host: "127.0.0.1", Port: server.LocalAddr().(*net.UDPAddr).Port, UDP: true, Payload: []byte("ping"), Output: &output, Timeout: time.Second, ReadTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "pong" {
		t.Fatalf("output = %q, want pong", got)
	}
}

func skipIfLoopbackUnavailable(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback sockets are unavailable in this sandbox: %v", err)
	}
	t.Fatal(err)
}
