package network

import (
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"time"
)

// NetcatConfig controls a small, script-friendly TCP/UDP client or listener.
// Payload is written before any optional stdin relay; received bytes are copied
// verbatim to Output so the command remains useful for binary protocols.
type NetcatConfig struct {
	Host        string
	Port        int
	UDP         bool
	Listen      bool
	Payload     []byte
	Stdin       io.Reader
	Output      io.Writer
	Timeout     time.Duration
	ReadTimeout time.Duration
}

func DecodeHexPayload(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode hex payload: %w", err)
	}
	return b, nil
}

// Netcat runs one connection (or one incoming connection in listener mode).
func Netcat(cfg NetcatConfig) error {
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("invalid port %d", cfg.Port)
	}
	if cfg.Output == nil {
		cfg.Output = io.Discard
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Listen {
		return netcatListen(cfg)
	}
	return netcatConnect(cfg)
}

func netcatConnect(cfg NetcatConfig) error {
	proto := "tcp"
	if cfg.UDP {
		proto = "udp"
	}
	conn, err := net.DialTimeout(proto, net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port)), cfg.Timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	return netcatSession(conn, cfg)
}

func netcatListen(cfg NetcatConfig) error {
	proto := "tcp"
	if cfg.UDP {
		proto = "udp"
	}
	address := net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))
	if cfg.UDP {
		udpAddr, err := net.ResolveUDPAddr("udp", address)
		if err != nil {
			return err
		}
		conn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			return err
		}
		defer conn.Close()
		if cfg.ReadTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(cfg.ReadTimeout))
		}
		buf := make([]byte, 65535)
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		if _, err := cfg.Output.Write(buf[:n]); err != nil {
			return err
		}
		if len(cfg.Payload) > 0 {
			_, err = conn.WriteToUDP(cfg.Payload, peer)
		}
		return err
	}
	listener, err := net.Listen(proto, address)
	if err != nil {
		return err
	}
	defer listener.Close()
	if cfg.Timeout > 0 {
		if l, ok := listener.(*net.TCPListener); ok {
			_ = l.SetDeadline(time.Now().Add(cfg.Timeout))
		}
	}
	conn, err := listener.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	return netcatSession(conn, cfg)
}

func netcatSession(conn net.Conn, cfg NetcatConfig) error {
	if len(cfg.Payload) > 0 {
		if _, err := conn.Write(cfg.Payload); err != nil {
			return err
		}
	}
	if cfg.Stdin != nil {
		// Closing the write side lets request/response TCP services reply once
		// stdin reaches EOF, while preserving full duplex behavior meanwhile.
		writeDone := make(chan error, 1)
		go func() {
			_, err := io.Copy(conn, cfg.Stdin)
			if tcp, ok := conn.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
			writeDone <- err
		}()
		if cfg.ReadTimeout > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(cfg.ReadTimeout))
		}
		_, readErr := io.Copy(cfg.Output, conn)
		writeErr := <-writeDone
		if readErr != nil {
			return readErr
		}
		return writeErr
	}
	if cfg.ReadTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(cfg.ReadTimeout))
	}
	_, err := io.Copy(cfg.Output, conn)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return nil
	}
	return err
}
