package network

import (
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"ipcaster/internal/output"
)

// TLSProbe validates that a service completes an SSL/TLS handshake.
func TLSProbe(target string, port int, timeout time.Duration) (bool, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(target, fmt.Sprint(port)), &tls.Config{ServerName: target, MinVersion: tls.VersionTLS12})
	if err != nil {
		return false, err
	}
	defer c.Close()
	return len(c.ConnectionState().PeerCertificates) > 0, nil
}

// ScanPorts performs a bounded concurrent TCP connect scan. A timeout is reported
// as filtered (rather than closed), which gives callers a useful firewall signal.
func ScanPorts(target string, ports []int, timeout time.Duration) []output.PortResult {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	results := make([]output.PortResult, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(i, port int) {
			defer wg.Done()
			r := output.PortResult{Port: port, State: "closed"}
			start := time.Now()
			c, err := DialTimeout("tcp", net.JoinHostPort(target, fmt.Sprint(port)), timeout)
			if err == nil {
				c.Close()
				r.State = "open"
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				r.State = "filtered"
			}
			_ = start
			results[i] = r
		}(i, port)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	return results
}

// ScanUDP performs a conservative UDP scan. UDP silence is reported as
// "open|filtered" because firewalls commonly discard probes without replying.
func ScanUDP(target string, ports []int, timeout time.Duration) []output.PortResult {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	results := make([]output.PortResult, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(i, port int) {
			defer wg.Done()
			r := output.PortResult{Port: port, State: "open|filtered"}
			c, err := net.DialTimeout("udp", net.JoinHostPort(target, fmt.Sprint(port)), timeout)
			if err != nil {
				r.State = "unreachable"
				results[i] = r
				return
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(timeout))
			_, _ = c.Write([]byte{0})
			var b [1]byte
			if _, err = c.Read(b[:]); err != nil {
				if ne, ok := err.(net.Error); ok && !ne.Timeout() {
					r.State = "closed"
				}
			} else {
				r.State = "open"
			}
			results[i] = r
		}(i, port)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })
	return results
}
