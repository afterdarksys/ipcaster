package scanner

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"ipcaster/internal/network"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type ExecutionResult struct {
	PolicyID string
	Target   string
	Port     int
	Success  bool
	Logs     []string
	Captured map[string]string
}

func ExecutePolicy(target string, policy *Policy) []ExecutionResult {
	var results []ExecutionResult

	for _, port := range policy.Ports {
		res := ExecutionResult{
			PolicyID: policy.ID,
			Target:   target,
			Port:     port,
			Captured: make(map[string]string),
		}

		switch strings.ToLower(policy.ScanType) {
		case "connect":
			executeConnect(target, port, policy, &res)
		case "syn", "fin", "xmas", "null":
			executeTCPProbe(target, port, network.TCPProbeType(strings.ToLower(policy.ScanType)), &res)
		case "udp_payload":
			executeUDPPayload(target, port, policy, &res)
		default:
			res.Logs = append(res.Logs, fmt.Sprintf("Unsupported scan type %q", policy.ScanType))
		}

		results = append(results, res)
	}

	return results
}

func executeConnect(target string, port int, policy *Policy, res *ExecutionResult) {
	address := net.JoinHostPort(target, strconv.Itoa(port))
	res.Logs = append(res.Logs, fmt.Sprintf("Connecting to %s via TCP", address))

	conn, err := network.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		res.Logs = append(res.Logs, fmt.Sprintf("Connection failed: %v", err))
		return
	}
	defer conn.Close()

	reader := bufio.NewReader(conn)
	res.Success = true

	for i, step := range policy.Interactions {
		timeout := time.Duration(step.TimeoutMs) * time.Millisecond
		if timeout == 0 {
			timeout = 5 * time.Second
		}
		conn.SetDeadline(time.Now().Add(timeout))

		res.Logs = append(res.Logs, fmt.Sprintf("Step %d: Executing action %s", i+1, step.Action))

		switch step.Action {
		case "send":
			_, err := conn.Write([]byte(step.Data))
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Send failed: %v", err))
				return
			}
		case "send_base64":
			decoded, err := base64.StdEncoding.DecodeString(step.Data)
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Base64 decode failed: %v", err))
				return
			}
			_, err = conn.Write(decoded)
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Send Base64 failed: %v", err))
				return
			}
		case "send_hex":
			decoded, err := hex.DecodeString(step.Data)
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Hex decode failed: %v", err))
				return
			}
			if _, err = conn.Write(decoded); err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Send Hex failed: %v", err))
				return
			}
		case "send_urlencoded":
			decoded, err := url.QueryUnescape(step.Data)
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("URL decode failed: %v", err))
				return
			}
			if _, err = conn.Write([]byte(decoded)); err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Send URL failed: %v", err))
				return
			}
		case "send_escaped":
			decoded, err := strconv.Unquote(`"` + step.Data + `"`)
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Escape decode failed: %v", err))
				return
			}
			if _, err = conn.Write([]byte(decoded)); err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Send escaped failed: %v", err))
				return
			}
		case "send_gzip":
			var z bytes.Buffer
			zw := gzip.NewWriter(&z)
			_, _ = zw.Write([]byte(step.Data))
			if err := zw.Close(); err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("gzip failed: %v", err))
				return
			}
			if z.Len() > 1<<20 {
				res.Success = false
				res.Logs = append(res.Logs, "gzip output exceeds 1 MiB")
				return
			}
			if _, err = conn.Write(z.Bytes()); err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Send gzip failed: %v", err))
				return
			}
		case "expect":
			p, err := regexp.Compile(step.Pattern)
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Invalid regex pattern: %v", err))
				return
			}

			// Read line by line until match or timeout
			matched := false
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					res.Success = false
					res.Logs = append(res.Logs, fmt.Sprintf("Expect failed / timed out. Pattern: %s, Error: %v", step.Pattern, err))
					return
				}

				if p.MatchString(line) {
					res.Logs = append(res.Logs, fmt.Sprintf("Expect matched: %s", line))
					if step.SaveAs != "" {
						res.Captured[step.SaveAs] = line
					}
					matched = true
					break
				} else {
					res.Logs = append(res.Logs, fmt.Sprintf("Ignored line: %s", line))
				}
			}
			if !matched {
				res.Success = false
				return
			}
		case "expect_hex", "expect_base64":
			line, err := reader.ReadString('\n')
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Expect decode failed: %v", err))
				return
			}
			var decoded []byte
			if step.Action == "expect_hex" {
				decoded, err = hex.DecodeString(strings.TrimSpace(line))
			} else {
				decoded, err = base64.StdEncoding.DecodeString(strings.TrimSpace(line))
			}
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Decode failed: %v", err))
				return
			}
			if step.Pattern != "" {
				ok, _ := regexp.Match(step.Pattern, decoded)
				if !ok {
					res.Success = false
					res.Logs = append(res.Logs, "Decoded response did not match")
					return
				}
			}
			if step.SaveAs != "" {
				res.Captured[step.SaveAs] = string(decoded)
			}
		case "read_all":
			buf := make([]byte, 4096)
			n, _ := reader.Read(buf)
			data := string(buf[:n])
			res.Logs = append(res.Logs, fmt.Sprintf("Read %d bytes", n))
			if step.SaveAs != "" {
				res.Captured[step.SaveAs] = data
			}
		default:
			res.Success = false
			res.Logs = append(res.Logs, fmt.Sprintf("Unknown action: %s", step.Action))
			return
		}
	}
}

func executeTCPProbe(target string, port int, kind network.TCPProbeType, res *ExecutionResult) {
	res.Logs = append(res.Logs, fmt.Sprintf("Sending TCP %s probe to %s", strings.ToUpper(string(kind)), net.JoinHostPort(target, strconv.Itoa(port))))
	state, err := network.ProbeTCP(target, port, kind, 5*time.Second)
	if err != nil {
		res.Logs = append(res.Logs, fmt.Sprintf("Probe failed: %v", err))
		return
	}
	res.Success = state == "open" || state == "open|filtered"
	res.Logs = append(res.Logs, fmt.Sprintf("Port state: %s", state))
}

// executeUDPPayload sends the first encoded or plain send interaction, then
// records the reply. It deliberately uses a connected UDP socket so literal
// IPv6 targets are handled by net.JoinHostPort just like IPv4 and hostnames.
func executeUDPPayload(target string, port int, policy *Policy, res *ExecutionResult) {
	address := net.JoinHostPort(target, strconv.Itoa(port))
	conn, err := network.DialTimeout("udp", address, 5*time.Second)
	if err != nil {
		res.Logs = append(res.Logs, fmt.Sprintf("UDP connection failed: %v", err))
		return
	}
	defer conn.Close()
	var payload []byte
	var readStep *Interaction
	for i := range policy.Interactions {
		step := &policy.Interactions[i]
		if payload == nil {
			switch step.Action {
			case "send":
				payload = []byte(step.Data)
			case "send_hex":
				payload, err = hex.DecodeString(step.Data)
			case "send_base64":
				payload, err = base64.StdEncoding.DecodeString(step.Data)
			}
			if err != nil {
				res.Logs = append(res.Logs, fmt.Sprintf("Invalid UDP payload: %v", err))
				return
			}
		}
		if step.Action == "read_all" {
			readStep = step
		}
	}
	if payload == nil {
		payload = []byte{0}
	}
	if _, err := conn.Write(payload); err != nil {
		res.Logs = append(res.Logs, fmt.Sprintf("UDP send failed: %v", err))
		return
	}
	res.Success = true
	res.Logs = append(res.Logs, fmt.Sprintf("Sent %d UDP bytes to %s", len(payload), address))
	if readStep == nil {
		return
	}
	timeout := time.Duration(readStep.TimeoutMs) * time.Millisecond
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			res.Logs = append(res.Logs, "No UDP response (open|filtered)")
			return
		}
		res.Success = false
		res.Logs = append(res.Logs, fmt.Sprintf("UDP read failed: %v", err))
		return
	}
	res.Logs = append(res.Logs, fmt.Sprintf("Read %d UDP bytes", n))
	if readStep.SaveAs != "" {
		res.Captured[readStep.SaveAs] = string(buf[:n])
	}
}
