package scanner

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"ipcaster/internal/network"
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

		if policy.ScanType == "connect" {
			executeConnect(target, port, policy, &res)
		} else {
			res.Success = false
			res.Logs = append(res.Logs, fmt.Sprintf("Scan type %s not yet implemented", policy.ScanType))
		}

		results = append(results, res)
	}

	return results
}

func executeConnect(target string, port int, policy *Policy, res *ExecutionResult) {
	address := fmt.Sprintf("%s:%d", target, port)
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
			_, err = conn.Write(decoded)
			if err != nil {
				res.Success = false
				res.Logs = append(res.Logs, fmt.Sprintf("Send Hex failed: %v", err))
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
