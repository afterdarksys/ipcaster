package routing

import (
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"ipcaster/internal/output"
)

func Test(targetIP string) *output.RoutingResult {
	res := &output.RoutingResult{}

	// 1. Get Default Gateway (Simple cross-platform heuristic)
	res.DefaultGateway = getDefaultGateway()

	// 2. Check for Protocol Listeners (BGP, OSPF, etc.)
	// Note: Requires privileges to bind or see all processes, but we can try to connect to localhost ports
	protocols := map[string]int{
		"BGP":  179,
		"OSPF": 89, // IP Protocol 89, not TCP port. Hard to check without raw sockets.
		"ISIS": 0,  // Layer 2, hard to check.
		"RIP":  520, // UDP
	}

	for name, port := range protocols {
		if port > 0 {
			if checkLocalPort(port) {
				res.Protocols = append(res.Protocols, name)
			}
		}
	}

	// 3. Check for Routing Daemons
	daemons := []string{"bird", "frr", "bgpd", "ospfd", "zebra", "gobgp"}
	res.Daemons = checkProcesses(daemons)

	// 4. Get specific route for target
	if targetIP != "" {
		res.TargetRoute = getTargetRoute(targetIP)
	}

	return res
}

func checkLocalPort(port int) bool {
	// Try to connect to local port to see if it's open (listening)
	target := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp", target, 500*time.Millisecond)
	if err == nil {
		conn.Close()
		return true
	}
	return false
}

func getDefaultGateway() string {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		cmd = exec.Command("netstat", "-nr")
	} else if runtime.GOOS == "linux" {
		cmd = exec.Command("ip", "route")
	} else {
		return "Unknown (Unsupported OS)"
	}

	out, err := cmd.Output()
	if err != nil {
		return "Unknown"
	}

	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		if runtime.GOOS == "darwin" {
			if strings.Contains(line, "default") {
				fields := strings.Fields(line)
				if len(fields) > 1 {
					return fields[1]
				}
			}
		} else if runtime.GOOS == "linux" {
			if strings.HasPrefix(line, "default") {
				fields := strings.Fields(line)
				if len(fields) > 2 {
					return fields[2]
				}
			}
		}
	}
	return "Unknown"
}

func getTargetRoute(target string) string {
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		cmd = exec.Command("route", "-n", "get", target)
	} else if runtime.GOOS == "linux" {
		cmd = exec.Command("ip", "route", "get", target)
	} else {
		return ""
	}

	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	
	lines := strings.Split(string(out), "\n")
	if len(lines) > 0 {
		return strings.TrimSpace(lines[0])
	}
	return ""
}

func checkProcesses(names []string) []string {
	var found []string
	cmd := exec.Command("ps", "-e")
	out, err := cmd.Output()
	if err != nil {
		return found
	}

	outputStr := string(out)
	for _, name := range names {
		// naive check: if the process name appears in `ps -e` out.
		// A more robust check could match word boundaries or use gopsutil
		if strings.Contains(outputStr, " "+name) || strings.Contains(outputStr, "/"+name) {
			found = append(found, name)
		}
	}
	return found
}
