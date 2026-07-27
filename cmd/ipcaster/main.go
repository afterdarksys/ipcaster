package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"net"
	"time"

	"ipcaster/internal/anycast"
	"ipcaster/internal/cdn"
	"ipcaster/internal/db"
	"ipcaster/internal/dns"
	"ipcaster/internal/l7"
	"ipcaster/internal/network"
	"ipcaster/internal/output"
	"ipcaster/internal/plugin"
	"ipcaster/internal/routing"
	"ipcaster/internal/scanner"
	"ipcaster/internal/tunnel"
	"ipcaster/internal/unicast"
)

func main() {
	pflag.Bool("json", false, "Output results in JSON format")
	pflag.Bool("toml", false, "Output results in TOML format")
	pflag.Bool("color", false, "Use ANSI colors in text output")
	pflag.Bool("debug", false, "Enable debug diagnostics on stderr")
	pflag.Bool("verbose", false, "Include detailed human-readable output")
	pflag.Bool("terse", false, "Print compact human-readable output")
	pflag.Bool("tcp", false, "Enable TCP connectivity probing")
	pflag.Int("tcp-port", 443, "TCP port used with --tcp")
	pflag.String("target", "1.1.1.1", "Target IP or Hostname to test")

	pflag.Bool("initdb", false, "Initialize the SQLite database schema")
	pflag.String("db", "", "Path to SQLite database to store scan results")

	// New features
	pflag.Bool("traceroute", false, "Execute traceroute to target")
	pflag.String("traceroute-proto", "icmp", "Traceroute protocol (icmp, udp, tcp)")
	pflag.Int("traceroute-hops", 30, "Max hops for traceroute")

	pflag.String("scan", "", "Scan protocol (tcp, udp, etc.)")
	pflag.Int("service", 0, "Service port to scan")
	pflag.String("ports", "", "TCP ports to scan (e.g. 1-1024,22,80)")
	pflag.String("policy", "", "Path to policy.json for advanced L7 scanning")
	pflag.String("plugins", "", "Path to directory containing .star plugin scripts")
	pflag.String("config", "", "Path to config file")
	pflag.String("proxy", "", "SOCKS5 or HTTP proxy URL")
	pflag.Parse()

	viper.BindPFlags(pflag.CommandLine)

	cfgFile := viper.GetString("config")
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.SetConfigName("config")
		viper.AddConfigPath(".")
		viper.AddConfigPath("$HOME/.ipcaster")
	}
	viper.ReadInConfig()

	jsonOutput := viper.GetBool("json")
	tomlOutput := viper.GetBool("toml")
	colorOutput := viper.GetBool("color")
	debugOutput := viper.GetBool("debug")
	verboseOutput := viper.GetBool("verbose")
	terseOutput := viper.GetBool("terse")
	tcpProbe := viper.GetBool("tcp")
	tcpPort := viper.GetInt("tcp-port")
	target := viper.GetString("target")

	initDB := viper.GetBool("initdb")
	dbPath := viper.GetString("db")

	// New features
	runTraceroute := viper.GetBool("traceroute")
	traceProto := viper.GetString("traceroute-proto")
	traceMaxHops := viper.GetInt("traceroute-hops")

	scanMode := viper.GetString("scan")
	servicePort := viper.GetInt("service")
	policyFile := viper.GetString("policy")
	pluginDir := viper.GetString("plugins")
	portsSpec := viper.GetString("ports")

	if initDB && dbPath != "" {
		if err := db.InitDB(dbPath); err != nil {
			fmt.Fprintf(os.Stderr, "Error initializing database: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Successfully initialized database at %s\n", dbPath)
		return // Exit after initialization unless we want to continue scanning
	}

	if target == "" {
		fmt.Fprintf(os.Stderr, "Target is required\n")
		os.Exit(1)
	}

	res := &output.Result{}
	if debugOutput {
		fmt.Fprintf(os.Stderr, "debug: target=%s tcp=%t tcp_port=%d\n", target, tcpProbe, tcpPort)
	}

	// Resolve IP for BGP/Traceroute
	targetIP := target
	if ips, err := net.LookupIP(target); err == nil && len(ips) > 0 {
		targetIP = ips[0].String()
	}

	// Policy / Advanced Scan Mode
	if policyFile != "" {
		policyDoc, err := scanner.LoadPolicy(policyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading policy: %v\n", err)
			os.Exit(1)
		}
		for i := range policyDoc.Policies {
			// Using pointer to actual policy
			p := &policyDoc.Policies[i]
			// Only run matching policy if scan arguments provided, or run all if none
			if scanMode == "" || p.Protocol == scanMode {
				// Inject port if overridden
				if servicePort != 0 {
					p.Ports = []int{servicePort}
				}
				results := scanner.ExecutePolicy(target, p)

				// Convert to map for JSON generic output
				for _, r := range results {
					resMap := map[string]interface{}{
						"policy_id": r.PolicyID,
						"target":    r.Target,
						"port":      r.Port,
						"success":   r.Success,
						"logs":      r.Logs,
						"captured":  r.Captured,
					}
					res.PolicyResults = append(res.PolicyResults, resMap)
				}
			}
		}
	} else {
		// Normal Diagnostics Mode
		res.Routing = routing.Test(targetIP)
		if targetIP != "" {
			res.Routing.BGP = routing.GetBGPInfo(targetIP)
		}

		res.Tunnel = tunnel.Test()
		res.Unicast = unicast.Test(target)
		if tcpProbe {
			res.PortScan = network.ScanPorts(target, []int{tcpPort}, 2*time.Second)
		}

		if runTraceroute {
			cfg := network.TracerouteConfig{
				Target:   target,
				Protocol: traceProto,
				MaxHops:  traceMaxHops,
				Timeout:  2 * time.Second,
			}
			hops, err := network.Traceroute(cfg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Traceroute Error: %v\n", err)
			} else {
				if res.Unicast != nil {
					res.Unicast.Traceroute = hops
				}
			}
		}

		if target == "1.1.1.1" || target == "one.one.one.one" {
			res.Anycast = anycast.Test()
		}

		res.DNS = dns.Test(target)
		res.CDN = cdn.Test(target)
		res.L7 = l7.Test(target)
		if portsSpec != "" {
			res.PortScan = network.ScanPorts(target, parsePorts(portsSpec), 500*time.Millisecond)
		}
	}

	// Run Plugins
	if pluginDir != "" {
		plugin.Run(pluginDir, res)
	}

	// Output
	format := "text"
	if jsonOutput {
		format = "json"
	} else if tomlOutput {
		format = "toml"
	}

	if dbPath != "" {
		if err := db.SaveResult(dbPath, target, res); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving result to DB: %v\n", err)
		}
	}

	if err := output.PrintWithOptions(res, format, colorOutput, verboseOutput, terseOutput); err != nil {
		fmt.Fprintf(os.Stderr, "Error formatting output: %v\n", err)
		os.Exit(1)
	}
}

func parsePorts(spec string) []int {
	var out []int
	for _, part := range strings.Split(spec, ",") {
		var a, b int
		if _, e := fmt.Sscanf(strings.TrimSpace(part), "%d-%d", &a, &b); e == nil {
			for p := a; p <= b && p <= 65535; p++ {
				if p > 0 {
					out = append(out, p)
				}
			}
		} else if _, e := fmt.Sscanf(strings.TrimSpace(part), "%d", &a); e == nil && a > 0 && a <= 65535 {
			out = append(out, a)
		}
	}
	return out
}
