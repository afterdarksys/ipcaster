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
	"ipcaster/internal/capture"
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
	pflag.Bool("nc", false, "Run netcat-style TCP/UDP client or listener mode")
	pflag.Int("nc-port", 0, "Remote/listening port for --nc (defaults to --tcp-port)")
	pflag.Bool("nc-listen", false, "Listen for one inbound netcat connection")
	pflag.String("nc-bind", "", "Local address for --nc-listen (default: all interfaces)")
	pflag.Bool("nc-udp", false, "Use UDP for --nc")
	pflag.String("nc-send", "", "Write this literal payload in --nc mode")
	pflag.String("nc-hex", "", "Write this hex payload in --nc mode")
	pflag.Bool("nc-stdin", false, "Relay standard input in --nc mode")
	pflag.Duration("nc-timeout", 5*time.Second, "Connect/accept timeout in --nc mode")
	pflag.Duration("nc-read-timeout", 2*time.Second, "Response read timeout in --nc mode (0 disables)")
	pflag.Bool("load-test", false, "Run a bounded HTTP/HTTPS load test against an authorized target")
	pflag.String("load-url", "", "HTTP/HTTPS URL for --load-test")
	pflag.String("load-method", "GET", "HTTP method for --load-test")
	pflag.Duration("load-duration", 10*time.Second, "Load-test duration (maximum 1 minute)")
	pflag.Int("load-concurrency", 5, "Concurrent load-test workers (maximum 50)")
	pflag.Int("load-rate", 10, "Aggregate load-test request rate per second (maximum 100; 0 unrestricted)")
	pflag.String("load-proxy", "", "HTTP proxy URL used only by --load-test")
	pflag.Bool("ntp", false, "Query the target as an NTP server")
	pflag.Int("ntp-port", 123, "UDP port used with --ntp")
	pflag.Duration("ntp-timeout", 5*time.Second, "NTP response timeout")
	pflag.String("pcap-read", "", "Analyze a PCAP or PCAPNG file offline (- for stdin)")
	pflag.String("pcap-filter", "", "BPF capture filter (requires libpcap build)")
	pflag.Int("pcap-limit", 10000, "Maximum matching packets to analyze (1-100000)")
	pflag.Int("pcap-initial-ttl", 0, "Known starting TTL or hop limit (0 disables hop estimates)")
	pflag.String("pcap-format", "", "Packet export only: csv, markdown, timeline or yaml")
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
	ncMode := viper.GetBool("nc")
	ncPort := viper.GetInt("nc-port")
	ncListen := viper.GetBool("nc-listen")
	ncUDP := viper.GetBool("nc-udp")
	ncBind := viper.GetString("nc-bind")
	ncSend := viper.GetString("nc-send")
	ncHex := viper.GetString("nc-hex")
	ncStdin := viper.GetBool("nc-stdin")
	ncTimeout := viper.GetDuration("nc-timeout")
	ncReadTimeout := viper.GetDuration("nc-read-timeout")
	loadTest := viper.GetBool("load-test")
	loadURL := viper.GetString("load-url")
	loadMethod := viper.GetString("load-method")
	loadDuration := viper.GetDuration("load-duration")
	loadConcurrency := viper.GetInt("load-concurrency")
	loadRate := viper.GetInt("load-rate")
	loadProxy := viper.GetString("load-proxy")
	ntpProbe := viper.GetBool("ntp")
	ntpPort := viper.GetInt("ntp-port")
	ntpTimeout := viper.GetDuration("ntp-timeout")

	path := viper.GetString("pcap-read")
	if path != "" {
		export := viper.GetString("pcap-format")
		switch export {
		case "", "csv", "markdown", "timeline", "yaml":
		default:
			fmt.Fprintln(os.Stderr, "unsupported --pcap-format")
			os.Exit(2)
		}
		liveMode := ntpProbe || loadTest || ncMode || tcpProbe || runTraceroute ||
			scanMode != "" || portsSpec != "" || policyFile != "" || pflag.CommandLine.Changed("target")
		conflictingOutput := jsonOutput && tomlOutput || export != "" && (jsonOutput || tomlOutput || pluginDir != "")
		if liveMode || initDB || conflictingOutput {
			fmt.Fprintln(os.Stderr, "--pcap-read is offline only. Choose one output format and use plugins only with full reports.")
			os.Exit(2)
		}
		result, err := readCapture(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Capture error:", err)
			os.Exit(1)
		}
		printReport(&output.Result{Capture: result}, "pcap:"+path)
		return
	}
	for _, key := range []string{"pcap-read", "pcap-filter", "pcap-limit", "pcap-initial-ttl", "pcap-format"} {
		if pflag.CommandLine.Changed(key) || viper.InConfig(key) {
			fmt.Fprintln(os.Stderr, "capture options require a nonempty --pcap-read")
			os.Exit(2)
		}
	}

	if ntpProbe {
		ntpResult, err := network.QueryNTP(network.NTPConfig{Server: target, Port: ntpPort, Timeout: ntpTimeout})
		if err != nil {
			fmt.Fprintf(os.Stderr, "NTP error: %v\n", err)
			os.Exit(1)
		}
		res := &output.Result{NTP: &output.NTPResult{
			Server: ntpResult.Server, Port: ntpResult.Port, Version: ntpResult.Version, Stratum: ntpResult.Stratum,
			LeapIndicator: ntpResult.LeapIndicator, ReferenceID: ntpResult.ReferenceID,
			ServerTime: ntpResult.ServerTime.UTC().Format(time.RFC3339Nano), OffsetMs: float64(ntpResult.Offset) / float64(time.Millisecond),
			RoundTripMs: float64(ntpResult.RoundTrip) / float64(time.Millisecond),
		}}
		format := "text"
		if jsonOutput {
			format = "json"
		} else if tomlOutput {
			format = "toml"
		}
		if err := output.PrintWithOptions(res, format, colorOutput, verboseOutput, terseOutput); err != nil {
			fmt.Fprintf(os.Stderr, "Error formatting output: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if loadTest {
		if loadURL == "" {
			fmt.Fprintln(os.Stderr, "--load-url is required with --load-test")
			os.Exit(2)
		}
		load, err := network.RunLoadTest(network.LoadTestConfig{URL: loadURL, Method: loadMethod, ProxyURL: loadProxy, Duration: loadDuration, Concurrency: loadConcurrency, Rate: loadRate})
		if err != nil {
			fmt.Fprintf(os.Stderr, "load test error: %v\n", err)
			os.Exit(1)
		}
		res := &output.Result{LoadTest: &output.LoadTestResult{Requests: load.Requests, Succeeded: load.Succeeded, Failed: load.Failed, Blocked: load.Blocked, StatusCodes: load.StatusCodes, Backends: load.Backends, MinLatencyMs: load.MinLatencyMs, AvgLatencyMs: load.AvgLatencyMs, MaxLatencyMs: load.MaxLatencyMs, ErrorSamples: load.ErrorSamples, FirewallSignals: load.FirewallSignals}}
		format := "text"
		if jsonOutput {
			format = "json"
		} else if tomlOutput {
			format = "toml"
		}
		if err := output.PrintWithOptions(res, format, colorOutput, verboseOutput, terseOutput); err != nil {
			fmt.Fprintf(os.Stderr, "Error formatting output: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if ncMode {
		if ncPort == 0 {
			ncPort = tcpPort
		}
		if ncSend != "" && ncHex != "" {
			fmt.Fprintln(os.Stderr, "--nc-send and --nc-hex cannot be used together")
			os.Exit(2)
		}
		payload := []byte(ncSend)
		if ncHex != "" {
			var err error
			payload, err = network.DecodeHexPayload(ncHex)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Invalid --nc-hex: %v\n", err)
				os.Exit(2)
			}
		}
		host := target
		if ncListen && ncBind != "" {
			host = ncBind
		}
		var stdin *os.File
		if ncStdin {
			stdin = os.Stdin
		}
		if err := network.Netcat(network.NetcatConfig{Host: host, Port: ncPort, UDP: ncUDP, Listen: ncListen, Payload: payload, Stdin: stdin, Output: os.Stdout, Timeout: ncTimeout, ReadTimeout: ncReadTimeout}); err != nil {
			fmt.Fprintf(os.Stderr, "netcat error: %v\n", err)
			os.Exit(1)
		}
		return
	}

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

	printReport(res, target)
}

func printReport(res *output.Result, target string) {
	pluginDir := viper.GetString("plugins")
	dbPath := viper.GetString("db")
	if pluginDir != "" {
		if err := plugin.Run(pluginDir, res); err != nil {
			fmt.Fprintf(os.Stderr, "Plugin Error: %v\n", err)
			os.Exit(1)
		}
	}

	// Output
	format := "text"
	if viper.GetBool("json") {
		format = "json"
	} else if viper.GetBool("toml") {
		format = "toml"
	}

	if dbPath != "" {
		if err := db.InitDB(dbPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := db.SaveResult(dbPath, target, res); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving result to DB: %v\n", err)
			os.Exit(1)
		}
	}

	if res.Capture != nil && viper.GetString("pcap-format") != "" {
		if err := res.Capture.Write(os.Stdout, viper.GetString("pcap-format")); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := output.PrintWithOptions(res, format, viper.GetBool("color"), viper.GetBool("verbose"), viper.GetBool("terse")); err != nil {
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

func readCapture(path string) (*capture.Result, error) {
	f := os.Stdin
	if path != "-" {
		var err error
		f, err = os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
	}
	return capture.Read(f, capture.Options{Limit: viper.GetInt("pcap-limit"), InitialTTL: viper.GetInt("pcap-initial-ttl"), Filter: viper.GetString("pcap-filter")})
}
