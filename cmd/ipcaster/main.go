package main

import (
	"flag"
	"fmt"
	"os"

	"ipcaster/internal/anycast"
	"ipcaster/internal/cdn"
	"ipcaster/internal/dns"
	"ipcaster/internal/l7"
	"ipcaster/internal/output"
	"ipcaster/internal/routing"
	"ipcaster/internal/tunnel"
	"ipcaster/internal/unicast"
)

func main() {
	jsonOutput := flag.Bool("json", false, "Output results in JSON format")
	tomlOutput := flag.Bool("toml", false, "Output results in TOML format")
	target := flag.String("target", "1.1.1.1", "Target IP or Hostname to test (default: Cloudflare DNS)")
	flag.Parse()

	res := &output.Result{}

	// Run Tests
	// 1. Routing (Local context, no target needed)
	res.Routing = routing.Test()

	// 2. Tunnel (Local context)
	res.Tunnel = tunnel.Test()

	// 3. Unicast
	res.Unicast = unicast.Test(*target)

	// 4. Anycast (Specific to Cloudflare test for now, or infer from target)
	if *target == "1.1.1.1" || *target == "one.one.one.one" {
		res.Anycast = anycast.Test()
	}

	// 5. DNS
	res.DNS = dns.Test(*target)

	// 6. CDN & L7
	res.CDN = cdn.Test(*target)
	res.L7 = l7.Test(*target)

	// Output
	format := "text"
	if *jsonOutput {
		format = "json"
	} else if *tomlOutput {
		format = "toml"
	}

	if err := output.Print(res, format); err != nil {
		fmt.Fprintf(os.Stderr, "Error formatting output: %v\n", err)
		os.Exit(1)
	}
}
