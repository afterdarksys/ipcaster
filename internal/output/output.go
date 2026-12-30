package output

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"ipcaster/internal/capture"

	"github.com/pelletier/go-toml/v2"
)

type Result struct {
	Capture        *capture.Result          `json:"capture,omitempty" toml:"capture,omitempty"`
	Unicast        *UnicastResult           `json:"unicast,omitempty" toml:"unicast,omitempty"`
	DNS            *DNSResult               `json:"dns,omitempty" toml:"dns,omitempty"`
	Anycast        *AnycastResult           `json:"anycast,omitempty" toml:"anycast,omitempty"`
	CDN            *CDNResult               `json:"cdn,omitempty" toml:"cdn,omitempty"`
	L7             *L7Result                `json:"l7,omitempty" toml:"l7,omitempty"`
	Tunnel         *TunnelResult            `json:"tunnel,omitempty" toml:"tunnel,omitempty"`
	Routing        *RoutingResult           `json:"routing,omitempty" toml:"routing,omitempty"`
	PolicyResults  []map[string]interface{} `json:"policy_results,omitempty" toml:"policy_results,omitempty"`
	PluginFindings []string                 `json:"plugin_findings,omitempty" toml:"plugin_findings,omitempty"`
	PortScan       []PortResult             `json:"port_scan,omitempty" toml:"port_scan,omitempty"`
	LoadTest       *LoadTestResult          `json:"load_test,omitempty" toml:"load_test,omitempty"`
	NTP            *NTPResult               `json:"ntp,omitempty" toml:"ntp,omitempty"`
}

type PortResult struct {
	Port    int    `json:"port" toml:"port"`
	State   string `json:"state" toml:"state"`
	Service string `json:"service,omitempty" toml:"service,omitempty"`
}

type LoadTestResult struct {
	Requests        int            `json:"requests" toml:"requests"`
	Succeeded       int            `json:"succeeded" toml:"succeeded"`
	Failed          int            `json:"failed" toml:"failed"`
	Blocked         int            `json:"blocked" toml:"blocked"`
	StatusCodes     map[int]int    `json:"status_codes" toml:"status_codes"`
	Backends        map[string]int `json:"backends,omitempty" toml:"backends,omitempty"`
	MinLatencyMs    float64        `json:"min_latency_ms" toml:"min_latency_ms"`
	AvgLatencyMs    float64        `json:"avg_latency_ms" toml:"avg_latency_ms"`
	MaxLatencyMs    float64        `json:"max_latency_ms" toml:"max_latency_ms"`
	ErrorSamples    []string       `json:"error_samples,omitempty" toml:"error_samples,omitempty"`
	FirewallSignals []string       `json:"firewall_signals,omitempty" toml:"firewall_signals,omitempty"`
}

type NTPResult struct {
	Server        string  `json:"server" toml:"server"`
	Port          int     `json:"port" toml:"port"`
	Version       int     `json:"version" toml:"version"`
	Stratum       int     `json:"stratum" toml:"stratum"`
	LeapIndicator int     `json:"leap_indicator" toml:"leap_indicator"`
	ReferenceID   string  `json:"reference_id,omitempty" toml:"reference_id,omitempty"`
	ServerTime    string  `json:"server_time" toml:"server_time"`
	OffsetMs      float64 `json:"offset_ms" toml:"offset_ms"`
	RoundTripMs   float64 `json:"round_trip_ms" toml:"round_trip_ms"`
}

type UnicastResult struct {
	Target       string  `json:"target" toml:"target"`
	Reachable    bool    `json:"reachable" toml:"reachable"`
	LatencyMs    float64 `json:"latency_ms" toml:"latency_ms"`
	MinLatencyMs float64 `json:"min_latency_ms" toml:"min_latency_ms"`
	MaxLatencyMs float64 `json:"max_latency_ms" toml:"max_latency_ms"`
	JitterMs     float64 `json:"jitter_ms" toml:"jitter_ms"`
	Protocol     string  `json:"protocol" toml:"protocol"`
	PacketLoss   float64 `json:"packet_loss" toml:"packet_loss"`
	Traceroute   []Hop   `json:"traceroute,omitempty" toml:"traceroute,omitempty"`
}

type Hop struct {
	TTL     int     `json:"ttl" toml:"ttl"`
	IP      string  `json:"ip" toml:"ip"`
	Host    string  `json:"host,omitempty" toml:"host,omitempty"`
	ASN     string  `json:"asn,omitempty" toml:"asn,omitempty"`
	ASName  string  `json:"as_name,omitempty" toml:"as_name,omitempty"`
	RTTMs   float64 `json:"rtt_ms" toml:"rtt_ms"`
	Timeout bool    `json:"timeout" toml:"timeout"`
}

type DNSResult struct {
	Resolvers  []string `json:"resolvers" toml:"resolvers"`
	Records    []string `json:"records" toml:"records"`
	LBDetected bool     `json:"load_balancing_detected" toml:"load_balancing_detected"`
	IsAnycast  bool     `json:"is_anycast" toml:"is_anycast"`
	PopID      string   `json:"pop_id,omitempty" toml:"pop_id,omitempty"`
	IsGeoDNS   bool     `json:"is_geo_dns" toml:"is_geo_dns"`
}

type AnycastResult struct {
	IsAnycast bool   `json:"is_anycast" toml:"is_anycast"`
	PopID     string `json:"pop_id" toml:"pop_id"`
	Provider  string `json:"provider" toml:"provider"`
}

type CDNResult struct {
	Detected bool              `json:"detected" toml:"detected"`
	Name     string            `json:"name" toml:"name"`
	Headers  map[string]string `json:"headers,omitempty" toml:"headers,omitempty"`
}

type L7Result struct {
	HTTPStatus     int               `json:"http_status" toml:"http_status"`
	TLSEnabled     bool              `json:"tls_enabled" toml:"tls_enabled"`
	Filtered       bool              `json:"filtered" toml:"filtered"`
	Protocol       string            `json:"protocol" toml:"protocol"` // e.g. HTTP/1.1, HTTP/2
	SupportsH3     bool              `json:"supports_h3" toml:"supports_h3"`
	CertIssuer     string            `json:"cert_issuer,omitempty" toml:"cert_issuer,omitempty"`
	CertExpiryDays float64           `json:"cert_expiry_days,omitempty" toml:"cert_expiry_days,omitempty"`
	CertSANs       []string          `json:"cert_sans,omitempty" toml:"cert_sans,omitempty"`
	Headers        map[string]string `json:"headers,omitempty" toml:"headers,omitempty"`
	SSHBanner      string            `json:"ssh_banner,omitempty" toml:"ssh_banner,omitempty"`
	SMTPBanner     string            `json:"smtp_banner,omitempty" toml:"smtp_banner,omitempty"`
}

type TunnelResult struct {
	Interfaces      []string `json:"interfaces" toml:"interfaces"`
	HasZeroTier     bool     `json:"has_zerotier" toml:"has_zerotier"`
	HasWireGuard    bool     `json:"has_wireguard" toml:"has_wireguard"`
	HasTailscale    bool     `json:"has_tailscale" toml:"has_tailscale"`
	HasOpenVPN      bool     `json:"has_openvpn" toml:"has_openvpn"`
	HasIPSec        bool     `json:"has_ipsec" toml:"has_ipsec"`
	DetectedTunnels []string `json:"detected_tunnels" toml:"detected_tunnels"`
}

type RoutingResult struct {
	DefaultGateway string   `json:"default_gateway" toml:"default_gateway"`
	Protocols      []string `json:"protocols_detected" toml:"protocols_detected"`
	Daemons        []string `json:"daemons_running" toml:"daemons_running"`
	TargetRoute    string   `json:"target_route,omitempty" toml:"target_route,omitempty"`
	BGP            *BGPInfo `json:"bgp_info,omitempty" toml:"bgp_info,omitempty"`
}

type BGPInfo struct {
	ASN          string `json:"asn" toml:"asn"`
	Prefix       string `json:"prefix" toml:"prefix"`
	Organization string `json:"organization" toml:"organization"`
	Country      string `json:"country" toml:"country"`
}

// Print renders a result in the requested format. Color is deliberately limited
// to the human-readable text format so JSON and TOML remain valid for scripts.
func Print(r *Result, format string, color bool) error {
	return PrintWithOptions(r, format, color, false, false)
}

func PrintWithOptions(r *Result, format string, color, verbose, terse bool) error {
	var data []byte
	var err error

	switch format {
	case "json":
		data, err = json.MarshalIndent(r, "", "  ")
	case "toml":
		data, err = toml.Marshal(r)
	default:
		fmt.Print(formatTextOptions(r, color, verbose, terse))
		return nil
	}

	if err != nil {
		return err
	}

	fmt.Println(string(data))
	return nil
}

func formatText(r *Result, color bool) string {
	return formatTextOptions(r, color, false, false)
}

func formatTextOptions(r *Result, color, verbose, terse bool) string {
	var b strings.Builder
	header := func(s string) string { return style(s, "1;36", color) }
	section := func(s string) string { return style(s, "1;33", color) }
	status := func(ok bool) string {
		if ok {
			return style("true", "32", color)
		}
		return style("false", "31", color)
	}

	fmt.Fprintln(&b, header("=== IP Caster Results ==="))
	if c := r.Capture; c != nil {
		fmt.Fprintf(&b, "%s packets=%d duplicates=%d truncated=%d decode_errors=%d limit_reached=%t\n", section("[Capture]"), len(c.Packets), c.Duplicates, c.Truncated, c.DecodeErrors, c.LimitReached)
		if !terse {
			fmt.Fprint(&b, "Protocols:")
			for _, name := range slices.Sorted(maps.Keys(c.Protocols)) {
				fmt.Fprintf(&b, " %s=%d", name, c.Protocols[name])
			}
			fmt.Fprintln(&b)
			if verbose {
				for _, row := range c.Packets {
					fmt.Fprintf(&b, "#%s %s %s %s → %s", row["frame"], row["time"], row["protocol"], row["src"], row["dst"])
					for _, key := range slices.Sorted(maps.Keys(row)) {
						switch key {
						case "frame", "time", "protocol", "src", "dst":
							continue
						}
						fmt.Fprintf(&b, " %s=%s", key, row[key])
					}
					fmt.Fprintln(&b)
				}
			}
		}
	}
	if terse {
		if r.Unicast != nil {
			fmt.Fprintf(&b, "reachable=%t latency_ms=%.2f packet_loss=%.1f\n", r.Unicast.Reachable, r.Unicast.LatencyMs, r.Unicast.PacketLoss)
		}
		if r.NTP != nil {
			fmt.Fprintf(&b, "ntp_server=%s:%d stratum=%d offset_ms=%.2f round_trip_ms=%.2f\n", r.NTP.Server, r.NTP.Port, r.NTP.Stratum, r.NTP.OffsetMs, r.NTP.RoundTripMs)
		}
		return b.String()
	}
	if r.Unicast != nil {
		fmt.Fprintf(&b, "%s Target: %s, Reachable: %s, Latency: %.2fms, Loss: %.1f%%\n", section("[Unicast]"), r.Unicast.Target, status(r.Unicast.Reachable), r.Unicast.LatencyMs, r.Unicast.PacketLoss)
	}
	if r.DNS != nil {
		fmt.Fprintf(&b, "%s LB Detected: %s, GeoDNS: %s, Records: %v\n", section("[DNS]"), status(r.DNS.LBDetected), status(r.DNS.IsGeoDNS), r.DNS.Records)
	}
	if r.Anycast != nil {
		fmt.Fprintf(&b, "%s Detected: %s, Provider: %s, PoP: %s\n", section("[Anycast]"), status(r.Anycast.IsAnycast), r.Anycast.Provider, r.Anycast.PopID)
	}
	if r.CDN != nil {
		fmt.Fprintf(&b, "%s Detected: %s, Name: %s\n", section("[CDN]"), status(r.CDN.Detected), r.CDN.Name)
	}
	if r.Routing != nil {
		fmt.Fprintf(&b, "%s Gateway: %s, Protocols: %v\n", section("[Routing]"), r.Routing.DefaultGateway, r.Routing.Protocols)
	}
	if r.Tunnel != nil {
		fmt.Fprintf(&b, "%s ZeroTier: %s, WireGuard: %s, Tailscale: %s, Interfaces: %v\n", section("[Tunnel]"), status(r.Tunnel.HasZeroTier), status(r.Tunnel.HasWireGuard), status(r.Tunnel.HasTailscale), r.Tunnel.Interfaces)
	}
	if r.L7 != nil {
		fmt.Fprintf(&b, "%s HTTP: %d, TLS: %s, Protocol: %s, HTTP/3: %s\n", section("[L7]"), r.L7.HTTPStatus, status(r.L7.TLSEnabled), r.L7.Protocol, status(r.L7.SupportsH3))
	}
	for _, policy := range r.PolicyResults {
		fmt.Fprintf(&b, "%s %v\n", section("[Policy]"), policy)
	}
	for _, finding := range r.PluginFindings {
		fmt.Fprintf(&b, "%s %s\n", section("[Plugin]"), finding)
	}
	for _, port := range r.PortScan {
		fmt.Fprintf(&b, "%s %d: %s\n", section("[Port]"), port.Port, port.State)
	}
	if r.LoadTest != nil {
		fmt.Fprintf(&b, "%s requests=%d succeeded=%d failed=%d blocked=%d avg=%.2fms\n", section("[Load Test]"), r.LoadTest.Requests, r.LoadTest.Succeeded, r.LoadTest.Failed, r.LoadTest.Blocked, r.LoadTest.AvgLatencyMs)
	}
	if r.NTP != nil {
		fmt.Fprintf(&b, "%s server=%s:%d stratum=%d offset=%.2fms round_trip=%.2fms\n", section("[NTP]"), r.NTP.Server, r.NTP.Port, r.NTP.Stratum, r.NTP.OffsetMs, r.NTP.RoundTripMs)
	}
	if verbose && r.Unicast != nil {
		fmt.Fprintf(&b, "[Unicast details] Protocol: %s, Min: %.2fms, Max: %.2fms, Jitter: %.2fms\n", r.Unicast.Protocol, r.Unicast.MinLatencyMs, r.Unicast.MaxLatencyMs, r.Unicast.JitterMs)
	}
	return b.String()
}

func style(value, code string, enabled bool) string {
	if !enabled {
		return value
	}
	return "\x1b[" + code + "m" + value + "\x1b[0m"
}
