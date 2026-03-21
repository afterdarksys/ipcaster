package output

import (
	"encoding/json"
	"fmt"

	"github.com/pelletier/go-toml/v2"
)

type Result struct {
	Unicast       *UnicastResult            `json:"unicast,omitempty" toml:"unicast,omitempty"`
	DNS           *DNSResult                `json:"dns,omitempty" toml:"dns,omitempty"`
	Anycast       *AnycastResult            `json:"anycast,omitempty" toml:"anycast,omitempty"`
	CDN           *CDNResult                `json:"cdn,omitempty" toml:"cdn,omitempty"`
	L7            *L7Result                 `json:"l7,omitempty" toml:"l7,omitempty"`
	Tunnel        *TunnelResult             `json:"tunnel,omitempty" toml:"tunnel,omitempty"`
	Routing       *RoutingResult            `json:"routing,omitempty" toml:"routing,omitempty"`
	PolicyResults []map[string]interface{} `json:"policy_results,omitempty" toml:"policy_results,omitempty"`
	PluginFindings []string                `json:"plugin_findings,omitempty" toml:"plugin_findings,omitempty"`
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
	IsAnycast   bool   `json:"is_anycast" toml:"is_anycast"`
	PopID       string `json:"pop_id" toml:"pop_id"`
	Provider    string `json:"provider" toml:"provider"`
}

type CDNResult struct {
	Detected bool   `json:"detected" toml:"detected"`
	Name     string `json:"name" toml:"name"`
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

func Print(r *Result, format string) error {
	var data []byte
	var err error

	switch format {
	case "json":
		data, err = json.MarshalIndent(r, "", "  ")
	case "toml":
		data, err = toml.Marshal(r)
	default:
		// Basic text output
		printText(r)
		return nil
	}

	if err != nil {
		return err
	}

	fmt.Println(string(data))
	return nil
}

func printText(r *Result) {
	fmt.Println("=== IP Caster Results ===")
	if r.Unicast != nil {
		fmt.Printf("[Unicast] Target: %s, Reachable: %v, Latency: %.2fms\n", r.Unicast.Target, r.Unicast.Reachable, r.Unicast.LatencyMs)
	}
	if r.DNS != nil {
		fmt.Printf("[DNS] LB Detected: %v, Records: %v\n", r.DNS.LBDetected, r.DNS.Records)
	}
	if r.Anycast != nil {
		fmt.Printf("[Anycast] Detected: %v, Provider: %s, PoP: %s\n", r.Anycast.IsAnycast, r.Anycast.Provider, r.Anycast.PopID)
	}
	if r.CDN != nil {
		fmt.Printf("[CDN] Detected: %v, Name: %s\n", r.CDN.Detected, r.CDN.Name)
	}
	if r.Routing != nil {
		fmt.Printf("[Routing] Gateway: %s, Protocols: %v\n", r.Routing.DefaultGateway, r.Routing.Protocols)
	}
	if r.Tunnel != nil {
		fmt.Printf("[Tunnel] ZeroTier: %v, Interfaces: %v\n", r.Tunnel.HasZeroTier, r.Tunnel.Interfaces)
	}
}
