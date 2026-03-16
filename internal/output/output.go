package output

import (
	"encoding/json"
	"fmt"

	"github.com/pelletier/go-toml/v2"
)

type Result struct {
	Unicast  *UnicastResult  `json:"unicast,omitempty" toml:"unicast,omitempty"`
	DNS      *DNSResult      `json:"dns,omitempty" toml:"dns,omitempty"`
	Anycast  *AnycastResult  `json:"anycast,omitempty" toml:"anycast,omitempty"`
	CDN      *CDNResult      `json:"cdn,omitempty" toml:"cdn,omitempty"`
	L7       *L7Result       `json:"l7,omitempty" toml:"l7,omitempty"`
	Tunnel   *TunnelResult   `json:"tunnel,omitempty" toml:"tunnel,omitempty"`
	Routing  *RoutingResult  `json:"routing,omitempty" toml:"routing,omitempty"`
}

type UnicastResult struct {
	Target      string  `json:"target" toml:"target"`
	Reachable   bool    `json:"reachable" toml:"reachable"`
	LatencyMs   float64 `json:"latency_ms" toml:"latency_ms"`
	Protocol    string  `json:"protocol" toml:"protocol"`
	PacketLoss  float64 `json:"packet_loss" toml:"packet_loss"`
}

type DNSResult struct {
	Resolvers []string `json:"resolvers" toml:"resolvers"`
	Records   []string `json:"records" toml:"records"`
	LBDetected bool    `json:"load_balancing_detected" toml:"load_balancing_detected"`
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
	HTTPStatus int    `json:"http_status" toml:"http_status"`
	TLSEnabled bool   `json:"tls_enabled" toml:"tls_enabled"`
	Filtered   bool   `json:"filtered" toml:"filtered"`
}

type TunnelResult struct {
	Interfaces []string `json:"interfaces" toml:"interfaces"`
	HasZeroTier bool    `json:"has_zerotier" toml:"has_zerotier"`
}

type RoutingResult struct {
	DefaultGateway string `json:"default_gateway" toml:"default_gateway"`
	Protocols      []string `json:"protocols_detected" toml:"protocols_detected"`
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
