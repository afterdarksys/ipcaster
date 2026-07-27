# IPCaster TODO - Capability Improvements

## Current State Assessment

The current implementation is a rough prototype with limited capabilities:

### Existing Issues

**Routing Module** (`internal/routing/routing.go:14`)
- Protocol detection is broken - tries TCP connect to BGP port 179 when it should check for routing daemon processes
- OSPF/ISIS detection impossible with current approach (not TCP-based)
- Missing actual BGP session analysis

**Anycast Module** (`internal/anycast/anycast.go:12`)
- Hardcoded to Cloudflare 1.1.1.1 only
- Completely useless for general anycast detection
- No actual topology analysis

**Unicast Module** (`internal/unicast/unicast.go:13`)
- Just TCP handshake to ports 443/80, not real ICMP ping
- Has `PacketLoss` field but never populates it
- No jitter, no statistics, no IPv6

**DNS Module** (`internal/dns/dns.go:12`)
- Only does 5 lookups for round-robin detection
- Completely misses GeoDNS patterns
- Doesn't show actual resolvers used
- No authoritative server checks

**Tunnel Module** (`internal/tunnel/tunnel.go:10`)
- Only detects ZeroTier by interface name pattern
- Misses Tailscale, WireGuard, OpenVPN, IPSec
- No cloud tunnel detection (Cloudflare Tunnel, ngrok, etc.)

**CDN Module** (`internal/cdn/cdn.go:11`)
- Only checks 3 providers with weak header heuristics
- Misses Fastly, Bunny, StackPath, and dozens of others
- No edge location identification

**L7 Module** (`internal/l7/l7.go:12`)
- Basic HTTP status only
- No certificate analysis
- No HTTP/2, HTTP/3, QUIC detection
- Minimal filtering detection

---

## Required Improvements

### 1. Anycast Detection (Priority: HIGH)

- [ ] Generic anycast detection via traceroute diversity from multiple vantage points
- [x] BGP prefix analysis - check if prefix announced from multiple locations
- [x] ASN hop analysis in traceroutes
- [ ] Integration with BGP looking glasses (RIPEstat, BGPView, Hurricane Electric)
- [ ] Support for RIPE Atlas probes or similar measurement platforms
- [ ] TTL distance analysis for anycast inference
- [ ] Multi-path detection

### 2. Proper Network Diagnostics (Priority: HIGH)

- [x] Real ICMP ping implementation with proper privileges
- [x] Packet loss calculation (send N packets, track responses)
- [x] Jitter measurement (variance in RTT)
- [x] Statistical analysis (min/max/avg/stddev)
- [x] MTU discovery and Path MTU analysis
- [x] Traceroute implementation with ASN/organization lookup per hop
- [ ] IPv6 support across all test modules
- [ ] Bandwidth/throughput testing (optional, iperf3-style)
- [x] Support for running without root (fallback to TCP-based methods)

### 3. Routing Intelligence (Priority: MEDIUM)

- [x] Detect routing daemon processes (BIRD, FRR, Quagga, GoBGP)
- [x] Check for routing daemon sockets/config files
- [x] BGP session analysis if accessible (via daemon APIs)
- [x] Route announcement analysis
- [x] Prefix origin lookup (WHOIS/RIR APIs)
- [ ] AS path analysis
- [ ] Route leak detection
- [ ] RPKI validation status

### 4. GeoDNS Detection (Priority: MEDIUM)

- [x] Test DNS from multiple geographic vantage points (via DoH resolvers)
- [x] Detect steering patterns (different IPs from different locations)
- [ ] Show resolver location vs response location
- [ ] EDNS Client Subnet (ECS) testing
- [ ] Authoritative nameserver identification
- [ ] DNS resolver performance comparison
- [ ] DNSSEC validation

### 5. Comprehensive Tunnel/VPN Detection (Priority: MEDIUM)

- [x] WireGuard detection (interface, process, UDP port 51820)
- [x] Tailscale detection (interface, process, API endpoint)
- [x] OpenVPN detection (TAP/TUN interfaces, process)
- [x] IPSec detection (kernel modules, policies)
- [ ] Cloudflare Tunnel detection (cloudflared process)
- [ ] ngrok, localtunnel, serveo detection
- [ ] SSH tunnel detection
- [x] Virtual interface analysis and classification
- [ ] Tunnel endpoint identification

### 6. Enhanced CDN/Edge Detection (Priority: MEDIUM)

- [x] Comprehensive CDN fingerprinting database
  - [x] Fastly
  - [x] Bunny CDN
  - [x] StackPath
  - [ ] KeyCDN
  - [ ] CDN77
  - [x] Netlify
  - [x] Vercel
  - [x] AWS CloudFront (improved)
  - [ ] Azure CDN
  - [x] Google Cloud CDN
- [ ] Edge location/PoP identification
- [ ] Cache behavior analysis (cache headers, validation)
- [ ] HTTP/2 support detection
- [x] HTTP/3 / QUIC detection
- [ ] Server timing headers analysis
- [ ] Multi-CDN detection (layered CDNs)

### 7. TLS/Certificate Analysis (Priority: MEDIUM)

- [x] Full certificate chain retrieval
- [ ] Chain validation and trust path analysis
- [x] Subject Alternative Names (SANs) extraction
- [x] Certificate expiration warnings
- [ ] Certificate Transparency log checks
- [ ] TLS version support detection (1.0, 1.1, 1.2, 1.3)
- [ ] Cipher suite enumeration and security assessment
- [ ] OCSP stapling check
- [ ] HSTS/HPKP detection
- [ ] TLS fingerprinting for application identification

### 8. Advanced Path Analysis (Priority: LOW)

- [ ] Middlebox detection (transparent proxies, load balancers)
- [ ] NAT type identification (Full Cone, Restricted, Port Restricted, Symmetric)
- [ ] Transparent proxy detection
- [ ] QoS/traffic shaping detection
- [ ] DPI (Deep Packet Inspection) detection
- [ ] ISP identification and ASN mapping
- [ ] Peering relationship analysis

### 9. Output & Reporting (Priority: MEDIUM)

- [ ] Actionable recommendations based on findings
- [ ] Performance baselines and comparisons
- [ ] Anomaly detection (unusual routing, latency spikes)
- [ ] Visual traceroute/topology maps (ASCII art or export for graphing)
- [x] Historical comparison (save results, detect changes)
- [x] Export formats: JSON, TOML, YAML, CSV, HTML report
- [ ] Prometheus metrics export option
- [ ] Verbose/debug mode with detailed diagnostics

### 10. Architecture Improvements (Priority: HIGH)

- [x] Plugin architecture for test modules (Starlark `analyze(result_json)` plugins)
- [ ] Configurable test selection (skip expensive tests)
- [ ] Parallel test execution with timeout controls
- [ ] Caching for external API calls (BGP, WHOIS, GeoIP)
- [ ] Rate limiting for API integrations
- [ ] Privilege detection (warn when root needed, graceful fallback)
- [ ] Cross-platform improvements (Windows support)
- [ ] Configuration file support (.ipcaster.yaml)

### 11. External Integrations

- [ ] RIPEstat API for BGP/routing data
- [x] BGPView API for prefix/ASN lookups
- [ ] MaxMind GeoIP database for location mapping
- [ ] IPinfo.io API for IP intelligence
- [ ] Certificate Transparency logs (crt.sh, Google CT)
- [ ] RIPE Atlas for distributed measurements
- [x] DNS-over-HTTPS providers for geo-distributed DNS tests

---

## Implementation Phases

### Phase 1: Foundation (Weeks 1-2)
- [x] Proper ICMP ping with statistics
- [x] IPv6 support across all modules
- [x] Traceroute with ASN lookups
- [x] Improved tunnel detection

### Phase 2: Intelligence (Weeks 3-4)
- [x] Generic anycast detection
- [x] GeoDNS analysis
- [x] Enhanced CDN fingerprinting
- [x] TLS/certificate analysis

### Phase 3: Advanced Features (Weeks 5-6)
- [x] BGP/routing daemon integration
- [ ] Path analysis and middlebox detection
- [x] Visual output and reporting
- [x] External API integrations

### Phase 4: Polish (Week 7)

- [ ] Configuration file support
- [x] Plugin architecture
- [ ] Performance optimization
- [ ] Documentation and examples

---

## Notes

- Requires root/admin privileges for ICMP operations (consider sudo checks)
- External API integrations need API keys (provide graceful fallbacks)
- Large lookup databases (GeoIP) should be optional downloads
- Consider binary size with embedded databases vs runtime downloads

## Packet Capture and Replay

- [ ] Add CLI flags for `--pcap-read` and `--pcap-replay`
- [ ] Decode Ethernet, VLAN, IPv4, IPv6, TCP, UDP, and ICMP headers
- [ ] Support pcapng in addition to classic libpcap
- [ ] Add BPF-style capture filtering
- [ ] Preserve packet timing during replay
- [ ] Add replay rate limiting, packet-count limits, and dry-run mode
- [ ] Add replay safety checks for destination/interface scope
- [ ] Report malformed packets and checksum failures

## Transport and Firewall Diagnostics

- [ ] Correlate probes and responses across TCP, UDP, and ICMP
- [ ] Distinguish timeout, firewall drop, TCP reset, refusal, and unreachable errors
- [ ] Add configurable retries and confidence scores for `closed` vs `filtered`
- [ ] Compare firewall behavior across TCP/UDP/ICMP probes
- [ ] Add service fingerprinting for HTTP, SSH, SMTP, DNS, and TLS
- [ ] Add TLS certificate inspection, protocol negotiation, and expiry warnings
- [ ] Add TCP SYN/ACK/RST flag controls
- [ ] Add UDP payload and ICMP message-type controls
- [ ] Add packet synthesis with configurable TTL, ports, flags, and payloads

## Path, MTU, and Routing Analysis

- [ ] Implement PMTU discovery and fragmentation detection
- [ ] Add route-path visualization from traceroute and PCAP data
- [ ] Detect middleboxes, NAT, asymmetric paths, and rate limiting
- [ ] Improve TCP, UDP, and ICMP traceroute response matching
- [ ] Synthesize routing-protocol packets in a safe offline/test mode
- [ ] Add BGP session and route-advertisement analysis
- [ ] Improve OSPF, IS-IS, and RIP detection using packet/process evidence

## Output, Performance, and Safety

- [ ] Export reports as JSON, TOML, CSV, and structured PCAP metadata
- [ ] Add structured debug logs and trace IDs
- [ ] Add bounded worker pools and cancellation for large port ranges
- [ ] Detect raw-socket capabilities before starting privileged operations
- [ ] Add explicit privilege warnings and non-root fallbacks
- [ ] Add configuration validation and mutually-exclusive flag checks

## Testing and Quality

- [ ] Add generated-packet unit tests for TCP/UDP/ICMP checksums
- [ ] Add synthetic PCAP fixtures and replay tests
- [ ] Add integration tests for TCP, UDP, ICMP, TLS, and firewall classifications
- [ ] Add IPv4/IPv6 coverage across all probes
- [ ] Add deterministic tests for port parsing and output modes
- [ ] Add fuzz tests for PCAP parsing and protocol decoders
- [ ] Add performance benchmarks for port walking and packet replay
