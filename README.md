# IPCaster

IPCaster is a Go diagnostics CLI with live target checks and offline capture analysis.
Build with Go 1.25.2 or newer. SQLite history needs CGO.

```sh
go build -o bin/ipcaster ./cmd/ipcaster
go test ./...
bin/ipcaster --help
```

Use the freshly built executable in `bin/`. The repository-root binary predates capture analysis.

## Analyze saved traffic

```sh
bin/ipcaster --pcap-read trace.pcapng
bin/ipcaster --pcap-read trace.pcap --verbose --pcap-limit 500
bin/ipcaster --pcap-read - --json < trace.pcap
bin/ipcaster --pcap-read trace.pcap --toml --db history.db
bin/ipcaster --pcap-read trace.pcap --pcap-format csv > packets.csv
```

Offline mode skips target resolution and live probes. It reads classic PCAP and PCAPNG,
including mixed link types. The summary counts protocols, byte-identical frames,
truncated frames and decoder errors. Verbose output includes packet metadata.
Full JSON and TOML reports include the packet rows under `capture.packets`.
Use `--plugins DIR` for Starlark findings. The SQLite key is `pcap:<path>`.
Reports contain addresses and ports. IPCaster omits payloads.

Use `--pcap-format csv|markdown|timeline|yaml` for a packet-only export.
These exports exclude plugin findings and cannot be combined with plugins or
the full-report format flags. SQLite still stores the full report.

The reader stops at 10,000 matching frames by default. Set `--pcap-limit` from
1 to 100,000. Memory grows with retained frames. A limit warning means the
reader stopped at the cap without checking for further frames. Individual
PCAP frames and PCAPNG blocks are limited to 4 MiB.

UDP stream numbers group both directions. ICMPv4 echo rows show matched RTTs,
repeats, late arrivals and remaining sequence gaps. Missing frames can reflect
filtering or capture drops. Supply `--pcap-initial-ttl 64` only if the sender's
starting TTL or hop limit is known.

### Optional BPF filters

Install libpcap development headers and enable CGO for this build.

```sh
go build -tags libpcap -o bin/ipcaster-bpf ./cmd/ipcaster
bin/ipcaster-bpf --pcap-read trace.pcap --pcap-filter 'udp' --json
go test -tags libpcap ./...
```

### PacketCats integration

PacketCats owns the reusable analyzer in `pkg/analysis`. IPCaster checks in a
snapshot under `internal/analysis` so builds work independently. Make shared
changes in PacketCats, run `scripts/sync-analysis.sh`, then run
`scripts/sync-analysis.sh --check` and both test suites. Set `PACKETCATS_DIR`
to override the default sibling checkout.

Generate an offline example with the PacketCats sample plan.

```sh
../packetcats/bin/packetcats acl ../packetcats/examples/firewall.json --pcap - | bin/ipcaster --pcap-read - --verbose
```
