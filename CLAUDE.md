# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

IPCaster is a Go network-diagnostics tool (single module `ipcaster`, Go 1.25) that probes a target host across many layers — unicast reachability, anycast/CDN detection, routing intelligence, DNS/GeoDNS behavior, tunnel/VPN detection, and L7/TLS analysis — and renders a consolidated report. It is an actively evolving prototype; `TODO.md` is the roadmap and the authoritative record of which capabilities are implemented vs. planned.

## Commands

```bash
go build -o ipcaster ./cmd/ipcaster
go run ./cmd/ipcaster --target 1.1.1.1
go run ./cmd/ipcaster --target example.com --json   # also --toml
```

There is no Makefile and no `_test.go` files. Some probes (ICMP ping, traceroute) require root; the design falls back to TCP-based methods without privileges. Flags are parsed via `pflag`/`viper`.

## Architecture

The entry point `cmd/ipcaster/main.go` orchestrates a set of independent probe modules under `internal/`, each responsible for one analysis domain:

- `unicast/`, `network/` — reachability, ping statistics, traceroute.
- `anycast/`, `routing/` — anycast inference and routing-daemon/BGP intelligence.
- `cdn/`, `l7/` — CDN fingerprinting, HTTP/TLS/certificate analysis.
- `dns/` — resolution and GeoDNS steering detection (via DoH resolvers).
- `tunnel/` — VPN/tunnel detection (WireGuard, Tailscale, OpenVPN, IPSec, etc.).
- `scanner/` — port/service scanning.
- `plugin/` — `starlark.go`, a Starlark-based plugin mechanism for extensible checks.
- `db/` — SQLite persistence (`github.com/mattn/go-sqlite3`) for historical result comparison.
- `output/` — report rendering across JSON/TOML/YAML/CSV/HTML.

Main collects each module's results and passes them to `output` for formatting. When adding or changing a probe, cross-check `TODO.md` for the intended behavior and current completion state before editing.
