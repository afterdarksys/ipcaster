#!/bin/sh
# Refresh the checked-in package from PacketCats, or verify it with --check.
set -eu
cd "$(dirname "$0")/.."
src=${PACKETCATS_DIR:-../packetcats}/pkg/analysis
case "${1:-}" in
 --check) diff -ru "$src" internal/analysis ;;
 "") cp "$src"/*.go internal/analysis/ ;;
 *) echo 'usage: scripts/sync-analysis.sh [--check]' >&2; exit 2 ;;
esac
