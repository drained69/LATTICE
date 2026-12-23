#!/usr/bin/env bash
# Builds every LATTICE contract to wasm/ (needs Stellar CLI 30+ and the
# wasm32v1-none Rust target).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=wasm
mkdir -p "$OUT"
LOG=$(mktemp)
trap 'code=$?; [ $code -eq 0 ] || cat "$LOG" >&2; rm -f "$LOG"' EXIT
stellar contract build --out-dir "$OUT" >"$LOG" 2>&1
# The upgrade target for the demo: the same protocol, reporting version 2.
TMP=$(mktemp -d)
stellar contract build --package demo-protocol --features v2 --out-dir "$TMP" >"$LOG" 2>&1
cp "$TMP/demo_protocol.wasm" "$OUT/demo_protocol_v2.wasm"
rm -rf "$TMP"
ls -l "$OUT"/*.wasm | awk '{print $5"\t"$9}'
