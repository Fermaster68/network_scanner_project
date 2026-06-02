#!/usr/bin/env bash
set -euo pipefail

CIDR="${1:-192.168.1.0/24}"
PORTS="${2:-22,80,443}"
OUT_DIR="${3:-results/raw}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$PROJECT_ROOT"

echo "[INFO] CIDR: $CIDR"
echo "[INFO] PORTS: $PORTS"
echo "[INFO] OUT: $OUT_DIR"

echo "[INFO] Executar com sudo para ARP scan funcionar corretamente."
python3 src/network_scanner.py --cidr "$CIDR" --ports "$PORTS" --out-dir "$OUT_DIR"
