#!/usr/bin/env bash
set -euo pipefail

CIDR="${1:-192.168.1.0/24}"
PORTS="${2:-22,80,443}"

echo "[INFO] Comparacao rapida com nmap"
echo "[INFO] Host discovery: nmap -sn $CIDR"
nmap -sn "$CIDR"

echo ""
echo "[INFO] Port scan TCP connect: nmap -sT -Pn -p $PORTS $CIDR"
nmap -sT -Pn -p "$PORTS" "$CIDR"
