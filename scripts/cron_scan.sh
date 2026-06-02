#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CONFIG_PATH="${1:-$PROJECT_ROOT/configs/targets.example.yaml}"
LOG_DIR="$PROJECT_ROOT/results/logs"
LOCK_FILE="$PROJECT_ROOT/results/network_scanner.lock"
PYTHON_BIN="${PYTHON_BIN:-python3}"

mkdir -p "$LOG_DIR" "$(dirname "$LOCK_FILE")"

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
log_file="$LOG_DIR/cron_scan_${timestamp}.log"

{
  echo "[INFO] $(date -Is) Network scanner cron job iniciado"
  echo "[INFO] PROJECT_ROOT=$PROJECT_ROOT"
  echo "[INFO] CONFIG_PATH=$CONFIG_PATH"
  echo "[INFO] PYTHON_BIN=$PYTHON_BIN"
} >> "$log_file"

(
  if ! flock -n 9; then
    echo "[WARN] $(date -Is) Scan anterior ainda em execucao; esta execucao foi ignorada." >> "$log_file"
    exit 0
  fi

  cd "$PROJECT_ROOT"
  "$PYTHON_BIN" "$PROJECT_ROOT/src/network_scanner.py" --config "$CONFIG_PATH" >> "$log_file" 2>&1
  echo "[INFO] $(date -Is) Network scanner cron job concluido" >> "$log_file"
) 9>"$LOCK_FILE"
