#!/usr/bin/env python3
"""Servidor web Flask para o Network Scanner."""

from __future__ import annotations

import asyncio
import json
import os
import queue
import threading
import time
from pathlib import Path
from datetime import datetime
from typing import Any

from flask import Flask, render_template, request, jsonify, send_file

try:
    import network_scanner
except ImportError:
    raise ImportError("O módulo network_scanner não foi encontrado. Execute este ficheiro a partir da pasta raiz do projeto ou do diretório src.")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results" / "raw"
TEMPLATES_DIR = PROJECT_ROOT / "src" / "templates"
STATIC_DIR = PROJECT_ROOT / "src" / "static"
SERVER_PORT = 5001

app = Flask(__name__, template_folder=str(TEMPLATES_DIR), static_folder=str(STATIC_DIR))

# Fila para log de execução em tempo real
log_queue: queue.Queue[str] = queue.Queue()
scan_in_progress = False
last_scan_result: str | None = None
scan_progress = {"percent": 0, "message": "Pronto"}
scan_started_at: float | None = None
scan_finished_at: float | None = None


@app.route("/")
def index() -> str:
    """Página principal."""
    return render_template("index.html")


@app.route("/api/results", methods=["GET"])
def api_results() -> dict[str, Any]:
    """Listar ficheiros de resultado."""
    results = []
    if RESULTS_DIR.exists():
        files = sorted(RESULTS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for file in files:
            try:
                with file.open("r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                    summary = payload.get("summary", {})
                    scan = payload.get("scan", {})
                    results.append({
                        "filename": file.name,
                        "cidr": scan.get("cidr", ""),
                        "timestamp": scan.get("utc_timestamp", ""),
                        "total_hosts": summary.get("hosts_in_union", 0),
                        "icmp_hosts": summary.get("icmp_hosts", 0),
                        "arp_hosts": summary.get("arp_hosts", 0),
                    })
            except Exception:
                pass
    return jsonify({"results": results})


@app.route("/api/network-info", methods=["GET"])
def api_network_info() -> dict[str, Any]:
    """Obter informações de rede local detetadas automaticamente."""
    try:
        local_ip = network_scanner.detect_local_ip()
        cidr, _ = network_scanner.auto_detect_cidr(debug=False)
        return jsonify({"local_ip": local_ip, "cidr": cidr})
    except Exception as exc:
        return jsonify({"local_ip": "", "cidr": "192.168.1.0/24", "error": str(exc)}), 500


@app.route("/api/result/<filename>", methods=["GET"])
def api_result(filename: str) -> dict[str, Any]:
    """Carregar um ficheiro de resultado específico."""
    file_path = RESULTS_DIR / filename
    if not file_path.exists() or not filename.endswith(".json"):
        return jsonify({"error": "Ficheiro não encontrado"}), 404

    try:
        with file_path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        return jsonify(payload)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/scan", methods=["POST"])
def api_scan() -> dict[str, Any]:
    """Executar um novo scan."""
    global scan_in_progress, scan_progress, scan_started_at, scan_finished_at

    if scan_in_progress:
        return jsonify({"error": "Scan já está em execução"}), 400

    data = request.get_json()
    cidr = (data.get("cidr") or "").strip()
    ports_raw = (data.get("ports") or "").strip()
    skip_nmap = data.get("skip_nmap", True)

    if not cidr or not ports_raw:
        return jsonify({"error": "CIDR e portas são obrigatórios"}), 400

    try:
        ports = network_scanner.parse_ports(ports_raw)
    except ValueError as exc:
        return jsonify({"error": f"Portas inválidas: {exc}"}), 400

    # Limpar a fila de log anterior
    while not log_queue.empty():
        try:
            log_queue.get_nowait()
        except queue.Empty:
            break

    scan_in_progress = True
    scan_progress = {"percent": 0, "message": "Scan em fila"}
    scan_started_at = time.time()
    scan_finished_at = None

    def scan_thread() -> None:
        global scan_in_progress, last_scan_result, scan_progress, scan_finished_at

        def report_progress(percent: int, message: str) -> None:
            global scan_progress
            scan_progress = {"percent": percent, "message": message}

        try:
            RESULTS_DIR.mkdir(parents=True, exist_ok=True)
            log_queue.put(f"Iniciando scan: {cidr} portas={ports}")
            scan_progress = {"percent": 1, "message": "A iniciar scan"}
            output_path = asyncio.run(
                network_scanner.run_scan(
                    cidr=cidr,
                    ports=ports,
                    out_dir=str(RESULTS_DIR),
                    skip_nmap=skip_nmap,
                    debug=False,
                    progress_callback=report_progress,
                )
            )
            filename = Path(output_path).name
            last_scan_result = filename
            scan_progress = {"percent": 100, "message": f"Scan concluído: {filename}"}
            log_queue.put(f"Scan concluído. Resultado: {filename}")
        except Exception as exc:
            log_queue.put(f"Erro: {exc}")
            last_scan_result = None
            scan_progress = {"percent": 0, "message": f"Erro: {exc}"}
        finally:
            scan_finished_at = time.time()
            scan_in_progress = False
            log_queue.put("__DONE__")

    thread = threading.Thread(target=scan_thread, daemon=True)
    thread.start()

    return jsonify({"status": "Scan iniciado"})


@app.route("/api/log", methods=["GET"])
def api_log() -> dict[str, Any]:
    """Obter logs do scan em tempo real."""
    logs = []
    done = False
    result_file = None
    if scan_started_at:
        elapsed_end = time.time() if scan_in_progress else (scan_finished_at or time.time())
        elapsed_seconds = round(elapsed_end - scan_started_at)
    else:
        elapsed_seconds = 0
    while not log_queue.empty():
        try:
            msg = log_queue.get_nowait()
            if msg == "__DONE__":
                done = True
                result_file = last_scan_result
            else:
                logs.append(msg)
        except queue.Empty:
            break
    return jsonify({
        "logs": logs,
        "in_progress": scan_in_progress,
        "done": done,
        "result_file": result_file,
        "progress": scan_progress,
        "elapsed_seconds": elapsed_seconds,
    })


@app.route("/api/status", methods=["GET"])
def api_status() -> dict[str, Any]:
    """Status atual."""
    return jsonify({"scan_in_progress": scan_in_progress})


def main() -> None:
    """Iniciar o servidor."""
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Servidor iniciado em http://localhost:{SERVER_PORT}")
    print(f"Aceda remotamente em http://<IP-DA-MAQUINA>:{SERVER_PORT}")
    app.run(host="0.0.0.0", port=SERVER_PORT, debug=False, threaded=True)


if __name__ == "__main__":
    main()
