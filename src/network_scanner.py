#!/usr/bin/env python3
"""Scanner de rede para comparacao de ICMP, ARP, TCP connect e nmap.

Suporta Linux/macOS/Windows. Em Windows, o ARP usa fallback por `arp -a`.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Sequence, Set, Tuple


ProgressCallback = Callable[[int, str], None]
StepProgressCallback = Callable[[int, int], None]
PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class HostView:
    ip: str
    mac: str = ""
    icmp: bool = False
    arp: bool = False
    tcp_open: List[int] | None = None
    nmap_host: bool = False
    nmap_open: List[int] | None = None

    def __post_init__(self) -> None:
        if self.tcp_open is None:
            self.tcp_open = []
        if self.nmap_open is None:
            self.nmap_open = []


def current_os() -> str:
    return platform.system().lower()


def is_windows() -> bool:
    return current_os().startswith("win")


def parse_ports(ports_raw: str) -> List[int]:
    ports: Set[int] = set()
    for chunk in ports_raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        port = int(chunk)
        if port < 1 or port > 65535:
            raise ValueError(f"Porta invalida: {port}")
        ports.add(port)
    if not ports:
        raise ValueError("Sem portas validas")
    return sorted(ports)


def parse_ports_value(ports_value: str | Sequence[int]) -> List[int]:
    if isinstance(ports_value, str):
        return parse_ports(ports_value)
    return parse_ports(",".join(str(port) for port in ports_value))


def resolve_project_path(path_raw: str) -> str:
    path = Path(path_raw).expanduser()
    if path.is_absolute():
        return str(path)
    return str(PROJECT_ROOT / path)


def load_scan_config(config_path: str) -> Dict[str, object]:
    try:
        import yaml  # type: ignore
    except Exception as exc:
        raise RuntimeError("PyYAML nao esta disponivel. Instala dependencias com pip install -r requirements.txt.") from exc

    path = Path(config_path).expanduser()
    if not path.is_absolute():
        path = PROJECT_ROOT / path

    with path.open("r", encoding="utf-8") as handle:
        payload = yaml.safe_load(handle) or {}

    if not isinstance(payload, dict):
        raise ValueError("Configuracao YAML invalida: esperado objeto no topo.")

    scan_config = payload.get("scan", payload)
    if not isinstance(scan_config, dict):
        raise ValueError("Configuracao YAML invalida: esperado bloco 'scan'.")

    return dict(scan_config)


def hosts_from_cidr(cidr: str) -> List[str]:
    network = ipaddress.ip_network(cidr, strict=False)
    return [str(ip) for ip in network.hosts()]


def detect_local_ip() -> str:
    """Deteta o IP local usado para sair para a rede."""
    test_targets = [("8.8.8.8", 80), ("1.1.1.1", 80), ("208.67.222.222", 80)]
    for host, port in test_targets:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((host, port))
            ip = sock.getsockname()[0]
            sock.close()
            if ip and not ip.startswith("127."):
                return ip
        except Exception:
            continue

    # Fallback local
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass

    raise RuntimeError("Nao foi possivel detetar automaticamente o IP local.")


def netmask_to_prefix(mask: str) -> int:
    return ipaddress.ip_network(f"0.0.0.0/{mask}", strict=False).prefixlen


def detect_prefix_for_ip(local_ip: str) -> int | None:
    if is_windows():
        stdout, _, code = run_cmd(["ipconfig"])
        if code != 0:
            return None

        # Procura pares IPv4 + Subnet Mask no mesmo bloco de adaptador.
        ipv4_re = re.compile(r"IPv4[^\:]*:\s*([0-9]+(?:\.[0-9]+){3})")
        mask_re = re.compile(r"Subnet Mask[^\:]*:\s*([0-9]+(?:\.[0-9]+){3})")
        blocks = re.split(r"\r?\n\r?\n+", stdout)
        for block in blocks:
            ip_match = ipv4_re.search(block)
            mask_match = mask_re.search(block)
            if not ip_match or not mask_match:
                continue
            if ip_match.group(1) == local_ip:
                return netmask_to_prefix(mask_match.group(1))
        return None

    stdout, _, code = run_cmd(["ip", "-4", "-o", "addr", "show", "scope", "global"])
    if code == 0 and stdout:
        pattern = re.compile(r"\binet\s+([0-9]+(?:\.[0-9]+){3})/(\d+)")
        for ip, prefix in pattern.findall(stdout):
            if ip == local_ip:
                return int(prefix)
        all_found = pattern.findall(stdout)
        if all_found:
            return int(all_found[0][1])

    return None


def auto_detect_cidr(debug: bool = False) -> Tuple[str, str]:
    local_ip = detect_local_ip()
    prefix = detect_prefix_for_ip(local_ip)
    if prefix is None:
        prefix = 24
        debug_log(debug, "Prefixo da rede nao detetado; a usar fallback /24")

    network = ipaddress.ip_interface(f"{local_ip}/{prefix}").network
    return str(network), local_ip


def is_auto_cidr_value(cidr_value: object) -> bool:
    if cidr_value is None:
        return True
    cidr = str(cidr_value).strip().lower()
    return cidr in {"", "auto", "detect", "auto-detect"}


def cidr_contains_ip(cidr: str, ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def run_cmd(command: Sequence[str] | str, timeout_s: int = 120) -> Tuple[str, str, int]:
    if isinstance(command, str):
        args = shlex.split(command)
    else:
        args = list(command)

    try:
        result = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=timeout_s,
        )
    except FileNotFoundError:
        return "", f"Comando nao encontrado: {args[0]}", 127
    except subprocess.TimeoutExpired:
        return "", f"Timeout ao executar: {' '.join(args)}", 124

    return (result.stdout or "").strip(), (result.stderr or "").strip(), result.returncode


async def ping_host(ip: str, timeout_s: int = 1) -> bool:
    if is_windows():
        # -w em milissegundos no Windows
        args = ["ping", "-n", "1", "-w", str(max(timeout_s * 1000, 200)), ip]
    else:
        args = ["ping", "-c", "1", "-W", str(timeout_s), ip]

    process = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    return (await process.wait()) == 0


async def icmp_scan(
    ips: Iterable[str],
    concurrency: int = 128,
    progress_callback: StepProgressCallback | None = None,
) -> Set[str]:
    ips_list = list(ips)
    semaphore = asyncio.Semaphore(concurrency)
    alive: Set[str] = set()
    completed = 0
    total = len(ips_list)
    update_stride = max(1, total // 100) if total else 1

    async def worker(ip: str) -> None:
        nonlocal completed
        async with semaphore:
            if await ping_host(ip):
                alive.add(ip)
            completed += 1
            if progress_callback and (completed == total or completed % update_stride == 0):
                progress_callback(completed, total)

    await asyncio.gather(*(worker(ip) for ip in ips_list))
    return alive


def normalize_mac(mac: str) -> str:
    mac = mac.strip().lower().replace("-", ":")
    return mac


def parse_windows_arp_table(raw: str, cidr: str) -> Dict[str, str]:
    network = ipaddress.ip_network(cidr, strict=False)
    table: Dict[str, str] = {}
    pattern = re.compile(r"^\s*([0-9]+(?:\.[0-9]+){3})\s+([0-9a-fA-F:-]{17})\s+\w+", re.MULTILINE)

    for ip, mac in pattern.findall(raw):
        try:
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if ip_obj in network:
            table[ip] = normalize_mac(mac)

    return table


def arp_scan_windows(cidr: str, progress_callback: StepProgressCallback | None = None) -> Dict[str, str]:
    # Povoa cache ARP com ping e depois consulta tabela
    hosts = hosts_from_cidr(cidr)
    total = len(hosts)
    update_stride = max(1, total // 100) if total else 1
    for index, ip in enumerate(hosts, start=1):
        subprocess.run(
            ["ping", "-n", "1", "-w", "150", ip],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if progress_callback and (index == total or index % update_stride == 0):
            progress_callback(index, total)

    stdout, _, _ = run_cmd(["arp", "-a"])
    return parse_windows_arp_table(stdout, cidr)


def arp_scan_scapy(cidr: str, timeout_s: float = 1.5) -> Dict[str, str]:
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore
    except Exception as exc:
        raise RuntimeError("Scapy nao disponivel. Instala dependencias e executa novamente.") from exc

    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
    answered, _ = srp(broadcast, timeout=timeout_s, verbose=0)
    table: Dict[str, str] = {}
    for _, received in answered:
        table[received.psrc] = normalize_mac(received.hwsrc)
    return table


def arp_scan(
    cidr: str,
    timeout_s: float = 1.5,
    progress_callback: StepProgressCallback | None = None,
) -> Dict[str, str]:
    if is_windows():
        return arp_scan_windows(cidr, progress_callback)
    return arp_scan_scapy(cidr, timeout_s)


async def tcp_connect(ip: str, port: int, timeout_s: float = 0.6) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout_s)
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


async def tcp_scan(
    ips: Iterable[str],
    ports: List[int],
    concurrency: int = 400,
    progress_callback: StepProgressCallback | None = None,
) -> Dict[str, List[int]]:
    ips_list = list(ips)
    semaphore = asyncio.Semaphore(concurrency)
    open_ports: Dict[str, List[int]] = {ip: [] for ip in ips_list}
    completed = 0
    total = len(ips_list) * len(ports)
    update_stride = max(1, total // 100) if total else 1

    async def worker(ip: str, port: int) -> None:
        nonlocal completed
        async with semaphore:
            if await tcp_connect(ip, port):
                open_ports[ip].append(port)
            completed += 1
            if progress_callback and (completed == total or completed % update_stride == 0):
                progress_callback(completed, total)

    await asyncio.gather(*(worker(ip, port) for ip in ips_list for port in ports))
    for ip in open_ports:
        open_ports[ip].sort()
    return open_ports


def parse_nmap_host_output(text: str) -> Set[str]:
    pattern = r"Nmap scan report for (?:.*\()?([0-9]+(?:\.[0-9]+){3})\)?"
    return set(re.findall(pattern, text))


def nmap_discovery(cidr: str) -> Tuple[Set[str], str | None]:
    stdout, stderr, code = run_cmd(["nmap", "-sn", cidr])
    if code != 0:
        return set(), stderr or "Falha no nmap -sn"
    return parse_nmap_host_output(stdout), None


def nmap_tcp(cidr: str, ports: List[int]) -> Tuple[Dict[str, List[int]], str | None]:
    cmd = ["nmap", "-sT", "-Pn", "-p", ",".join(map(str, ports)), cidr]
    output, stderr, code = run_cmd(cmd)
    if code != 0:
        return {}, stderr or "Falha no nmap -sT"

    result: Dict[str, List[int]] = {}
    for block in output.split("Nmap scan report for ")[1:]:
        ip_match = re.search(r"(?:.*\()?([0-9]+(?:\.[0-9]+){3})\)?", block)
        if not ip_match:
            continue
        ip = ip_match.group(1)
        open_found = [int(p) for p in re.findall(r"^(\d+)/tcp\s+open", block, re.MULTILINE)]
        result[ip] = sorted(open_found)
    return result, None


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def debug_log(enabled: bool, message: str) -> None:
    if enabled:
        print(f"[DEBUG] {message}")


def build_step_progress(
    progress_callback: ProgressCallback | None,
    start_percent: int,
    end_percent: int,
    label: str,
) -> StepProgressCallback | None:
    if not progress_callback:
        return None

    def report(completed: int, total: int) -> None:
        if total <= 0:
            percent = end_percent
        else:
            ratio = min(max(completed / total, 0.0), 1.0)
            percent = start_percent + round((end_percent - start_percent) * ratio)
        progress_callback(percent, f"{label}: {completed}/{total}")

    return report


def network_snapshot() -> Dict[str, str]:
    if is_windows():
        ipconfig_out, _, _ = run_cmd(["ipconfig"])
        arp_out, _, _ = run_cmd(["arp", "-a"])
        return {
            "platform": platform.platform(),
            "ipconfig": ipconfig_out,
            "arp_table": arp_out,
        }

    ip_addr_out, _, _ = run_cmd(["ip", "-4", "addr"])
    ip_neigh_out, _, _ = run_cmd(["ip", "neigh"])
    return {
        "platform": platform.platform(),
        "ip_addr": ip_addr_out,
        "ip_neigh": ip_neigh_out,
    }


def build_host_views(
    ips: Iterable[str],
    arp_hosts: Dict[str, str],
    icmp_hosts: Set[str],
    tcp_hosts: Dict[str, List[int]],
    nmap_hosts: Set[str],
    nmap_ports: Dict[str, List[int]],
) -> List[HostView]:
    views: List[HostView] = []
    for ip in sorted(set(ips)):
        views.append(
            HostView(
                ip=ip,
                mac=arp_hosts.get(ip, ""),
                icmp=ip in icmp_hosts,
                arp=ip in arp_hosts,
                tcp_open=tcp_hosts.get(ip, []),
                nmap_host=ip in nmap_hosts,
                nmap_open=nmap_ports.get(ip, []),
            )
        )
    return views


async def run_scan(
    cidr: str,
    ports: List[int],
    out_dir: str,
    skip_nmap: bool = False,
    debug: bool = False,
    local_ip: str | None = None,
    progress_callback: ProgressCallback | None = None,
) -> str:
    start = time.perf_counter()
    last_progress = 0
    warnings: List[str] = []
    all_hosts = hosts_from_cidr(cidr)
    debug_log(debug, f"OS={current_os()} CIDR={cidr} hosts={len(all_hosts)} ports={ports}")

    def progress(percent: int, message: str) -> None:
        nonlocal last_progress
        if not progress_callback:
            return
        last_progress = max(last_progress, max(0, min(100, percent)))
        progress_callback(last_progress, message)

    progress(1, "A preparar lista de hosts")
    icmp_task = asyncio.create_task(
        icmp_scan(all_hosts, progress_callback=build_step_progress(progress, 5, 35, "ICMP"))
    )
    progress(5, "ICMP e ARP iniciados")
    debug_log(debug, "ICMP scan iniciado")

    arp_start = time.perf_counter()
    try:
        arp_hosts = arp_scan(cidr, progress_callback=build_step_progress(progress, 5, 40, "ARP"))
    except Exception as exc:
        warnings.append(f"ARP scan indisponivel: {exc}")
        arp_hosts = {}
    arp_time = time.perf_counter() - arp_start
    progress(40, f"ARP concluido: {len(arp_hosts)} hosts")
    debug_log(debug, f"ARP concluido em {arp_time:.3f}s hosts={len(arp_hosts)}")

    icmp_start = time.perf_counter()
    icmp_hosts = await icmp_task
    icmp_time = time.perf_counter() - icmp_start
    progress(45, f"ICMP concluido: {len(icmp_hosts)} hosts")
    debug_log(debug, f"ICMP concluido em {icmp_time:.3f}s hosts={len(icmp_hosts)}")

    if is_windows():
        # No Windows, ARP cache pode estar incompleta. Scannear toda a sub-rede melhora cobertura.
        tcp_targets = all_hosts
    else:
        tcp_targets = sorted(set(icmp_hosts) | set(arp_hosts.keys()))
        if not tcp_targets:
            tcp_targets = all_hosts
    debug_log(debug, f"TCP targets={len(tcp_targets)}")

    tcp_start = time.perf_counter()
    progress(45, f"TCP iniciado: {len(tcp_targets)} hosts x {len(ports)} portas")
    tcp_hosts = await tcp_scan(
        tcp_targets,
        ports,
        progress_callback=build_step_progress(progress, 45, 75, "TCP"),
    )
    tcp_time = time.perf_counter() - tcp_start
    hosts_with_open_tcp = sum(1 for open_list in tcp_hosts.values() if open_list)
    progress(75, f"TCP concluido: {hosts_with_open_tcp} hosts com portas abertas")
    debug_log(debug, f"TCP concluido em {tcp_time:.3f}s hosts_com_portas={hosts_with_open_tcp}")

    nmap_hosts: Set[str] = set()
    nmap_ports: Dict[str, List[int]] = {}
    nmap_ping_time = 0.0
    nmap_tcp_time = 0.0

    if skip_nmap:
        warnings.append("Comparacao com nmap desativada por --skip-nmap.")
        progress(90, "Comparacao com nmap ignorada")
        debug_log(debug, "Nmap ignorado (--skip-nmap)")
    elif not nmap_available():
        warnings.append("Comando nao encontrado: nmap. Instala nmap ou usa --skip-nmap.")
        progress(90, "Nmap nao encontrado")
        debug_log(debug, "Nmap nao encontrado no PATH")
    else:
        progress(78, "Nmap -sn iniciado")
        nmap_ping_start = time.perf_counter()
        nmap_hosts, nmap_warn1 = nmap_discovery(cidr)
        if nmap_warn1:
            warnings.append(nmap_warn1)
        nmap_ping_time = time.perf_counter() - nmap_ping_start
        progress(84, f"Nmap -sn concluido: {len(nmap_hosts)} hosts")
        debug_log(debug, f"Nmap -sn concluido em {nmap_ping_time:.3f}s hosts={len(nmap_hosts)}")

        progress(86, "Nmap -sT iniciado")
        nmap_tcp_start = time.perf_counter()
        nmap_ports, nmap_warn2 = nmap_tcp(cidr, ports)
        if nmap_warn2:
            warnings.append(nmap_warn2)
        nmap_tcp_time = time.perf_counter() - nmap_tcp_start
        progress(90, f"Nmap -sT concluido: {len(nmap_ports)} hosts")
        debug_log(debug, f"Nmap -sT concluido em {nmap_tcp_time:.3f}s hosts={len(nmap_ports)}")

    union_ips = sorted(set(icmp_hosts) | set(arp_hosts.keys()) | nmap_hosts | set(nmap_ports.keys()))
    views = build_host_views(union_ips, arp_hosts, icmp_hosts, tcp_hosts, nmap_hosts, nmap_ports)
    progress(93, f"A consolidar resultados: {len(union_ips)} hosts")
    debug_log(debug, f"Hosts na uniao final={len(union_ips)}")
    for warning in warnings:
        debug_log(debug, f"Warning: {warning}")

    os.makedirs(out_dir, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output_file = os.path.join(out_dir, f"scan_{timestamp}.json")
    progress(96, "A recolher snapshot de rede e gravar JSON")

    payload = {
        "scan": {
            "cidr": cidr,
            "local_ip": local_ip or "",
            "ports": ports,
            "os": current_os(),
            "nmap_enabled": (not skip_nmap) and nmap_available(),
            "utc_timestamp": timestamp,
            "total_seconds": round(time.perf_counter() - start, 3),
            "timings_seconds": {
                "icmp": round(icmp_time, 3),
                "arp": round(arp_time, 3),
                "tcp_connect": round(tcp_time, 3),
                "nmap_sn": round(nmap_ping_time, 3),
                "nmap_st": round(nmap_tcp_time, 3),
            },
        },
        "summary": {
            "icmp_hosts": len(icmp_hosts),
            "arp_hosts": len(arp_hosts),
            "nmap_hosts": len(nmap_hosts),
            "hosts_in_union": len(union_ips),
        },
        "warnings": warnings,
        "network_snapshot": network_snapshot(),
        "hosts": [asdict(view) for view in views],
    }

    with open(output_file, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)

    progress(100, f"Scan concluido: {os.path.basename(output_file)}")
    debug_log(debug, f"Resultado escrito em {output_file}")
    return output_file


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scanner ICMP/ARP/TCP com comparacao nmap")
    parser.add_argument("--config", help="Ficheiro YAML com configuracao para execucao agendada")
    parser.add_argument("--cidr", required=False, help="Sub-rede alvo (ex.: 192.168.1.0/24)")
    parser.add_argument("--ports", default="22,80,443", help="Lista CSV de portas")
    parser.add_argument("--out-dir", default="results/raw", help="Diretorio de output")
    parser.add_argument("--skip-nmap", action="store_true", help="Nao executar comparacao com nmap")
    parser.add_argument("--debug", action="store_true", help="Mostrar logs detalhados no terminal")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    config: Dict[str, object] = load_scan_config(args.config) if args.config else {}

    cidr_value = args.cidr if args.cidr is not None else config.get("cidr")
    ports_value = args.ports if args.ports != "22,80,443" or "ports" not in config else config["ports"]
    out_dir_value = args.out_dir if args.out_dir != "results/raw" or "out_dir" not in config else str(config["out_dir"])
    skip_nmap = bool(args.skip_nmap or config.get("skip_nmap", False))
    debug = bool(args.debug or config.get("debug", False))

    ports = parse_ports_value(ports_value)  # type: ignore[arg-type]
    local_ip = ""
    if is_auto_cidr_value(cidr_value):
        cidr, local_ip = auto_detect_cidr(debug=debug)
        print(f"[INFO] IP local detetado: {local_ip}")
        print(f"[INFO] Sub-rede detetada: {cidr}")
    else:
        cidr = str(cidr_value).strip()
        try:
            local_ip = detect_local_ip()
            print(f"[INFO] IP local detetado: {local_ip}")
            if not cidr_contains_ip(cidr, local_ip):
                print(f"[WARN] IP local {local_ip} nao pertence a sub-rede configurada {cidr}.")
                print("[WARN] Se o scan nao encontrar hosts, usa cidr: auto no ficheiro de configuracao.")
        except Exception as exc:
            print(f"[WARN] Nao foi possivel detetar o IP local: {exc}")

    out_dir = resolve_project_path(str(out_dir_value))
    output_file = asyncio.run(
        run_scan(cidr, ports, out_dir, skip_nmap=skip_nmap, debug=debug, local_ip=local_ip)
    )
    print(f"Resultado guardado em: {output_file}")


if __name__ == "__main__":
    main()
