#!/usr/bin/env python3
"""Interface gráfica para executar o scanner e visualizar resultados."""

from __future__ import annotations

import asyncio
import json
import os
import queue
import threading
import tkinter as tk
import tkinter.ttk as ttk
from pathlib import Path
from tkinter import messagebox
from tkinter.scrolledtext import ScrolledText

try:
    import network_scanner
except ImportError:
    raise ImportError("O módulo network_scanner não foi encontrado. Execute este ficheiro a partir da pasta raiz do projeto ou do diretório src.")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_ROOT / "results" / "raw"
DEFAULT_CIDR = "192.168.1.0/24"
DEFAULT_PORTS = "22,80,443"


class NetworkScannerGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Network Scanner GUI")
        self.log_queue: queue.Queue[str] = queue.Queue()

        self._build_layout()
        self.refresh_result_list()
        self._poll_log_queue()

    def _build_layout(self) -> None:
        frame = ttk.Frame(self.root, padding=12)
        frame.grid(sticky="nsew")
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)

        input_frame = ttk.LabelFrame(frame, text="Configuração do Scan", padding=10)
        input_frame.grid(row=0, column=0, sticky="ew")
        input_frame.columnconfigure(1, weight=1)

        ttk.Label(input_frame, text="CIDR:").grid(row=0, column=0, sticky="w")
        self.cidr_var = tk.StringVar(value=DEFAULT_CIDR)
        ttk.Entry(input_frame, textvariable=self.cidr_var, width=25).grid(row=0, column=1, sticky="ew", pady=2)

        ttk.Label(input_frame, text="Portas TCP:").grid(row=1, column=0, sticky="w")
        self.ports_var = tk.StringVar(value=DEFAULT_PORTS)
        ttk.Entry(input_frame, textvariable=self.ports_var, width=25).grid(row=1, column=1, sticky="ew", pady=2)

        self.skip_nmap_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            input_frame,
            text="Ignorar comparação com nmap (recomendado se nmap não estiver instalado)",
            variable=self.skip_nmap_var,
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=6)

        button_frame = ttk.Frame(frame)
        button_frame.grid(row=1, column=0, sticky="ew", pady=(8, 0))
        button_frame.columnconfigure(1, weight=1)

        self.run_button = ttk.Button(button_frame, text="Executar Scan", command=self.start_scan)
        self.run_button.grid(row=0, column=0, sticky="w")

        self.refresh_button = ttk.Button(button_frame, text="Atualizar lista de resultados", command=self.refresh_result_list)
        self.refresh_button.grid(row=0, column=1, sticky="e")

        result_frame = ttk.LabelFrame(frame, text="Resultados Gravados", padding=10)
        result_frame.grid(row=2, column=0, sticky="nsew", pady=(10, 0))
        result_frame.columnconfigure(0, weight=1)
        result_frame.rowconfigure(1, weight=1)

        self.results_list = tk.Listbox(result_frame, height=8)
        self.results_list.grid(row=0, column=0, sticky="nsew")
        self.results_list.bind("<Double-Button-1>", lambda _: self.load_selected_result())

        result_buttons = ttk.Frame(result_frame)
        result_buttons.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        ttk.Button(result_buttons, text="Carregar selecionado", command=self.load_selected_result).grid(row=0, column=0, sticky="w")
        ttk.Button(result_buttons, text="Abrir pasta", command=self.open_results_folder).grid(row=0, column=1, sticky="e")

        self.details_text = ScrolledText(frame, height=18, wrap="word")
        self.details_text.grid(row=3, column=0, sticky="nsew", pady=(10, 0))
        self.details_text.configure(state="disabled")

        self.status_var = tk.StringVar(value="Pronto")
        ttk.Label(frame, textvariable=self.status_var, anchor="w").grid(row=4, column=0, sticky="ew", pady=(8, 0))

        frame.rowconfigure(3, weight=1)

    def _poll_log_queue(self) -> None:
        while not self.log_queue.empty():
            message = self.log_queue.get_nowait()
            self._append_text(message)
        self.root.after(150, self._poll_log_queue)

    def _append_text(self, message: str) -> None:
        self.details_text.configure(state="normal")
        self.details_text.insert("end", message + "\n")
        self.details_text.see("end")
        self.details_text.configure(state="disabled")

    def _log(self, message: str) -> None:
        self.log_queue.put(message)

    def start_scan(self) -> None:
        cidr = self.cidr_var.get().strip()
        ports_raw = self.ports_var.get().strip()
        if not cidr or not ports_raw:
            messagebox.showwarning("Dados incompletos", "Por favor, preencha o CIDR e as portas.")
            return

        try:
            ports = network_scanner.parse_ports(ports_raw)
        except ValueError as exc:
            messagebox.showerror("Portas inválidas", str(exc))
            return

        self.run_button.configure(state="disabled")
        self.status_var.set("A executar scan...")
        self._log(f"Iniciando scan: {cidr} portas={ports}")

        thread = threading.Thread(
            target=self._scan_thread,
            args=(cidr, ports, self.skip_nmap_var.get()),
            daemon=True,
        )
        thread.start()

    def _scan_thread(self, cidr: str, ports: list[int], skip_nmap: bool) -> None:
        try:
            RESULTS_DIR.mkdir(parents=True, exist_ok=True)
            output_path = asyncio.run(
                network_scanner.run_scan(
                    cidr=cidr,
                    ports=ports,
                    out_dir=str(RESULTS_DIR),
                    skip_nmap=skip_nmap,
                    debug=False,
                )
            )
            self._log(f"Scan concluído. Resultado guardado em: {output_path}")
            self.status_var.set("Scan concluído")
            self.refresh_result_list()
        except Exception as exc:
            self._log(f"Erro ao executar o scan: {exc}")
            self.status_var.set("Erro no scan")
        finally:
            self.run_button.configure(state="normal")

    def refresh_result_list(self) -> None:
        self.results_list.delete(0, "end")
        if not RESULTS_DIR.exists():
            return

        files = sorted(RESULTS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for file in files:
            self.results_list.insert("end", file.name)

        self.status_var.set(f"{len(files)} ficheiros de resultado encontrados")

    def load_selected_result(self) -> None:
        selection = self.results_list.curselection()
        if not selection:
            messagebox.showinfo("Seleção necessária", "Selecione um ficheiro de resultado para carregar.")
            return

        file_name = self.results_list.get(selection[0])
        file_path = RESULTS_DIR / file_name
        self._display_result_file(file_path)

    def open_results_folder(self) -> None:
        if not RESULTS_DIR.exists():
            RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        os.startfile(RESULTS_DIR)

    def _display_result_file(self, path: Path) -> None:
        try:
            with path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except Exception as exc:
            messagebox.showerror("Erro ao ler ficheiro", f"Não foi possível abrir {path.name}: {exc}")
            return

        summary = payload.get("summary", {})
        scan = payload.get("scan", {})
        warnings = payload.get("warnings", [])
        hosts = payload.get("hosts", [])

        self.details_text.configure(state="normal")
        self.details_text.delete("1.0", "end")
        self.details_text.insert("end", f"Ficheiro: {path.name}\n")
        self.details_text.insert("end", f"Rede: {scan.get('cidr', '')}\n")
        self.details_text.insert("end", f"IP local: {scan.get('local_ip', '')}\n")
        self.details_text.insert("end", f"Portas: {scan.get('ports', [])}\n")
        self.details_text.insert("end", f"Sistema: {scan.get('os', '')}\n")
        self.details_text.insert("end", f"Tempo total: {scan.get('total_seconds', 0)}s\n")
        self.details_text.insert("end", "\nResumo:\n")
        self.details_text.insert("end", f"  Hosts ICMP: {summary.get('icmp_hosts', 0)}\n")
        self.details_text.insert("end", f"  Hosts ARP: {summary.get('arp_hosts', 0)}\n")
        self.details_text.insert("end", f"  Hosts no union: {summary.get('hosts_in_union', 0)}\n")
        if warnings:
            self.details_text.insert("end", "\nAvisos:\n")
            for warning in warnings:
                self.details_text.insert("end", f"  - {warning}\n")

        self.details_text.insert("end", "\nHosts (até 50):\n")
        for host in hosts[:50]:
            ip = host.get("ip", "")
            mac = host.get("mac", "")
            icmp = host.get("icmp", False)
            arp = host.get("arp", False)
            tcp_open = host.get("tcp_open", [])
            self.details_text.insert(
                "end",
                f"  {ip} | MAC={mac or 'N/A'} | ICMP={icmp} | ARP={arp} | TCP={tcp_open}\n",
            )

        if len(hosts) > 50:
            self.details_text.insert("end", f"  ... mais {len(hosts) - 50} hosts\n")

        self.details_text.see("1.0")
        self.details_text.configure(state="disabled")
        self.status_var.set(f"Ficheiro carregado: {path.name}")


def main() -> None:
    root = tk.Tk()
    root.geometry("820x700")
    app = NetworkScannerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
