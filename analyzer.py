#!/usr/bin/env python3
"""Real-Time Network Traffic Analyzer & Mini-NIDS Dashboard.

Uses Scapy for packet capture/replay/export and Rich for the live terminal UI.

Modes:
  Live capture (requires root on Linux/macOS):
    sudo python3 analyzer.py
    sudo python3 analyzer.py --iface eth0 --ip 192.168.1.10 --filter "tcp or udp"

  PCAP replay (no root required):
    python3 analyzer.py --pcap capture.pcap --speed 2.0

  Demo mode with synthetic Scapy packets (no root required):
    python3 analyzer.py --demo
"""

import argparse
from collections import Counter, OrderedDict, deque
import csv
from datetime import datetime
import ipaddress
import logging
import os
import random
import re
import select
import sys
import threading
import time

if sys.platform != "win32":
    import termios
    import tty

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from rich import box
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from scapy.all import ICMP, IP, TCP, UDP, AsyncSniffer, rdpcap, wrpcap

COMMON_SERVICES = {
    20: "FTP-Data",
    21: "FTP (File Transfer)",
    22: "SSH (Remote Access)",
    23: "Telnet",
    25: "SMTP (Mail)",
    53: "DNS (Domain Lookup)",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP (Web)",
    110: "POP3 (Mail)",
    123: "NTP (Time Sync)",
    143: "IMAP (Mail)",
    443: "HTTPS (Web)",
    445: "SMB (File Share)",
    587: "SMTP (TLS)",
    993: "IMAPS (Mail)",
    1900: "SSDP (UPnP)",
    3306: "MySQL",
    3389: "RDP (Remote Desktop)",
    5353: "mDNS (Local Discovery)",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
}

CLEARTEXT_PORTS = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP",
}

TCP_SYN_FLAG = 0x02
CSV_FIELDNAMES = [
    "Date",
    "Time",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Service",
    "Flags",
    "Size (Bytes)",
]


def check_privileges() -> None:
    """Ensure root privileges before starting raw packet capture on Unix."""
    if sys.platform != "win32" and os.geteuid() != 0:
        print("[!] Privilege Check Failed: Raw packet sniffing requires root permissions.")
        print("    Run live capture with: sudo python3 analyzer.py")
        print("    Or run without root using: python3 analyzer.py --demo")
        print("                               python3 analyzer.py --pcap <file.pcap>")
        sys.exit(1)


def validate_ip(value: str) -> str:
    """Validate an optional IPv4/IPv6 target address string."""
    cleaned = value.strip()
    if not cleaned:
        return ""
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{cleaned}'") from exc


def sanitize_filename(name: str) -> str:
    """Sanitize a user-provided filename into a safe single-segment base name."""
    name = name.strip()
    if not name:
        return f"traffic_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

    # Keep only the base name to prevent path traversal segments.
    name = os.path.basename(name)
    name = re.sub(r'[\\/*?:"<>|]', "_", name)
    name = name.strip(" .")

    if name.lower().endswith(".csv") or name.lower().endswith(".pcap"):
        name = name.rsplit(".", 1)[0].strip(" .")

    return name or f"traffic_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}"


def resolve_service(sport: int | None, dport: int | None) -> str:
    """Translate source/destination port numbers into a readable service label."""
    if dport in COMMON_SERVICES:
        return COMMON_SERVICES[dport]
    if sport in COMMON_SERVICES:
        return COMMON_SERVICES[sport]
    if dport is not None:
        return f"Port {dport}"
    return "Unknown"


def format_bytes(num_bytes: float) -> str:
    """Format a byte count using B, KB, MB, or GB units."""
    if num_bytes < 1024:
        return f"{int(num_bytes)} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    if num_bytes < 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB"
    return f"{num_bytes / (1024 * 1024 * 1024):.2f} GB"


def make_bar(value: float, maximum: float, width: int = 12) -> str:
    """Build a compact Unicode progress bar."""
    if maximum <= 0:
        return "░" * width
    ratio = max(0.0, min(1.0, value / maximum))
    filled = int(round(ratio * width))
    return "█" * filled + "░" * (width - filled)


class TrafficAnalyzer:
    """Thread-safe packet processing, analytics, alerting, and Rich UI builder."""

    def __init__(
        self,
        target_ip: str = "",
        max_packets: int = 10000,
        buffer_size: int = 150,
        mode_label: str = "LIVE CAPTURE",
        bpf_filter: str = "",
        interface: str = "",
    ) -> None:
        self.target_ip = target_ip
        self.max_packets = max_packets
        self.mode_label = mode_label
        self.bpf_filter = bpf_filter
        self.interface = interface

        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.paused = False

        self.packet_buffer: deque[tuple[str, ...]] = deque(maxlen=buffer_size)
        self.all_captured_packets: deque[dict[str, object]] = deque(maxlen=max_packets)
        self.all_raw_packets: deque[object] = deque(maxlen=max_packets)

        self.total_packets = 0
        self.total_bytes = 0
        self.dropped_for_cap = 0

        self.ip_packets: Counter[str] = Counter()
        self.ip_bytes: Counter[str] = Counter()
        self.protocol_counts: Counter[str] = Counter()
        self.unique_hosts: set[str] = set()

        self._packets_last_sec = 0
        self._bytes_last_sec = 0
        self.current_packet_rate = 0
        self.current_byte_rate = 0

        # OrderedDict keyed by alert signature so repeated events update timestamp
        # instead of flooding the watchlist.
        self.flagged_traffic: OrderedDict[str, str] = OrderedDict()
        self.total_alerts = 0

        self.status_message = "Listening for packets..."
        self.start_time = time.monotonic()

    def reset_stats(self) -> None:
        """Clear captured buffers and counters."""
        with self.lock:
            self.packet_buffer.clear()
            self.all_captured_packets.clear()
            self.all_raw_packets.clear()
            self.total_packets = 0
            self.total_bytes = 0
            self.dropped_for_cap = 0
            self.ip_packets.clear()
            self.ip_bytes.clear()
            self.protocol_counts.clear()
            self.unique_hosts.clear()
            self._packets_last_sec = 0
            self._bytes_last_sec = 0
            self.current_packet_rate = 0
            self.current_byte_rate = 0
            self.flagged_traffic.clear()
            self.total_alerts = 0
            self.start_time = time.monotonic()
            self.status_message = "Counters reset."

    def set_status(self, message: str) -> None:
        with self.lock:
            self.status_message = message

    def toggle_pause(self) -> None:
        with self.lock:
            self.paused = not self.paused
            self.status_message = "Capture paused." if self.paused else "Capture resumed."

    def _record_alert(self, key: str, message: str) -> None:
        if key not in self.flagged_traffic:
            self.total_alerts += 1
        self.flagged_traffic[key] = message
        self.flagged_traffic.move_to_end(key)
        while len(self.flagged_traffic) > 20:
            self.flagged_traffic.popitem(last=False)

    def process_packet(self, packet) -> None:
        """Process a single Scapy packet into counters, alerts, and export logs."""
        if self.paused or not packet.haslayer(IP):
            return

        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        if self.target_ip and self.target_ip not in (src_ip, dst_ip):
            return

        pkt_len = len(packet)
        now = datetime.now()
        date_str = now.strftime("%Y-%m-%d")
        timestamp = now.strftime("%H:%M:%S")

        protocol = "Other"
        service = "-"
        sport: int | None = None
        dport: int | None = None
        flags_str = "-"
        tcp_flags_int: int | None = None

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            protocol = "TCP"
            sport = int(tcp.sport)
            dport = int(tcp.dport)
            tcp_flags_int = int(tcp.flags)
            flags_str = str(tcp.flags)
            service = resolve_service(sport, dport)
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            protocol = "UDP"
            sport = int(udp.sport)
            dport = int(udp.dport)
            service = resolve_service(sport, dport)
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            service = "Ping / Control"

        size_str = format_bytes(pkt_len)

        with self.lock:
            self.total_packets += 1
            self.total_bytes += pkt_len
            self._packets_last_sec += 1
            self._bytes_last_sec += pkt_len

            self.ip_packets[src_ip] += 1
            self.ip_bytes[src_ip] += pkt_len
            self.protocol_counts[protocol] += 1
            self.unique_hosts.add(src_ip)
            self.unique_hosts.add(dst_ip)

            # Mini-NIDS detection rules (avoiding ephemeral return-traffic noise)
            if protocol == "TCP" and tcp_flags_int == TCP_SYN_FLAG and dport is not None:
                if dport in CLEARTEXT_PORTS:
                    proto_name = CLEARTEXT_PORTS[dport]
                    self._record_alert(
                        f"cleartext:{proto_name}:{src_ip}:{dst_ip}",
                        f"[{timestamp}] Cleartext {proto_name}: {src_ip} -> {dst_ip}:{dport}",
                    )
                elif dport > 1024 and dport not in COMMON_SERVICES and sport not in COMMON_SERVICES:
                    self._record_alert(
                        f"highport-tcp:{src_ip}:{dst_ip}:{dport}",
                        f"[{timestamp}] Unusual TCP Port: {src_ip} -> {dst_ip}:{dport}",
                    )
                else:
                    self._record_alert(
                        f"syn:{src_ip}:{dst_ip}:{dport}",
                        f"[{timestamp}] SYN Probe: {src_ip} -> {dst_ip}:{dport}",
                    )
            elif protocol == "TCP" and dport in CLEARTEXT_PORTS:
                proto_name = CLEARTEXT_PORTS[dport]
                self._record_alert(
                    f"cleartext:{proto_name}:{src_ip}:{dst_ip}",
                    f"[{timestamp}] Cleartext {proto_name}: {src_ip} -> {dst_ip}:{dport}",
                )
            elif (
                protocol == "UDP"
                and dport is not None
                and 1024 < dport < 49152
                and dport not in COMMON_SERVICES
                and sport not in COMMON_SERVICES
            ):
                self._record_alert(
                    f"highport-udp:{src_ip}:{dst_ip}:{dport}",
                    f"[{timestamp}] Unusual UDP Port: {src_ip} -> {dst_ip}:{dport}",
                )

            self.packet_buffer.append(
                (date_str, timestamp, src_ip, dst_ip, protocol, service, flags_str, size_str)
            )

            if len(self.all_captured_packets) >= self.max_packets:
                self.dropped_for_cap += 1

            self.all_captured_packets.append(
                {
                    "Date": date_str,
                    "Time": timestamp,
                    "Source IP": src_ip,
                    "Destination IP": dst_ip,
                    "Protocol": protocol,
                    "Source Port": sport if sport is not None else "",
                    "Destination Port": dport if dport is not None else "",
                    "Service": service,
                    "Flags": flags_str,
                    "Size (Bytes)": pkt_len,
                }
            )
            self.all_raw_packets.append(packet)

    def rate_worker(self) -> None:
        """Update packets/sec and bytes/sec every second until stop_event is set."""
        while not self.stop_event.wait(1.0):
            with self.lock:
                self.current_packet_rate = self._packets_last_sec
                self.current_byte_rate = self._bytes_last_sec
                self._packets_last_sec = 0
                self._bytes_last_sec = 0

    def save_session_data(self, base_filename: str) -> tuple[bool, str]:
        """Export captured packet logs to CSV and raw packets to PCAP."""
        with self.lock:
            if not self.all_captured_packets:
                return False, "No packets captured in this session."
            rows = list(self.all_captured_packets)
            raw_packets = list(self.all_raw_packets)

        try:
            csv_file = f"{base_filename}.csv"
            pcap_file = f"{base_filename}.pcap"

            with open(csv_file, mode="w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=CSV_FIELDNAMES)
                writer.writeheader()
                writer.writerows(rows)

            wrpcap(pcap_file, raw_packets)
            return (
                True,
                f"Saved {len(rows)} packets to '{csv_file}' and '{pcap_file}'",
            )
        except Exception as exc:
            return False, str(exc)

    def build_layout(self, console: Console) -> Layout:
        """Render the complete Rich dashboard layout from current telemetry state."""
        layout = Layout()
        term_height = max(20, console.height)
        usable_height = term_height - 3
        top_height = int(usable_height * (5 / 9))
        bottom_height = usable_height - top_height

        top_max_rows = max(5, top_height - 4)
        bottom_max_rows = max(3, bottom_height - 4)

        layout.split_column(
            Layout(name="top", ratio=5),
            Layout(name="bottom", ratio=4),
            Layout(name="footer", size=3),
        )
        layout["bottom"].split_row(
            Layout(name="top_talkers", ratio=1),
            Layout(name="telemetry", ratio=1),
        )

        with self.lock:
            uptime = int(max(0.0, time.monotonic() - self.start_time))
            uptime_str = f"{uptime // 60:02d}:{uptime % 60:02d}"
            total_data_str = format_bytes(self.total_bytes)

            # 1. Top Panel: Live Packet Stream
            top_table = Table(
                expand=True,
                show_edge=False,
                box=box.SIMPLE_HEAD,
                header_style="bold bright_green",
            )
            top_table.add_column("Date", style="dim green", width=10, no_wrap=True)
            top_table.add_column("Time", style="dim green", width=8, no_wrap=True)
            top_table.add_column("Source IP", style="green", no_wrap=True)
            top_table.add_column("Destination IP", style="green", no_wrap=True)
            top_table.add_column("Proto", style="bold green", width=6, no_wrap=True)
            top_table.add_column("Service / Application", style="bright_green")
            top_table.add_column("Flags", style="yellow", width=5, justify="center", no_wrap=True)
            top_table.add_column("Size", style="dim green", justify="right", width=9, no_wrap=True)

            visible_packets = list(self.packet_buffer)[-top_max_rows:]
            for pkt in visible_packets:
                proto_style = {
                    "TCP": "bold cyan",
                    "UDP": "bold green",
                    "ICMP": "bold yellow",
                }.get(pkt[4], "bold magenta")
                top_table.add_row(
                    pkt[0],
                    pkt[1],
                    pkt[2],
                    pkt[3],
                    Text(pkt[4], style=proto_style),
                    pkt[5],
                    pkt[6],
                    pkt[7],
                )

            filter_bits = []
            if self.interface:
                filter_bits.append(f"Iface: {self.interface}")
            if self.target_ip:
                filter_bits.append(f"Target: {self.target_ip}")
            if self.bpf_filter:
                filter_bits.append(f"BPF: {self.bpf_filter}")
            filter_suffix = f" | {' | '.join(filter_bits)}" if filter_bits else ""

            layout["top"].update(
                Panel(
                    top_table,
                    title=(
                        f"[bold bright_green]Live Packet Stream[/bold bright_green] | "
                        f"Packets: {self.total_packets} | Data: {total_data_str} | "
                        f"Uptime: {uptime_str}{filter_suffix}"
                    ),
                    border_style="green",
                )
            )

            # 2. Bottom Left Panel: Top Active IPs
            talkers_table = Table(
                expand=True,
                show_edge=False,
                pad_edge=False,
                padding=(0, 1),
                box=box.SIMPLE_HEAD,
                header_style="bold bright_green",
            )
            talkers_table.add_column("Source IP", style="bright_green", min_width=15, no_wrap=True)
            talkers_table.add_column("Pkts", style="green", justify="right", width=5, no_wrap=True)
            talkers_table.add_column("Data", style="dim green", justify="right", width=8, no_wrap=True)
            talkers_table.add_column("Share", style="green", justify="right", width=6, no_wrap=True)
            talkers_table.add_column("Volume", style="bright_green", width=10, no_wrap=True)

            max_bytes = max(self.ip_bytes.values()) if self.ip_bytes else 1
            for ip, b_count in self.ip_bytes.most_common(bottom_max_rows):
                p_count = self.ip_packets[ip]
                share_pct = (b_count / self.total_bytes * 100) if self.total_bytes else 0.0
                bar = make_bar(b_count, max_bytes, width=10)
                talkers_table.add_row(
                    ip,
                    str(p_count),
                    format_bytes(b_count),
                    f"{share_pct:4.1f}%",
                    bar,
                )

            layout["top_talkers"].update(
                Panel(
                    talkers_table,
                    title=(
                        f"[bold bright_green]Top Active IP Addresses[/bold bright_green] "
                        f"({len(self.unique_hosts)} unique hosts)"
                    ),
                    border_style="green",
                )
            )

            # 3. Bottom Right Panel: Protocol Statistics, Telemetry & NIDS Watchlist
            avg_pkt_size = (self.total_bytes // self.total_packets) if self.total_packets else 0
            badge = (
                "[bold black on yellow] PAUSED [/bold black on yellow]"
                if self.paused
                else f"[bold black on green] {self.mode_label} [/bold black on green]"
            )

            lines = [
                f"{badge}  [bold green]Rate:[/bold green] {self.current_packet_rate} pkt/s ({format_bytes(self.current_byte_rate)}/s)",
                f"[bold green]Avg:[/bold green] {avg_pkt_size} B  [bold green]Alerts:[/bold green] {self.total_alerts}  [dim green]{self.status_message}[/dim green]",
                "[bold green]Protocol Mix:[/bold green]",
            ]

            protos_to_show = [("TCP", "cyan"), ("UDP", "green"), ("ICMP", "yellow")]
            if self.protocol_counts["Other"] > 0:
                protos_to_show.append(("Other", "magenta"))
            for proto, color in protos_to_show:
                count = self.protocol_counts[proto]
                pct = (count / self.total_packets * 100) if self.total_packets else 0.0
                bar = make_bar(count, self.total_packets or 1, width=10)
                lines.append(
                    f"  [{color}]{proto:<5}[/{color}] [{color}]{bar}[/{color}] "
                    f"{pct:5.1f}% ({count})"
                )

            lines.append("[bold green]NIDS Watchlist:[/bold green]")
            alert_budget = max(1, bottom_height - len(lines) - 2)
            if self.flagged_traffic:
                for alert in list(self.flagged_traffic.values())[-alert_budget:]:
                    lines.append(f"  [yellow]•[/yellow] [dim green]{alert}[/dim green]")
            else:
                lines.append("  [dim green]No anomalies flagged...[/dim green]")

            if self.dropped_for_cap:
                lines.append(
                    f"[dim yellow]Export cap active ({self.max_packets} rows).[/dim yellow]"
                )

            layout["telemetry"].update(
                Panel(
                    "\n".join(lines),
                    title="[bold bright_green]Protocol Stats & Threat Watchlist[/bold bright_green]",
                    border_style="green",
                )
            )

            # 4. Footer Panel
            footer_grid = Table.grid(expand=True)
            footer_grid.add_column(justify="left")
            footer_grid.add_column(justify="right")
            footer_grid.add_row(
                "[bold green]Keys:[/bold green] "
                "[bold bright_green]'p'[/bold bright_green] pause/resume  "
                "[bold bright_green]'r'[/bold bright_green] reset  "
                "[bold bright_green]'q'[/bold bright_green] stop & exit",
                "[dim green]Real-Time Network Traffic Analyzer • Scapy + Rich[/dim green]",
            )
            layout["footer"].update(Panel(footer_grid, border_style="green"))

        return layout


def run_demo_generator(analyzer: TrafficAnalyzer, rate_hz: float = 8.0) -> None:
    """Emit realistic synthetic Scapy packets for rootless testing/demos."""
    internal_hosts = ["192.168.1.10", "192.168.1.15", "192.168.1.24", "192.168.1.42"]
    external_servers = [
        ("93.184.216.34", 443, "TCP"),
        ("142.250.190.78", 443, "TCP"),
        ("1.1.1.1", 53, "UDP"),
        ("8.8.8.8", 53, "UDP"),
        ("104.21.44.12", 80, "TCP"),
        ("172.67.188.9", 22, "TCP"),
        ("129.6.15.28", 123, "UDP"),
    ]
    scanner_host = "10.0.0.99"

    interval = 1.0 / max(0.5, rate_hz)
    rng = random.Random()

    while not analyzer.stop_event.is_set():
        roll = rng.random()
        src_internal = rng.choice(internal_hosts)

        if roll < 0.08:
            # Simulated SYN reconnaissance probe
            target_port = rng.choice([22, 23, 80, 445, 3389, 8080, 4444])
            pkt = IP(src=scanner_host, dst=src_internal) / TCP(
                sport=rng.randint(40000, 65000),
                dport=target_port,
                flags="S",
            )
        elif roll < 0.14:
            # Simulated ICMP ping
            dst_ip = rng.choice(["8.8.8.8", "1.1.1.1", "192.168.1.1"])
            pkt = IP(src=src_internal, dst=dst_ip) / ICMP() / (b"x" * 32)
        elif roll < 0.18:
            # Simulated cleartext FTP / Telnet or unusual UDP port
            if rng.random() < 0.5:
                pkt = IP(src=src_internal, dst="198.51.100.20") / TCP(
                    sport=rng.randint(49152, 65535),
                    dport=rng.choice([21, 23]),
                    flags="PA",
                ) / (b"USER guest\r\n")
            else:
                pkt = IP(src=src_internal, dst="203.0.113.55") / UDP(
                    sport=rng.randint(49152, 65535),
                    dport=rng.choice([4444, 9001, 1337]),
                ) / (b"A" * rng.randint(60, 220))
        else:
            # Normal web, DNS, SSH, or NTP traffic (both directions)
            ext_ip, svc_port, proto = rng.choice(external_servers)
            ephemeral = rng.randint(49152, 65535)
            outbound = rng.random() < 0.55
            payload_size = rng.randint(48, 1280) if svc_port in (80, 443) else rng.randint(24, 140)
            payload = b"\x00" * payload_size

            if proto == "TCP":
                if outbound:
                    pkt = IP(src=src_internal, dst=ext_ip) / TCP(
                        sport=ephemeral, dport=svc_port, flags="PA"
                    ) / payload
                else:
                    pkt = IP(src=ext_ip, dst=src_internal) / TCP(
                        sport=svc_port, dport=ephemeral, flags="PA"
                    ) / payload
            else:
                if outbound:
                    pkt = IP(src=src_internal, dst=ext_ip) / UDP(
                        sport=ephemeral, dport=svc_port
                    ) / payload
                else:
                    pkt = IP(src=ext_ip, dst=src_internal) / UDP(
                        sport=svc_port, dport=ephemeral
                    ) / payload

        analyzer.process_packet(pkt)
        analyzer.stop_event.wait(interval * rng.uniform(0.4, 1.4))


def run_pcap_replay(analyzer: TrafficAnalyzer, pcap_path: str, speed: float = 1.0) -> None:
    """Replay packets from a PCAP/PCAPNG file into the analyzer."""
    try:
        packets = rdpcap(pcap_path)
    except Exception as exc:
        analyzer.set_status(f"PCAP read error: {exc}")
        return

    if not packets:
        analyzer.set_status("PCAP file contains no packets.")
        return

    analyzer.set_status(f"Replaying {len(packets)} packets from {os.path.basename(pcap_path)}")
    prev_ts: float | None = None

    for pkt in packets:
        if analyzer.stop_event.is_set():
            break
        cur_ts = float(getattr(pkt, "time", 0.0))
        if prev_ts is not None and speed > 0:
            delta = min(1.0, max(0.0, (cur_ts - prev_ts) / speed))
            if delta > 0:
                analyzer.stop_event.wait(delta)
        prev_ts = cur_ts
        analyzer.process_packet(pkt)

    if not analyzer.stop_event.is_set():
        analyzer.set_status(f"Replay complete ({len(packets)} packets). Press 'q' to exit.")


def check_keyboard_input() -> str | None:
    """Non-blocking single-key reader."""
    if sys.platform == "win32":
        import msvcrt

        if msvcrt.kbhit():
            return msvcrt.getch().decode("utf-8", errors="ignore").lower()
        return None

    if sys.stdin.isatty():
        ready, _, _ = select.select([sys.stdin], [], [], 0)
        if ready:
            return sys.stdin.read(1).lower()
    return None


def print_banner(console: Console) -> None:
    """Display startup banner."""
    console.print(
        r"""[bold green]
  _   _      _                      _      _                _
 | \ | | ___| |___      _____  _ __| | __ / \   _ __   __ _| |_   _ _______ _ __
 |  \| |/ _ \ __\ \ /\ / / _ \| '__| |/ // _ \ | '_ \ / _` | | | | |_  / _ \ '__|
 | |\  |  __/ |_ \ V  V / (_) | |  |   </ ___ \| | | | (_| | | |_| |/ /  __/ |
 |_| \_|\___|\__| \_/\_/ \___/|_|  |_|\_\/   \_\_| |_|\__,_|_|\__, /___\___|_|
                                                              |___/
[/bold green]"""
    )
    console.print(
        "[dim green]Real-Time Network Traffic Analyzer & Mini-NIDS Dashboard (Scapy + Rich)[/dim green]\n"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Real-Time Network Traffic Analyzer Dashboard (Python + Scapy + Rich)"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--demo",
        action="store_true",
        help="Run with simulated Scapy packets (no root required).",
    )
    mode.add_argument(
        "--pcap",
        metavar="FILE",
        help="Replay packets from a PCAP/PCAPNG file (no root required).",
    )
    parser.add_argument(
        "--speed",
        type=float,
        default=1.0,
        help="Playback speed multiplier for --pcap mode (default: 1.0).",
    )
    parser.add_argument(
        "--demo-rate",
        type=float,
        default=8.0,
        help="Approximate packets/sec for --demo mode (default: 8.0).",
    )
    parser.add_argument(
        "--iface",
        default="",
        help="Network interface to sniff on in live mode (e.g., eth0, wlan0).",
    )
    parser.add_argument(
        "--ip",
        default="",
        help="Monitor only packets matching this source or destination IP.",
    )
    parser.add_argument(
        "--filter",
        dest="bpf_filter",
        default="",
        help="BPF capture filter for live mode (e.g., 'tcp port 443').",
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=10000,
        help="Maximum captured packets retained in memory for export (default: 10000).",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Automatically stop after N seconds (0 = run until 'q').",
    )
    parser.add_argument(
        "--export",
        default="",
        help="Export CSV and PCAP automatically using this base filename on exit.",
    )
    parser.add_argument(
        "--no-prompt",
        action="store_true",
        help="Skip interactive IP and save prompts.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if not args.demo and not args.pcap:
        check_privileges()

    if args.pcap and not os.path.isfile(args.pcap):
        print(f"[!] PCAP file not found: {args.pcap}")
        sys.exit(1)

    if args.max_packets < 1:
        print("[!] --max-packets must be >= 1")
        sys.exit(1)

    console = Console()
    interactive = sys.stdin.isatty() and not args.no_prompt

    target_ip_raw = args.ip
    if interactive and not target_ip_raw:
        console.clear()
        print_banner(console)
        target_ip_raw = input(
            "Enter target IP to monitor (or press Enter for all traffic): "
        ).strip()

    try:
        target_ip = validate_ip(target_ip_raw)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    if args.demo:
        mode_label = "DEMO MODE"
        initial_status = "Generating synthetic Scapy packets..."
    elif args.pcap:
        mode_label = "PCAP REPLAY"
        initial_status = f"Loading {os.path.basename(args.pcap)}..."
    else:
        mode_label = "ACTIVE CAPTURE"
        initial_status = "Listening for live packets..."

    analyzer = TrafficAnalyzer(
        target_ip=target_ip,
        max_packets=args.max_packets,
        mode_label=mode_label,
        bpf_filter=args.bpf_filter,
        interface=args.iface,
    )
    analyzer.set_status(initial_status)

    rate_thread = threading.Thread(target=analyzer.rate_worker, daemon=True)
    rate_thread.start()

    sniffer: AsyncSniffer | None = None
    worker_thread: threading.Thread | None = None

    if args.demo:
        worker_thread = threading.Thread(
            target=run_demo_generator,
            args=(analyzer, args.demo_rate),
            daemon=True,
        )
        worker_thread.start()
    elif args.pcap:
        worker_thread = threading.Thread(
            target=run_pcap_replay,
            args=(analyzer, args.pcap, args.speed),
            daemon=True,
        )
        worker_thread.start()
    else:
        sniffer_kwargs = {
            "prn": analyzer.process_packet,
            "store": False,
        }
        if args.iface:
            sniffer_kwargs["iface"] = args.iface
        if args.bpf_filter:
            sniffer_kwargs["filter"] = args.bpf_filter
        sniffer = AsyncSniffer(**sniffer_kwargs)
        try:
            sniffer.start()
        except Exception as exc:
            analyzer.stop_event.set()
            print(f"[!] Failed to start packet capture: {exc}")
            sys.exit(1)

    old_settings = None
    if sys.platform != "win32" and sys.stdin.isatty():
        try:
            old_settings = termios.tcgetattr(sys.stdin)
            tty.setcbreak(sys.stdin.fileno())
        except Exception:
            old_settings = None

    deadline = (time.monotonic() + args.duration) if args.duration > 0 else None

    try:
        with Live(
            analyzer.build_layout(console),
            refresh_per_second=4,
            console=console,
            screen=console.is_terminal,
        ) as live:
            while True:
                time.sleep(0.1)
                if deadline is not None and time.monotonic() >= deadline:
                    break
                key = check_keyboard_input()
                if key == "q":
                    break
                if key == "p":
                    analyzer.toggle_pause()
                elif key == "r":
                    analyzer.reset_stats()
                live.update(analyzer.build_layout(console))
    except KeyboardInterrupt:
        pass
    finally:
        analyzer.stop_event.set()
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass
        if worker_thread is not None:
            worker_thread.join(timeout=1.5)
        rate_thread.join(timeout=1.5)

        if old_settings is not None and sys.platform != "win32":
            try:
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_settings)
            except Exception:
                pass

    console.print("\n[bold green]Capture stopped.[/bold green]")

    if args.export:
        clean_name = sanitize_filename(args.export)
        success, message = analyzer.save_session_data(clean_name)
        color = "green" if success else "red"
        prefix = "✓" if success else "!"
        console.print(f"[bold {color}][{prefix}] {message}[/bold {color}]")
    elif interactive:
        save_choice = (
            input("Do you want to save session log & PCAP capture? (y/n): ")
            .strip()
            .lower()
        )
        if save_choice in ("y", "yes"):
            raw_name = input("Enter file base name (e.g., session_capture): ")
            clean_name = sanitize_filename(raw_name)
            success, message = analyzer.save_session_data(clean_name)
            color = "green" if success else "red"
            prefix = "✓" if success else "!"
            console.print(f"\n[bold {color}][{prefix}] {message}[/bold {color}]")
        else:
            console.print("[dim green]Session ended without saving.[/dim green]")

    console.print("[bold green][✓] Session ended cleanly.[/bold green]")


if __name__ == "__main__":
    main()
