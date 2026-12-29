"""Core Network Traffic Analyzer & Mini-NIDS Engine.

UI-independent packet capture, PCAP replay, synthetic traffic generation,
per-host bidirectional telemetry, stateful NIDS alerting, filtering, and
CSV/PCAP export. Used by both the Rich terminal CLI (`analyzer.py`) and the
real-time web application (`web_app.py`).
"""

from collections import Counter, OrderedDict, deque
import csv
from datetime import datetime
import ipaddress
import logging
import os
import random
import re
import sys
import threading
import time
from typing import Any

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.all import ICMP, IP, TCP, UDP, AsyncSniffer, rdpcap, wrpcap

COMMON_SERVICES: dict[int, str] = {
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

CLEARTEXT_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP",
}

TCP_SYN_FLAG = 0x02
CSV_FIELDNAMES = [
    "ID",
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
    "Summary",
]


def check_privileges() -> None:
    """Ensure root privileges before starting raw packet capture on Unix."""
    if sys.platform != "win32" and os.geteuid() != 0:
        print("[!] Privilege Check Failed: Raw packet sniffing requires root permissions.")
        print("    Run live capture with: sudo python3 analyzer.py")
        print("    Or run without root using: python3 analyzer.py --demo")
        print("                               python3 analyzer.py --pcap <file.pcap>")
        sys.exit(1)


def is_privileged() -> bool:
    """Return True if the current process appears able to run live capture."""
    if sys.platform == "win32":
        return True
    return os.geteuid() == 0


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


def _classify_ip_scope(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.is_loopback:
            return "Loopback"
        if addr.is_private:
            return "Private LAN"
        if addr.is_multicast:
            return "Multicast"
        return "External"
    except ValueError:
        return "Unknown"


def _size_bucket(pkt_len: int) -> str:
    if pkt_len < 100:
        return "<100 B"
    if pkt_len < 500:
        return "100-499 B"
    if pkt_len < 1000:
        return "500-999 B"
    return "1000+ B"


class TrafficAnalyzer:
    """Thread-safe packet processing, analytics, alerting, and export engine."""

    def __init__(
        self,
        target_ip: str = "",
        max_packets: int = 10000,
        buffer_size: int = 300,
        mode_label: str = "LIVE CAPTURE",
        bpf_filter: str = "",
        interface: str = "",
    ) -> None:
        self.target_ip = target_ip
        self.max_packets = max(100, int(max_packets))
        self.buffer_size = buffer_size
        self.mode_label = mode_label
        self.bpf_filter = bpf_filter
        self.interface = interface

        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.paused = False

        # Runtime settings (editable from web Settings page)
        self.settings: dict[str, Any] = {
            "update_interval_ms": 500,
            "max_packets": self.max_packets,
            "demo_rate": 10.0,
            "enable_syn_probe": True,
            "enable_port_scan": True,
            "port_scan_threshold": 6,
            "enable_cleartext": True,
            "enable_high_port": True,
            "store_raw_packets": True,
        }

        self._packet_seq = 0
        self.packet_buffer: deque[dict[str, Any]] = deque(maxlen=buffer_size)
        self.all_captured_packets: deque[dict[str, Any]] = deque(maxlen=self.max_packets)
        self.all_raw_packets: deque[object] = deque(maxlen=self.max_packets)

        self.total_packets = 0
        self.total_bytes = 0
        self.dropped_for_cap = 0

        # Per-source counters (kept for CLI compatibility)
        self.ip_packets: Counter[str] = Counter()
        self.ip_bytes: Counter[str] = Counter()

        # Rich bidirectional host stats for web IP Address Monitor
        self.host_stats: dict[str, dict[str, Any]] = {}

        self.protocol_counts: Counter[str] = Counter()
        self.protocol_bytes: Counter[str] = Counter()
        self.service_counts: Counter[str] = Counter()
        self.service_bytes: Counter[str] = Counter()
        self.flag_counts: Counter[str] = Counter()
        self.size_buckets: Counter[str] = Counter()
        self.unique_hosts: set[str] = set()

        # Rate tracking & rolling 60-second history
        self._packets_last_sec = 0
        self._bytes_last_sec = 0
        self.current_packet_rate = 0
        self.current_byte_rate = 0
        self.peak_packet_rate = 0
        self.peak_byte_rate = 0
        self.history: deque[dict[str, Any]] = deque(maxlen=60)

        # Stateful port-scan tracking: src_ip -> deque[(timestamp, dport)]
        self._syn_windows: dict[str, deque[tuple[float, int]]] = {}

        # OrderedDict keyed by alert signature so repeated events update cleanly
        self.flagged_traffic: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.total_alerts = 0
        self._alert_seq = 0

        self.status_message = "Listening for packets..."
        self.start_time = time.monotonic()

    def _ensure_host(self, ip_str: str, timestamp: str) -> dict[str, Any]:
        host = self.host_stats.get(ip_str)
        if host is None:
            host = {
                "ip": ip_str,
                "scope": _classify_ip_scope(ip_str),
                "sent_packets": 0,
                "sent_bytes": 0,
                "recv_packets": 0,
                "recv_bytes": 0,
                "protocols": Counter(),
                "peers": set(),
                "alerts": 0,
                "first_seen": timestamp,
                "last_seen": timestamp,
            }
            self.host_stats[ip_str] = host
        else:
            host["last_seen"] = timestamp
        return host

    def reset_stats(self) -> None:
        """Clear captured buffers, telemetry, alerts, and rate history."""
        with self.lock:
            self._packet_seq = 0
            self.packet_buffer.clear()
            self.all_captured_packets.clear()
            self.all_raw_packets.clear()
            self.total_packets = 0
            self.total_bytes = 0
            self.dropped_for_cap = 0
            self.ip_packets.clear()
            self.ip_bytes.clear()
            self.host_stats.clear()
            self.protocol_counts.clear()
            self.protocol_bytes.clear()
            self.service_counts.clear()
            self.service_bytes.clear()
            self.flag_counts.clear()
            self.size_buckets.clear()
            self.unique_hosts.clear()
            self._packets_last_sec = 0
            self._bytes_last_sec = 0
            self.current_packet_rate = 0
            self.current_byte_rate = 0
            self.peak_packet_rate = 0
            self.peak_byte_rate = 0
            self.history.clear()
            self._syn_windows.clear()
            self.flagged_traffic.clear()
            self.total_alerts = 0
            self._alert_seq = 0
            self.start_time = time.monotonic()
            self.status_message = "Counters reset."

    def clear_alerts(self) -> None:
        """Clear recorded alerts while keeping packet telemetry."""
        with self.lock:
            self.flagged_traffic.clear()
            self.total_alerts = 0
            self._syn_windows.clear()
            for host in self.host_stats.values():
                host["alerts"] = 0
            self.status_message = "Security alerts cleared."

    def acknowledge_alert(self, alert_id: int) -> bool:
        """Mark a specific alert as acknowledged."""
        with self.lock:
            for item in self.flagged_traffic.values():
                if item["id"] == alert_id:
                    item["acknowledged"] = True
                    return True
            return False

    def set_status(self, message: str) -> None:
        with self.lock:
            self.status_message = message

    def set_paused(self, paused: bool) -> None:
        with self.lock:
            self.paused = bool(paused)
            self.status_message = "Capture paused." if self.paused else "Capture resumed."

    def toggle_pause(self) -> None:
        with self.lock:
            self.paused = not self.paused
            self.status_message = "Capture paused." if self.paused else "Capture resumed."

    def set_target_ip(self, ip_value: str) -> str:
        validated = validate_ip(ip_value)
        with self.lock:
            self.target_ip = validated
            self.status_message = (
                f"Target filter set to {validated}." if validated else "Target IP filter cleared."
            )
        return validated

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Validate and apply runtime settings updates."""
        with self.lock:
            if "update_interval_ms" in updates:
                val = int(updates["update_interval_ms"])
                self.settings["update_interval_ms"] = max(200, min(5000, val))

            if "demo_rate" in updates:
                val = float(updates["demo_rate"])
                self.settings["demo_rate"] = max(0.5, min(60.0, val))

            if "port_scan_threshold" in updates:
                val = int(updates["port_scan_threshold"])
                self.settings["port_scan_threshold"] = max(2, min(100, val))

            if "max_packets" in updates:
                val = max(100, min(100000, int(updates["max_packets"])))
                if val != self.max_packets:
                    self.max_packets = val
                    self.settings["max_packets"] = val
                    self.all_captured_packets = deque(self.all_captured_packets, maxlen=val)
                    self.all_raw_packets = deque(self.all_raw_packets, maxlen=val)

            for key in (
                "enable_syn_probe",
                "enable_port_scan",
                "enable_cleartext",
                "enable_high_port",
                "store_raw_packets",
            ):
                if key in updates:
                    self.settings[key] = bool(updates[key])

            if "target_ip" in updates:
                self.target_ip = validate_ip(str(updates["target_ip"]))

            self.status_message = "Settings updated."
            return dict(self.settings)

    def _record_alert(
        self,
        key: str,
        alert_type: str,
        severity: str,
        timestamp: str,
        src_ip: str,
        dst_ip: str,
        port: int | None,
        detail: str,
    ) -> None:
        existing = self.flagged_traffic.get(key)
        if existing is not None:
            existing["timestamp"] = timestamp
            existing["count"] += 1
            existing["detail"] = detail
            self.flagged_traffic.move_to_end(key)
            return

        self._alert_seq += 1
        self.total_alerts += 1
        self.flagged_traffic[key] = {
            "id": self._alert_seq,
            "key": key,
            "type": alert_type,
            "severity": severity,
            "timestamp": timestamp,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "port": port,
            "detail": detail,
            "count": 1,
            "acknowledged": False,
        }
        if src_ip in self.host_stats:
            self.host_stats[src_ip]["alerts"] += 1
        while len(self.flagged_traffic) > 200:
            self.flagged_traffic.popitem(last=False)

    def process_packet(self, packet) -> None:
        """Process a single Scapy packet into counters, alerts, and export logs."""
        with self.lock:
            if self.paused:
                return
            target_ip = self.target_ip

        if not packet.haslayer(IP):
            return

        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        if target_ip and target_ip not in (src_ip, dst_ip):
            return

        pkt_len = len(packet)
        now_wall = datetime.now()
        now_mono = time.monotonic()
        date_str = now_wall.strftime("%Y-%m-%d")
        timestamp = now_wall.strftime("%H:%M:%S")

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

        summary = packet.summary()

        with self.lock:
            if self.paused:
                return

            self._packet_seq += 1
            self.total_packets += 1
            self.total_bytes += pkt_len
            self._packets_last_sec += 1
            self._bytes_last_sec += pkt_len

            self.ip_packets[src_ip] += 1
            self.ip_bytes[src_ip] += pkt_len
            self.protocol_counts[protocol] += 1
            self.protocol_bytes[protocol] += pkt_len
            self.service_counts[service] += 1
            self.service_bytes[service] += pkt_len
            self.size_buckets[_size_bucket(pkt_len)] += 1
            if flags_str != "-":
                self.flag_counts[flags_str] += 1

            self.unique_hosts.add(src_ip)
            self.unique_hosts.add(dst_ip)

            src_host = self._ensure_host(src_ip, timestamp)
            src_host["sent_packets"] += 1
            src_host["sent_bytes"] += pkt_len
            src_host["protocols"][protocol] += 1
            src_host["peers"].add(dst_ip)

            dst_host = self._ensure_host(dst_ip, timestamp)
            dst_host["recv_packets"] += 1
            dst_host["recv_bytes"] += pkt_len
            dst_host["protocols"][protocol] += 1
            dst_host["peers"].add(src_ip)

            # Mini-NIDS detection rules
            if protocol == "TCP" and tcp_flags_int == TCP_SYN_FLAG and dport is not None:
                if self.settings["enable_port_scan"]:
                    window = self._syn_windows.setdefault(src_ip, deque())
                    window.append((now_mono, dport))
                    while window and now_mono - window[0][0] > 10.0:
                        window.popleft()
                    distinct_ports = {p for _, p in window}
                    threshold = int(self.settings["port_scan_threshold"])
                    if len(distinct_ports) >= threshold:
                        self._record_alert(
                            f"portscan:{src_ip}:{dst_ip}",
                            "Port Scan",
                            "high",
                            timestamp,
                            src_ip,
                            dst_ip,
                            dport,
                            f"{src_ip} probed {len(distinct_ports)} distinct ports in 10s (latest :{dport})",
                        )

                if dport in CLEARTEXT_PORTS and self.settings["enable_cleartext"]:
                    proto_name = CLEARTEXT_PORTS[dport]
                    self._record_alert(
                        f"cleartext:{proto_name}:{src_ip}:{dst_ip}",
                        "Cleartext",
                        "medium",
                        timestamp,
                        src_ip,
                        dst_ip,
                        dport,
                        f"Cleartext {proto_name}: {src_ip} -> {dst_ip}:{dport}",
                    )
                elif (
                    self.settings["enable_high_port"]
                    and dport > 1024
                    and dport not in COMMON_SERVICES
                    and sport not in COMMON_SERVICES
                ):
                    self._record_alert(
                        f"highport-tcp:{src_ip}:{dst_ip}:{dport}",
                        "High Port",
                        "low",
                        timestamp,
                        src_ip,
                        dst_ip,
                        dport,
                        f"Unusual TCP Port: {src_ip} -> {dst_ip}:{dport}",
                    )
                elif self.settings["enable_syn_probe"]:
                    self._record_alert(
                        f"syn:{src_ip}:{dst_ip}:{dport}",
                        "SYN Probe",
                        "medium",
                        timestamp,
                        src_ip,
                        dst_ip,
                        dport,
                        f"SYN Probe: {src_ip} -> {dst_ip}:{dport}",
                    )
            elif (
                protocol == "TCP"
                and dport in CLEARTEXT_PORTS
                and self.settings["enable_cleartext"]
            ):
                proto_name = CLEARTEXT_PORTS[dport]
                self._record_alert(
                    f"cleartext:{proto_name}:{src_ip}:{dst_ip}",
                    "Cleartext",
                    "medium",
                    timestamp,
                    src_ip,
                    dst_ip,
                    dport,
                    f"Cleartext {proto_name}: {src_ip} -> {dst_ip}:{dport}",
                )
            elif (
                protocol == "UDP"
                and self.settings["enable_high_port"]
                and dport is not None
                and 1024 < dport < 49152
                and dport not in COMMON_SERVICES
                and sport not in COMMON_SERVICES
            ):
                self._record_alert(
                    f"highport-udp:{src_ip}:{dst_ip}:{dport}",
                    "High Port",
                    "low",
                    timestamp,
                    src_ip,
                    dst_ip,
                    dport,
                    f"Unusual UDP Port: {src_ip} -> {dst_ip}:{dport}",
                )

            pkt_record: dict[str, Any] = {
                "id": self._packet_seq,
                "date": date_str,
                "time": timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "sport": sport,
                "dport": dport,
                "service": service,
                "flags": flags_str,
                "size": pkt_len,
                "summary": summary,
            }
            self.packet_buffer.append(pkt_record)

            if len(self.all_captured_packets) >= self.max_packets:
                self.dropped_for_cap += 1

            self.all_captured_packets.append(pkt_record)
            if self.settings["store_raw_packets"]:
                self.all_raw_packets.append(packet)

    def rate_worker(self) -> None:
        """Update packets/sec, bytes/sec, and rolling 60s history every second."""
        while not self.stop_event.wait(1.0):
            with self.lock:
                if self.paused:
                    continue
                self.current_packet_rate = self._packets_last_sec
                self.current_byte_rate = self._bytes_last_sec
                self._packets_last_sec = 0
                self._bytes_last_sec = 0
                self.peak_packet_rate = max(self.peak_packet_rate, self.current_packet_rate)
                self.peak_byte_rate = max(self.peak_byte_rate, self.current_byte_rate)
                self.history.append(
                    {
                        "time": datetime.now().strftime("%H:%M:%S"),
                        "pps": self.current_packet_rate,
                        "bps": self.current_byte_rate,
                    }
                )

    def _packet_to_csv_row(self, pkt: dict[str, Any]) -> dict[str, Any]:
        return {
            "ID": pkt["id"],
            "Date": pkt["date"],
            "Time": pkt["time"],
            "Source IP": pkt["src_ip"],
            "Destination IP": pkt["dst_ip"],
            "Protocol": pkt["protocol"],
            "Source Port": pkt["sport"] if pkt["sport"] is not None else "",
            "Destination Port": pkt["dport"] if pkt["dport"] is not None else "",
            "Service": pkt["service"],
            "Flags": pkt["flags"],
            "Size (Bytes)": pkt["size"],
            "Summary": pkt["summary"],
        }

    def export_csv_string(self) -> str:
        """Serialize captured packets as CSV text."""
        import io

        with self.lock:
            rows = list(self.all_captured_packets)
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        for row in rows:
            writer.writerow(self._packet_to_csv_row(row))
        return buf.getvalue()

    def save_session_data(self, base_filename: str) -> tuple[bool, str]:
        """Export captured packet logs to CSV and raw packets to PCAP on disk."""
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
                for row in rows:
                    writer.writerow(self._packet_to_csv_row(row))

            if raw_packets:
                wrpcap(pcap_file, raw_packets)
                return True, f"Saved {len(rows)} packets to '{csv_file}' and '{pcap_file}'"
            return True, f"Saved {len(rows)} packets to '{csv_file}' (raw PCAP storage disabled)"
        except Exception as exc:
            return False, str(exc)

    def save_pcap_bytes(self, temp_path: str) -> tuple[bool, str]:
        """Write raw packets to `temp_path` for HTTP download."""
        with self.lock:
            raw_packets = list(self.all_raw_packets)
        if not raw_packets:
            return False, "No raw packets available to export."
        try:
            wrpcap(temp_path, raw_packets)
            return True, temp_path
        except Exception as exc:
            return False, str(exc)

    def get_snapshot(
        self,
        packet_limit: int = 120,
        proto_filter: str = "",
        ip_filter: str = "",
        port_filter: str = "",
        search: str = "",
    ) -> dict[str, Any]:
        """Return a JSON-serializable state snapshot for the web application."""
        allowed_protos = {
            p.strip().upper() for p in proto_filter.split(",") if p.strip()
        }
        ip_q = ip_filter.strip()
        port_q = port_filter.strip()
        search_q = search.strip().lower()

        with self.lock:
            uptime = int(max(0.0, time.monotonic() - self.start_time))
            avg_size = (self.total_bytes // self.total_packets) if self.total_packets else 0

            # Packets (filtered newest first)
            raw_packets = list(reversed(self.all_captured_packets))
            filtered_packets: list[dict[str, Any]] = []
            for pkt in raw_packets:
                if allowed_protos and pkt["protocol"].upper() not in allowed_protos:
                    continue
                if ip_q and ip_q not in pkt["src_ip"] and ip_q not in pkt["dst_ip"]:
                    continue
                if port_q:
                    sport_s = "" if pkt["sport"] is None else str(pkt["sport"])
                    dport_s = "" if pkt["dport"] is None else str(pkt["dport"])
                    if port_q != sport_s and port_q != dport_s:
                        continue
                if search_q:
                    haystack = (
                        f"{pkt['src_ip']} {pkt['dst_ip']} {pkt['protocol']} "
                        f"{pkt['service']} {pkt['flags']} {pkt['summary']}"
                    ).lower()
                    if search_q not in haystack:
                        continue
                filtered_packets.append(pkt)
                if len(filtered_packets) >= packet_limit:
                    break

            # Hosts table
            hosts_out: list[dict[str, Any]] = []
            for h in self.host_stats.values():
                total_pkts = h["sent_packets"] + h["recv_packets"]
                total_b = h["sent_bytes"] + h["recv_bytes"]
                top_proto = h["protocols"].most_common(1)[0][0] if h["protocols"] else "-"
                hosts_out.append(
                    {
                        "ip": h["ip"],
                        "scope": h["scope"],
                        "sent_packets": h["sent_packets"],
                        "sent_bytes": h["sent_bytes"],
                        "recv_packets": h["recv_packets"],
                        "recv_bytes": h["recv_bytes"],
                        "total_packets": total_pkts,
                        "total_bytes": total_b,
                        "share_pct": (h["sent_bytes"] / self.total_bytes * 100.0)
                        if self.total_bytes
                        else 0.0,
                        "peer_count": len(h["peers"]),
                        "top_protocol": top_proto,
                        "protocols": dict(h["protocols"]),
                        "alerts": h["alerts"],
                        "first_seen": h["first_seen"],
                        "last_seen": h["last_seen"],
                    }
                )
            hosts_out.sort(key=lambda item: item["total_bytes"], reverse=True)

            # Protocol matrix
            protocols_out = []
            for proto in ("TCP", "UDP", "ICMP", "Other"):
                count = self.protocol_counts[proto]
                pbytes = self.protocol_bytes[proto]
                protocols_out.append(
                    {
                        "protocol": proto,
                        "packets": count,
                        "bytes": pbytes,
                        "pct": (count / self.total_packets * 100.0) if self.total_packets else 0.0,
                        "avg_size": (pbytes // count) if count else 0,
                    }
                )

            # Top services
            services_out = [
                {
                    "service": svc,
                    "packets": cnt,
                    "bytes": self.service_bytes[svc],
                    "pct": (cnt / self.total_packets * 100.0) if self.total_packets else 0.0,
                }
                for svc, cnt in self.service_counts.most_common(12)
            ]

            alerts_out = list(reversed(self.flagged_traffic.values()))
            severity_counts = Counter(a["severity"] for a in alerts_out)

            size_dist = [
                {"bucket": b, "count": self.size_buckets[b]}
                for b in ("<100 B", "100-499 B", "500-999 B", "1000+ B")
            ]

            flags_out = [
                {"flag": flag, "count": cnt}
                for flag, cnt in self.flag_counts.most_common(8)
            ]

            return {
                "meta": {
                    "mode": self.mode_label,
                    "paused": self.paused,
                    "status": self.status_message,
                    "target_ip": self.target_ip,
                    "interface": self.interface,
                    "bpf_filter": self.bpf_filter,
                    "uptime_seconds": uptime,
                    "max_packets": self.max_packets,
                    "dropped_for_cap": self.dropped_for_cap,
                    "raw_stored": len(self.all_raw_packets),
                    "buffered_packets": len(self.all_captured_packets),
                    "matched_packets": len(filtered_packets),
                    "server_time": datetime.now().strftime("%H:%M:%S"),
                },
                "kpis": {
                    "total_packets": self.total_packets,
                    "total_bytes": self.total_bytes,
                    "avg_packet_size": avg_size,
                    "current_pps": self.current_packet_rate,
                    "current_bps": self.current_byte_rate,
                    "peak_pps": self.peak_packet_rate,
                    "peak_bps": self.peak_byte_rate,
                    "unique_hosts": len(self.unique_hosts),
                    "total_alerts": self.total_alerts,
                    "active_alerts": sum(1 for a in alerts_out if not a["acknowledged"]),
                    "severity_counts": {
                        "high": severity_counts["high"],
                        "medium": severity_counts["medium"],
                        "low": severity_counts["low"],
                    },
                },
                "history": list(self.history),
                "protocols": protocols_out,
                "services": services_out,
                "size_distribution": size_dist,
                "tcp_flags": flags_out,
                "hosts": hosts_out[:60],
                "alerts": alerts_out[:100],
                "packets": filtered_packets,
                "settings": dict(self.settings),
            }


def run_demo_generator(analyzer: TrafficAnalyzer, rate_hz: float = 10.0) -> None:
    """Emit realistic synthetic Scapy packets for rootless testing and demos."""
    internal_hosts = ["192.168.1.10", "192.168.1.15", "192.168.1.24", "192.168.1.42"]
    external_servers = [
        ("93.184.216.34", 443, "TCP"),
        ("142.250.190.78", 443, "TCP"),
        ("1.1.1.1", 53, "UDP"),
        ("8.8.8.8", 53, "UDP"),
        ("104.21.44.12", 80, "TCP"),
        ("172.67.188.9", 22, "TCP"),
        ("129.6.15.28", 123, "UDP"),
        ("52.94.236.248", 443, "TCP"),
    ]
    scanner_host = "10.0.0.99"
    rng = random.Random()

    while not analyzer.stop_event.is_set():
        current_rate = float(analyzer.settings.get("demo_rate", rate_hz))
        interval = 1.0 / max(0.5, current_rate)

        roll = rng.random()
        src_internal = rng.choice(internal_hosts)

        if roll < 0.09:
            target_port = rng.choice([21, 22, 23, 80, 443, 445, 3306, 3389, 8080, 4444])
            pkt = IP(src=scanner_host, dst=src_internal) / TCP(
                sport=rng.randint(40000, 65000),
                dport=target_port,
                flags="S",
            )
        elif roll < 0.15:
            dst_ip = rng.choice(["8.8.8.8", "1.1.1.1", "192.168.1.1"])
            pkt = IP(src=src_internal, dst=dst_ip) / ICMP() / (b"x" * 32)
        elif roll < 0.20:
            if rng.random() < 0.5:
                pkt = (
                    IP(src=src_internal, dst="198.51.100.20")
                    / TCP(
                        sport=rng.randint(49152, 65535),
                        dport=rng.choice([21, 23]),
                        flags="PA",
                    )
                    / b"USER guest\r\n"
                )
            else:
                pkt = (
                    IP(src=src_internal, dst="203.0.113.55")
                    / UDP(
                        sport=rng.randint(49152, 65535),
                        dport=rng.choice([4444, 9001, 1337]),
                    )
                    / (b"A" * rng.randint(60, 220))
                )
        else:
            ext_ip, svc_port, proto = rng.choice(external_servers)
            ephemeral = rng.randint(49152, 65535)
            outbound = rng.random() < 0.55
            payload_size = (
                rng.randint(64, 1320) if svc_port in (80, 443) else rng.randint(24, 160)
            )
            payload = b"\x00" * payload_size

            if proto == "TCP":
                flag_choice = rng.choice(["PA", "PA", "PA", "A", "FA"])
                if outbound:
                    pkt = (
                        IP(src=src_internal, dst=ext_ip)
                        / TCP(sport=ephemeral, dport=svc_port, flags=flag_choice)
                        / payload
                    )
                else:
                    pkt = (
                        IP(src=ext_ip, dst=src_internal)
                        / TCP(sport=svc_port, dport=ephemeral, flags=flag_choice)
                        / payload
                    )
            else:
                if outbound:
                    pkt = (
                        IP(src=src_internal, dst=ext_ip)
                        / UDP(sport=ephemeral, dport=svc_port)
                        / payload
                    )
                else:
                    pkt = (
                        IP(src=ext_ip, dst=src_internal)
                        / UDP(sport=svc_port, dport=ephemeral)
                        / payload
                    )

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

    analyzer.set_status(
        f"Replaying {len(packets)} packets from {os.path.basename(pcap_path)}"
    )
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
        analyzer.set_status(f"Replay complete ({len(packets)} packets).")
