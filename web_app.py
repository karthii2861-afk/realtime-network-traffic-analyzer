#!/usr/bin/env python3
"""Real-Time Network Traffic Analyzer Web Application Server.

Zero extra web dependencies (uses Python's stdlib ThreadingHTTPServer + Server-
Sent Events) paired with Scapy via `core.engine`.

Run modes:
  Demo mode (no root required):
    python3 web_app.py --demo

  PCAP replay (no root required):
    python3 web_app.py --pcap capture.pcap --speed 2.0

  Live capture (requires sudo / Administrator + Npcap on Windows):
    sudo python3 web_app.py --iface eth0 --host 127.0.0.1 --port 8000
"""

import argparse
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from scapy.all import AsyncSniffer

from core.engine import (
    TrafficAnalyzer,
    check_privileges,
    run_demo_generator,
    run_pcap_replay,
    sanitize_filename,
    validate_ip,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")


def make_handler(analyzer: TrafficAnalyzer):
    """Build an HTTP request handler bound to a shared TrafficAnalyzer instance."""

    class AnalyzerRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep server stdout clean during live SSE streaming.
            return

        def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            if length > 2 * 1024 * 1024:
                raise ValueError("Request body too large.")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected JSON object.")
            return data

        def _serve_static(self, rel_path: str) -> None:
            if rel_path in ("", "/"):
                rel_path = "index.html"
            rel_path = rel_path.lstrip("/")
            full_path = os.path.normpath(os.path.join(WEB_DIR, rel_path))
            if not full_path.startswith(os.path.normpath(WEB_DIR) + os.sep):
                self._send_json({"error": "Forbidden"}, status=HTTPStatus.FORBIDDEN)
                return
            if not os.path.isfile(full_path):
                # Fallback to index.html for client-side navigation routes
                if "." not in os.path.basename(rel_path):
                    full_path = os.path.join(WEB_DIR, "index.html")
                else:
                    self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
                    return

            with open(full_path, "rb") as handle:
                data = handle.read()
            ctype, _ = mimetypes.guess_type(full_path)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            def qstr(name: str, default: str = "") -> str:
                return qs.get(name, [default])[0]

            def qint(name: str, default: int) -> int:
                try:
                    return max(1, min(1000, int(qstr(name, str(default)))))
                except ValueError:
                    return default

            if path == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.end_headers()
                return

            if path == "/api/health":
                self._send_json({"ok": True, "mode": analyzer.mode_label})
                return

            if path == "/api/state":
                snapshot = analyzer.get_snapshot(
                    packet_limit=qint("limit", 120),
                    proto_filter=qstr("proto"),
                    ip_filter=qstr("ip"),
                    port_filter=qstr("port"),
                    search=qstr("q"),
                )
                self._send_json(snapshot)
                return

            if path == "/api/stream":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()

                try:
                    while not analyzer.stop_event.is_set():
                        snapshot = analyzer.get_snapshot(
                            packet_limit=qint("limit", 120),
                            proto_filter=qstr("proto"),
                            ip_filter=qstr("ip"),
                            port_filter=qstr("port"),
                            search=qstr("q"),
                        )
                        payload = json.dumps(snapshot)
                        chunk = f"data: {payload}\n\n".encode("utf-8")
                        self.wfile.write(chunk)
                        self.wfile.flush()

                        interval_ms = int(analyzer.settings.get("update_interval_ms", 500))
                        time.sleep(max(0.2, min(5.0, interval_ms / 1000.0)))
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                return

            if path == "/api/export/csv":
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                name = sanitize_filename(qstr("name", f"traffic_log_{stamp}"))
                csv_bytes = analyzer.export_csv_string().encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header(
                    "Content-Disposition", f'attachment; filename="{name}.csv"'
                )
                self.send_header("Content-Length", str(len(csv_bytes)))
                self.end_headers()
                self.wfile.write(csv_bytes)
                return

            if path == "/api/export/pcap":
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                name = sanitize_filename(qstr("name", f"traffic_capture_{stamp}"))
                fd, tmp_path = tempfile.mkstemp(suffix=".pcap")
                os.close(fd)
                try:
                    ok, msg = analyzer.save_pcap_bytes(tmp_path)
                    if not ok:
                        self._send_json({"error": msg}, status=HTTPStatus.BAD_REQUEST)
                        return
                    with open(tmp_path, "rb") as handle:
                        data = handle.read()
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                    self.send_header(
                        "Content-Disposition", f'attachment; filename="{name}.pcap"'
                    )
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                finally:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                return

            self._serve_static(path)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return
            except json.JSONDecodeError:
                self._send_json({"error": "Invalid JSON."}, status=HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/control":
                action = str(body.get("action", "")).lower().strip()
                if action == "pause":
                    analyzer.set_paused(True)
                elif action == "resume":
                    analyzer.set_paused(False)
                elif action == "toggle_pause":
                    analyzer.toggle_pause()
                elif action == "reset":
                    analyzer.reset_stats()
                elif action == "clear_alerts":
                    analyzer.clear_alerts()
                elif action == "ack_alert":
                    alert_id = int(body.get("id", 0))
                    if not analyzer.acknowledge_alert(alert_id):
                        self._send_json(
                            {"error": "Alert not found."}, status=HTTPStatus.NOT_FOUND
                        )
                        return
                elif action == "set_target_ip":
                    try:
                        analyzer.set_target_ip(str(body.get("target_ip", "")))
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                        return
                else:
                    self._send_json(
                        {"error": f"Unknown action: '{action}'"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return

                self._send_json({"ok": True, "paused": analyzer.paused, "status": analyzer.status_message})
                return

            if path == "/api/settings":
                try:
                    updated = analyzer.update_settings(body)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json(
                    {"ok": True, "settings": updated, "target_ip": analyzer.target_ip}
                )
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    return AnalyzerRequestHandler


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Real-Time Network Traffic Analyzer Web Application (Scapy + SSE)"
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
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port (default: 8000).")
    parser.add_argument("--speed", type=float, default=1.0, help="Playback speed for --pcap.")
    parser.add_argument(
        "--demo-rate", type=float, default=10.0, help="Approx packets/sec for --demo."
    )
    parser.add_argument("--iface", default="", help="Network interface for live capture.")
    parser.add_argument("--ip", default="", help="Filter by source or destination IP.")
    parser.add_argument("--filter", dest="bpf_filter", default="", help="BPF capture filter.")
    parser.add_argument(
        "--max-packets", type=int, default=10000, help="Max retained export rows."
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if not args.demo and not args.pcap:
        check_privileges()

    if args.pcap and not os.path.isfile(args.pcap):
        print(f"[!] PCAP file not found: {args.pcap}")
        sys.exit(1)

    try:
        target_ip = validate_ip(args.ip)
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
        mode_label = "LIVE CAPTURE"
        initial_status = "Listening for live packets..."

    analyzer = TrafficAnalyzer(
        target_ip=target_ip,
        max_packets=args.max_packets,
        mode_label=mode_label,
        bpf_filter=args.bpf_filter,
        interface=args.iface,
    )
    analyzer.update_settings({"demo_rate": args.demo_rate})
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
        sniffer_kwargs = {"prn": analyzer.process_packet, "store": False}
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

    server = ThreadingHTTPServer((args.host, args.port), make_handler(analyzer))
    server.daemon_threads = True

    print(f"[✓] Network Traffic Analyzer Web App running at http://{args.host}:{args.port}")
    print(f"    Mode: {mode_label} | Press Ctrl+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Stopping server...")
    finally:
        analyzer.stop_event.set()
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass
        server.server_close()
        if worker_thread is not None:
            worker_thread.join(timeout=1.5)
        rate_thread.join(timeout=1.5)
        print("[✓] Shutdown complete.")


if __name__ == "__main__":
    main()
