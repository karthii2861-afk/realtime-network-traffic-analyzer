#!/usr/bin/env python3
"""Real-Time Network Traffic Analyzer & Mini-NIDS CLI Dashboard (Rich + Scapy).

Uses the shared `core.engine` backend so both terminal and web modes share the
exact same packet capture, analytics, stateful alerting, and export logic.
"""

import argparse
import os
import select
import sys
import threading
import time

if sys.platform != "win32":
    import termios
    import tty

from rich import box
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from scapy.all import AsyncSniffer

from core.engine import (
    TrafficAnalyzer,
    check_privileges,
    format_bytes,
    run_demo_generator,
    run_pcap_replay,
    sanitize_filename,
    validate_ip,
)


def make_bar(value: float, maximum: float, width: int = 10) -> str:
    """Build a compact Unicode progress bar."""
    if maximum <= 0:
        return "░" * width
    ratio = max(0.0, min(1.0, value / maximum))
    filled = int(round(ratio * width))
    return "█" * filled + "░" * (width - filled)


def build_layout(analyzer: TrafficAnalyzer, console: Console) -> Layout:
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

    with analyzer.lock:
        uptime = int(max(0.0, time.monotonic() - analyzer.start_time))
        uptime_str = f"{uptime // 60:02d}:{uptime % 60:02d}"
        total_data_str = format_bytes(analyzer.total_bytes)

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

        visible_packets = list(analyzer.packet_buffer)[-top_max_rows:]
        for pkt in visible_packets:
            proto_style = {
                "TCP": "bold cyan",
                "UDP": "bold green",
                "ICMP": "bold yellow",
            }.get(pkt["protocol"], "bold magenta")
            top_table.add_row(
                pkt["date"],
                pkt["time"],
                pkt["src_ip"],
                pkt["dst_ip"],
                Text(pkt["protocol"], style=proto_style),
                pkt["service"],
                pkt["flags"],
                format_bytes(pkt["size"]),
            )

        filter_bits = []
        if analyzer.interface:
            filter_bits.append(f"Iface: {analyzer.interface}")
        if analyzer.target_ip:
            filter_bits.append(f"Target: {analyzer.target_ip}")
        if analyzer.bpf_filter:
            filter_bits.append(f"BPF: {analyzer.bpf_filter}")
        filter_suffix = f" | {' | '.join(filter_bits)}" if filter_bits else ""

        layout["top"].update(
            Panel(
                top_table,
                title=(
                    f"[bold bright_green]Live Packet Stream[/bold bright_green] | "
                    f"Packets: {analyzer.total_packets} | Data: {total_data_str} | "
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

        max_bytes = max(analyzer.ip_bytes.values()) if analyzer.ip_bytes else 1
        for ip, b_count in analyzer.ip_bytes.most_common(bottom_max_rows):
            p_count = analyzer.ip_packets[ip]
            share_pct = (b_count / analyzer.total_bytes * 100) if analyzer.total_bytes else 0.0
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
                    f"({len(analyzer.unique_hosts)} unique hosts)"
                ),
                border_style="green",
            )
        )

        # 3. Bottom Right Panel: Protocol Stats & NIDS Watchlist
        avg_pkt_size = (
            analyzer.total_bytes // analyzer.total_packets if analyzer.total_packets else 0
        )
        badge = (
            "[bold black on yellow] PAUSED [/bold black on yellow]"
            if analyzer.paused
            else f"[bold black on green] {analyzer.mode_label} [/bold black on green]"
        )

        lines = [
            f"{badge}  [bold green]Rate:[/bold green] {analyzer.current_packet_rate} pkt/s ({format_bytes(analyzer.current_byte_rate)}/s)",
            f"[bold green]Avg:[/bold green] {avg_pkt_size} B  [bold green]Alerts:[/bold green] {analyzer.total_alerts}  [dim green]{analyzer.status_message}[/dim green]",
            "[bold green]Protocol Mix:[/bold green]",
        ]

        protos_to_show = [("TCP", "cyan"), ("UDP", "green"), ("ICMP", "yellow")]
        if analyzer.protocol_counts["Other"] > 0:
            protos_to_show.append(("Other", "magenta"))
        for proto, color in protos_to_show:
            count = analyzer.protocol_counts[proto]
            pct = (count / analyzer.total_packets * 100) if analyzer.total_packets else 0.0
            bar = make_bar(count, analyzer.total_packets or 1, width=10)
            lines.append(
                f"  [{color}]{proto:<5}[/{color}] [{color}]{bar}[/{color}] "
                f"{pct:5.1f}% ({count})"
            )

        lines.append("[bold green]NIDS Watchlist:[/bold green]")
        alert_budget = max(1, bottom_height - len(lines) - 2)
        if analyzer.flagged_traffic:
            for alert in list(analyzer.flagged_traffic.values())[-alert_budget:]:
                lines.append(
                    f"  [yellow]•[/yellow] [dim green][{alert['timestamp']}] {alert['detail']}[/dim green]"
                )
        else:
            lines.append("  [dim green]No anomalies flagged...[/dim green]")

        if analyzer.dropped_for_cap:
            lines.append(
                f"[dim yellow]Export cap active ({analyzer.max_packets} rows).[/dim yellow]"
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
        description="Real-Time Network Traffic Analyzer CLI Dashboard (Python + Scapy + Rich)"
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
    parser.add_argument("--speed", type=float, default=1.0, help="Playback speed for --pcap.")
    parser.add_argument(
        "--demo-rate", type=float, default=8.0, help="Approx packets/sec for --demo."
    )
    parser.add_argument("--iface", default="", help="Network interface for live capture.")
    parser.add_argument("--ip", default="", help="Filter by source or destination IP.")
    parser.add_argument("--filter", dest="bpf_filter", default="", help="BPF capture filter.")
    parser.add_argument(
        "--max-packets", type=int, default=10000, help="Max retained export rows."
    )
    parser.add_argument("--duration", type=float, default=0.0, help="Auto-stop after N seconds.")
    parser.add_argument("--export", default="", help="Auto-export CSV/PCAP base filename.")
    parser.add_argument("--no-prompt", action="store_true", help="Skip interactive prompts.")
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
            build_layout(analyzer, console),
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
                live.update(build_layout(analyzer, console))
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
