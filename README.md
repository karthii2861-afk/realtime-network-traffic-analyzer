# Real-Time Network Traffic Analyzer (Web App + CLI)

A real-time **Network Traffic Analyzer & Mini-NIDS** powered by **Python** and **Scapy**, available as both a **9-section web application** and a **Rich terminal dashboard**. Both share the same modular capture, telemetry, stateful alerting, and export engine (`core/engine.py`).

## Architecture

```text
realtime-network-traffic-analyzer/
├── core/
│   ├── __init__.py
│   └── engine.py          # Shared packet capture, PCAP replay, demo generator, stats, NIDS rules, CSV/PCAP export
├── web/
│   ├── index.html         # 9-section responsive single-page web app
│   ├── styles.css         # Dark/light Vanilla CSS design system
│   └── app.js             # Live SSE client, Canvas charts, filtering, inspector drawer, settings
├── web_app.py             # Real-time web server (stdlib ThreadingHTTPServer + SSE + REST API)
├── analyzer.py            # Terminal dashboard CLI (Rich + Scapy)
├── requirements.txt       # rich, scapy (zero extra web dependencies)
└── .gitignore
```

## Web Application Sections

1. **Overview** — KPIs, rolling throughput graph, protocol breakdown, top active IPs, and recent alerts.
2. **Filters** — Protocol, IP, port, text search, row limit, and server-side capture target IP filters.
3. **Security Alerts** — Stateful port-scan detection (`High`), SYN probe, cleartext (`HTTP`/`FTP`/`Telnet`), and unusual high-port alerts with severity filtering and acknowledge/clear actions.
4. **Packets** — Searchable packet history table with click-to-inspect Scapy summary drawer, CSV export, and PCAP export.
5. **IP Address Monitor** — Bidirectional per-host stats (sent/received bytes & packets, unique peers, scope classification, alert counts, sorting, and one-click IP filtering).
6. **Traffic Graph** — Interactive time-series line chart (`packets/s` and `KB/s` with hover tooltips), protocol share donut chart, and sent-vs-received host bar chart.
7. **Network Statistics** — Peak packet rate & bandwidth, ring buffer usage, protocol matrix, packet size distribution, top services, and TCP flags distribution.
8. **Live Traffic Monitor** — High-density live streaming view with auto-scroll and pause/resume controls.
9. **Settings** — Dark/light theme, SSE refresh interval, demo rate, ring buffer cap, raw PCAP toggle, and individual NIDS rule toggles/thresholds.

## Installation

### Windows (e.g., `E:\project`)

```powershell
git clone https://github.com/karthii2861-afk/realtime-network-traffic-analyzer.git E:\project
cd E:\project
pip install -r requirements.txt
```

> For live packet capture on Windows, install [Npcap](https://npcap.com/) and run your terminal as **Administrator**.

### Linux / macOS

```bash
git clone https://github.com/karthii2861-afk/realtime-network-traffic-analyzer.git
cd realtime-network-traffic-analyzer
pip install -r requirements.txt
```

## Usage

### Web Application (`http://127.0.0.1:8000`)

```bash
# Demo mode (synthetic Scapy packets, no root required)
python3 web_app.py --demo

# Replay an existing PCAP/PCAPNG file (no root required)
python3 web_app.py --pcap capture.pcap --speed 2.0

# Live capture (requires sudo / Administrator + Npcap on Windows)
sudo python3 web_app.py --iface eth0 --port 8000
```

### Terminal CLI Dashboard

```bash
# Demo mode
python3 analyzer.py --demo

# PCAP replay
python3 analyzer.py --pcap capture.pcap --speed 2.0

# Live capture
sudo python3 analyzer.py --iface eth0 --ip 192.168.1.10 --filter "tcp or udp"
```

CLI keys: `p` pause/resume · `r` reset counters · `q` stop & exit.

## Roadmap for Future Standalone App

Because `core/engine.py` has no UI dependencies and `web_app.py` exposes clean JSON + SSE endpoints (`/api/state`, `/api/stream`, `/api/control`, `/api/settings`, `/api/export/csv`, `/api/export/pcap`), the frontend can later be packaged as a **PWA**, **Tauri/Electron** desktop app, or connected to a **mobile companion app**.
