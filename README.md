# Real-Time Network Traffic Analyzer Dashboard

A terminal-based Real-Time Network Traffic Analyzer and Mini-NIDS Dashboard built with **Python**, **Scapy**, and **Rich**.

## Features

- **Live Packet Stream**: Displays date, time, source/destination IP, color-coded protocol (`TCP`, `UDP`, `ICMP`, `Other`), resolved service/application, TCP flags, and packet size.
- **Top Active IP Addresses**: Ranks source IPs by traffic volume with packet counts, transferred bytes, traffic share percentage, unique host count, and Unicode volume bars.
- **Protocol Stats & Throughput**: Live packets/sec, bytes/sec, average packet size, and protocol mix distribution bars.
- **Mini-NIDS Threat Watchlist**: Deduplicated alerts for TCP SYN probes, cleartext protocols (`HTTP`, `FTP`, `Telnet`), and unusual high TCP/UDP ports (without false-positive return traffic alerts).
- **Session Exports**: Saves captured packets to both `.csv` and Wireshark-compatible `.pcap` files using a bounded ring buffer (`--max-packets`).
- **Three Modes**:
  - **Live capture** (requires Administrator/root privileges)
  - **PCAP replay** (`--pcap <file>`) — no root required
  - **Demo mode** (`--demo`) — synthetic Scapy packets, no root required

## Installation

### Windows (e.g., into `E:\project`)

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

```bash
# Demo mode (synthetic traffic, no root required)
python3 analyzer.py --demo

# Replay an existing PCAP/PCAPNG file (no root required)
python3 analyzer.py --pcap capture.pcap --speed 2.0

# Live capture (requires sudo / Administrator)
sudo python3 analyzer.py
sudo python3 analyzer.py --iface eth0 --ip 192.168.1.10 --filter "tcp or udp"

# Non-interactive run with automatic export
python3 analyzer.py --demo --duration 10 --export session_capture --no-prompt
```

## Interactive Controls

| Key | Action |
| --- | --- |
| `p` | Pause / resume packet processing |
| `r` | Reset counters and buffers |
| `q` | Stop capture and exit (prompts to save CSV + PCAP) |
