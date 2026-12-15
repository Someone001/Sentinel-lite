# SentinelLite

A real-time network intrusion detection and monitoring tool for Windows. It sniffs live traffic on your network, discovers every connected device, and flags suspicious behavior — port scans, ARP spoofing, cleartext credential leaks, known malware infrastructure, C2-style beaconing, and DNS tunneling — with a live animated dashboard and zero simulated data.

Built as a hands-on cybersecurity project: every number on screen comes from a live packet, a real device, or a real external threat feed.

![SentinelLite dashboard](docs/screenshot-main.png)

## What it does

- **Live packet capture** — sniffs real traffic via Npcap/Scapy, classifies it by protocol (HTTPS, HTTP, DNS, ARP, ICMP), extracts TLS SNI hostnames from encrypted connections.
- **Device discovery** — finds every device on your LAN via passive observation and active ARP sweeps, resolves vendor (MAC OUI), hostname (rDNS/NetBIOS), and tracks live bandwidth per device.
- **Device-centric network map** — an animated, radar-style live map. View the whole network at once, or click any device to see only its connections.
- **8 intrusion detectors**, each mapped to a MITRE ATT&CK technique:

  | Detector | What it catches | MITRE |
  |---|---|---|
  | Port Scan (vertical + horizontal + inbound) | One source probing many ports/hosts | T1046 |
  | ARP Spoofing | A device impersonating the gateway | T1557.002 |
  | Cleartext Credentials | Passwords sent over plain HTTP | T1040 |
  | Malicious DNS / Threat Intel | Domains/IPs matching live abuse.ch feeds (URLhaus + Feodo Tracker) | T1071 |
  | Beaconing | Regular-interval callbacks typical of C2 malware | T1071 |
  | DNS Tunneling / DGA | High-entropy or abnormal subdomain patterns | T1048 |
  | Traffic Spike | A device suddenly sending far above its baseline | T1030 |

- **Alert Center** — every alert gets a plain-English explanation (what happened, why it matters, what to do), persists across restarts, supports acknowledge/resolve/notes, and links a downloadable **evidence PCAP** (the 30s of raw traffic around the alert) for Wireshark analysis.
- **Reporting** — one-click CSV export and a self-contained HTML security report.
- **Local app activity** — maps live network connections back to the Windows process making them (via psutil), flagging anything talking to a blocklisted domain.

## Screenshots

| Live network map | Alert center |
|---|---|
| ![map](docs/screenshot-map.png) | ![alerts](docs/screenshot-alerts.png) |

## Install & run

**Requirements:** Windows 10/11, Python 3.11+, [Npcap](https://npcap.com) (free).

1. Install Npcap, and during setup **tick "Install Npcap in WinPcap API-compatible Mode."**
2. Clone and set up:
   ```bash
   git clone https://github.com/Someone001/Sentinel-lite.git
   cd Sentinel-lite
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   python download_blocklist.py
   python download_feeds.py
   ```
3. **Run as Administrator** (required for packet capture): right-click PowerShell/Terminal → *Run as administrator*, then:
   ```bash
   cd path\to\Sentinel-lite
   venv\Scripts\activate
   python app.py
   ```
4. Open `http://127.0.0.1:5000`.

Without Administrator, the app still runs — packet capture and detection work, but some local process names in App Activity may be hidden (a visible banner tells you when this applies).

## Testing without a live attack

Run `python test_detectors.py` — it feeds synthetic packets through every detector and prints PASS/FAIL for each, so every detection rule can be demonstrated without actually attacking a network. See `test_attacks.md` for how to safely trigger real detections on your own network (e.g. a port scan with `nmap` from another device).

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌────────────────┐
│   Scapy      │────▶│  Detectors   │────▶│  SQLite         │
│  (Npcap)     │     │ (8 rules)    │     │  (alerts.db)    │
└─────────────┘     └──────────────┘     └────────────────┘
       │                                          │
       ▼                                          ▼
┌─────────────┐                          ┌────────────────┐
│  Device      │                          │  Flask +        │
│  Tracker     │─────────────────────────▶│  Flask-SocketIO │
│ (ARP sweep)  │                          │  (live stream)  │
└─────────────┘                          └────────────────┘
                                                    │
                                                    ▼
                                          ┌────────────────┐
                                          │  Browser         │
                                          │  dashboard       │
                                          │  (Canvas map)    │
                                          └────────────────┘
```

## Limitations (read before relying on this)

- **HTTPS content is never decrypted.** SentinelLite sees IPs, ports, packet sizes, and TLS SNI hostnames — never the actual encrypted payload. Cleartext credential detection only works on plain HTTP.
- **Visibility is limited to what this PC's network adapter can see.** On a typical home Wi-Fi, that means this device's own traffic plus broadcast/multicast traffic (ARP, mDNS, SSDP) — not the private unicast traffic between two *other* devices on the network, unless you're on a hub, a mirrored switch port, or using a device like a Raspberry Pi positioned as a gateway.
- **Devices with randomized MAC addresses** (standard on modern phones for privacy) can't be identified by vendor and may show generic names.
- **Beaconing and DNS-tunneling detection use heuristics**, not certainty — they're tuned against common false positives (own ARP sweep traffic, multicast addresses, known dev-tool update domains) but can still occasionally misfire on unusual legitimate traffic.
- **No blocking/mitigation.** This is a monitoring and detection tool only. It does not block IPs or devices.

## Ethics

Only run SentinelLite on networks you own or have explicit permission to monitor. Monitoring traffic on a network without authorization may be illegal depending on your jurisdiction.

## Stack

Python, Scapy, Flask, Flask-SocketIO, SQLite, vanilla JS + HTML Canvas. Threat intel from [abuse.ch](https://abuse.ch) (URLhaus, Feodo Tracker).
