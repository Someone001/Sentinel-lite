"""Live packet capture and parsing engine using Scapy."""

from __future__ import annotations

import ctypes
import logging
import os
import re
import socket
import threading
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qs

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, Raw, TCP, UDP, Ether, conf, sniff, wrpcap
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6

import config

conf.verb = 0
logger = logging.getLogger("sentinel.sniffer")

CRED_FIELD_SET = {f.lower() for f in config.CLEARTEXT_CREDS_CONFIG["field_names"]}
HTTP_PORTS = set(config.CLEARTEXT_CREDS_CONFIG["ports"])

_JSON_FIELD_RE = re.compile(r'"([a-zA-Z0-9_\-]+)"\s*:')
_MULTIPART_FIELD_RE = re.compile(r'name="([^"]+)"', re.IGNORECASE)


def is_admin() -> bool:
    """Return True when running with Administrator/root privileges."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def _is_real_ipv4(ip: str) -> bool:
    """Return True if ip is a real routable IPv4 (not 0.0.0.0, 127.x, or 169.254.x)."""
    if not ip:
        return False
    ip = ip.strip()
    if ip == "0.0.0.0" or ip.startswith("127.") or ip.startswith("169.254."):
        return False
    parts = ip.split(".")
    return len(parts) == 4 and all(p.isdigit() for p in parts)


def _iface_is_virtual(name: str, desc: str) -> bool:
    """Return True for virtual/VPN/loopback/filter adapters."""
    hay = f"{name} {desc}".lower()
    skip_tokens = (
        "virtualbox",
        "vmware",
        "hyper-v",
        "vethernet",
        "loopback",
        "tap",
        "wireguard",
        "vpn",
        "wan miniport",
        "teredo",
        "6to4",
        "ip-https",
        "wi-fi direct",
        "kernel debug",
        "bluetooth",
        "qos packet scheduler",
        "filter-0000",
    )
    return any(tok in hay for tok in skip_tokens)


def get_default_route_ip() -> Optional[str]:
    """Determine the local IPv4 used to reach the internet via UDP socket connect to 8.8.8.8."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        if _is_real_ipv4(ip):
            return ip
    except Exception:
        pass
    finally:
        sock.close()

    try:
        _, local_ip, _ = conf.route.route("0.0.0.0")
        if _is_real_ipv4(local_ip):
            return local_ip
    except Exception:
        pass
    return None


def _extract_iface_dict(iface, default_ip: Optional[str], default_iface_name: str) -> dict:
    name = getattr(iface, "name", "") or str(iface)
    network_name = getattr(iface, "network_name", "") or ""
    desc = getattr(iface, "description", "") or name
    ip = getattr(iface, "ip", "") or ""
    ips_v4 = [
        addr for addr in (getattr(iface, "ips", {}).get(4, []) if isinstance(getattr(iface, "ips", None), dict) else [])
    ]
    if not _is_real_ipv4(ip):
        for addr in ips_v4:
            if _is_real_ipv4(addr):
                ip = addr
                break
    mac = (getattr(iface, "mac", "") or "").lower()
    is_default = bool(
        (default_ip and ip == default_ip)
        or (
            default_iface_name
            and default_iface_name in (name, network_name, str(iface))
            and _is_real_ipv4(ip)
        )
    )
    return {
        "name": name,
        "network_name": network_name,
        "description": desc,
        "ip": ip,
        "mac": mac,
        "is_default": is_default,
        "is_virtual": _iface_is_virtual(name, desc),
    }


def list_interfaces(include_virtual: bool = False) -> list[dict]:
    """Return interfaces with a real IPv4 (skipping virtual/VPN/loopback adapters by default)."""
    default_ip = get_default_route_ip()
    default_iface_name = ""
    try:
        route_iface, _, _ = conf.route.route("0.0.0.0")
        default_iface_name = str(route_iface)
    except Exception:
        pass

    interfaces: list[dict] = []
    seen_names: set[str] = set()
    for iface in conf.ifaces.values():
        item = _extract_iface_dict(iface, default_ip, default_iface_name)
        if item["name"] in seen_names:
            continue
        if not include_virtual:
            if item["is_virtual"] or not _is_real_ipv4(item["ip"]):
                continue
        seen_names.add(item["name"])
        interfaces.append(item)

    # Sort default-route interface first, then by name
    interfaces.sort(key=lambda x: (not x["is_default"], x["name"].lower()))
    for idx, item in enumerate(interfaces, start=1):
        item["index"] = idx
    return interfaces


def print_interfaces(interfaces: list[dict]) -> None:
    """Print real, active-capable capture interfaces at startup."""
    print("\n[SentinelLite] Available Network Interfaces (real IPv4, non-virtual):")
    print("-" * 86)
    print(f"{'#':<4} {'Active':<7} {'IPv4':<16} {'MAC':<19} {'Name'}")
    print("-" * 86)
    if not interfaces:
        print("  (none found with a real IPv4 address)")
    for item in interfaces:
        marker = "[*]" if item["is_default"] else ""
        ip_str = item["ip"] or "-"
        mac_str = item["mac"] or "-"
        print(f"{item['index']:<4} {marker:<7} {ip_str:<16} {mac_str:<19} {item['name']}")
    print("-" * 86)


def detect_active_interface() -> tuple[Optional[dict], Optional[str], Optional[str]]:
    """Auto-detect the active Wi-Fi/Ethernet interface holding the default route."""
    interfaces = list_interfaces(include_virtual=False)
    default_ip = get_default_route_ip()
    gateway_ip = None
    try:
        _, _, gateway_ip = conf.route.route("0.0.0.0")
        if gateway_ip == "0.0.0.0":
            gateway_ip = None
    except Exception:
        pass

    if default_ip:
        for item in interfaces:
            if item["ip"] == default_ip:
                return item, default_ip, gateway_ip

    for item in interfaces:
        if item["is_default"]:
            return item, item["ip"] or default_ip, gateway_ip

    if interfaces:
        first = interfaces[0]
        return first, first["ip"] or default_ip, gateway_ip

    return None, default_ip, gateway_ip


def resolve_interface(iface_arg: Optional[str]) -> tuple[Optional[dict], Optional[str], Optional[str]]:
    """Resolve user-provided --iface (name, GUID, or 1-based index) or auto-detect."""
    if not iface_arg:
        return detect_active_interface()

    interfaces = list_interfaces(include_virtual=False)
    all_interfaces = list_interfaces(include_virtual=True)
    arg_clean = iface_arg.strip()
    local_ip = get_default_route_ip()
    gateway_ip = None
    try:
        _, _, gateway_ip = conf.route.route("0.0.0.0")
        if gateway_ip == "0.0.0.0":
            gateway_ip = None
    except Exception:
        pass

    if arg_clean.isdigit():
        idx = int(arg_clean)
        for item in interfaces:
            if item["index"] == idx:
                return item, item["ip"] or local_ip, gateway_ip

    arg_lower = arg_clean.lower()
    for pool in (interfaces, all_interfaces):
        for item in pool:
            if arg_lower in (
                item["name"].lower(),
                item["network_name"].lower(),
                item["description"].lower(),
            ):
                return item, item["ip"] or local_ip, gateway_ip

    for pool in (interfaces, all_interfaces):
        for item in pool:
            if arg_lower in item["name"].lower() or arg_lower in item["description"].lower():
                return item, item["ip"] or local_ip, gateway_ip

    return None, None, gateway_ip


def _classify_protocol(pkt, src_port: Optional[int], dst_port: Optional[int]) -> str:
    """Classify packet protocol for display and telemetry."""
    if pkt.haslayer(ARP):
        return "ARP"
    if pkt.haslayer(ICMP) or pkt.haslayer(ICMPv6EchoRequest) or pkt.haslayer(ICMPv6EchoReply):
        return "ICMP"
    if pkt.haslayer(DNS) or src_port in (53, 5353) or dst_port in (53, 5353):
        return "DNS"
    if pkt.haslayer(TCP):
        if src_port == 443 or dst_port == 443:
            return "HTTPS"
        if src_port == 80 or dst_port == 80:
            return "HTTP"
        return "TCP"
    if pkt.haslayer(UDP):
        if src_port == 443 or dst_port == 443:
            return "HTTPS"
        if src_port == 80 or dst_port == 80:
            return "HTTP"
        return "UDP"
    if pkt.haslayer(IPv6):
        proto = pkt[IPv6].nh
        if proto == 58:
            return "ICMP"
    return "OTHER"


def _extract_http_post_cred_fields(raw_bytes: bytes, dst_ip: str, dst_port: Optional[int]) -> Optional[dict]:
    """Inspect HTTP POST payload on port 80 for credential field names ONLY.

    Never stores or returns the secret values themselves.
    """
    if dst_port not in HTTP_PORTS or not raw_bytes:
        return None
    if not raw_bytes.startswith(b"POST "):
        return None

    text = raw_bytes[:4096].decode("utf-8", errors="ignore")
    parts = text.split("\r\n\r\n", 1)
    header_block = parts[0]
    body = parts[1] if len(parts) > 1 else ""

    lines = header_block.split("\r\n")
    request_line = lines[0] if lines else ""
    path = "/"
    req_tokens = request_line.split(" ")
    if len(req_tokens) >= 2:
        path = req_tokens[1][:120]

    host = dst_ip
    for line in lines[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()[:120] or dst_ip
            break

    matched_fields: list[str] = []
    seen: set[str] = set()

    # Check query params in request path as well
    if "?" in path:
        query_str = path.split("?", 1)[1]
        for key in parse_qs(query_str, keep_blank_values=True):
            kl = key.lower()
            if kl in CRED_FIELD_SET and kl not in seen:
                seen.add(kl)
                matched_fields.append(key)

    if body:
        # 1. Form-urlencoded: password=secret&user=alice
        for key in parse_qs(body, keep_blank_values=True):
            kl = key.lower()
            if kl in CRED_FIELD_SET and kl not in seen:
                seen.add(kl)
                matched_fields.append(key)

        # 2. JSON keys: {"password": "..."}
        for key in _JSON_FIELD_RE.findall(body):
            kl = key.lower()
            if kl in CRED_FIELD_SET and kl not in seen:
                seen.add(kl)
                matched_fields.append(key)

        # 3. Multipart form-data: name="password"
        for key in _MULTIPART_FIELD_RE.findall(body):
            kl = key.lower()
            if kl in CRED_FIELD_SET and kl not in seen:
                seen.add(kl)
                matched_fields.append(key)

    if not matched_fields:
        return None

    return {
        "host": host,
        "path": path.split("?", 1)[0],
        "fields": matched_fields,
    }


def _parse_tls_client_hello_sni(raw_bytes: bytes) -> Optional[str]:
    """Extract SNI hostname from a TLS ClientHello (extension 0x0000)."""
    if not raw_bytes or len(raw_bytes) < 48:
        return None
    # Record type 0x16 (Handshake), TLS 1.x (0x03 0x00..0x04)
    if raw_bytes[0] != 0x16 or raw_bytes[1] != 0x03:
        return None
    # Handshake type 0x01 (ClientHello)
    if raw_bytes[5] != 0x01:
        return None

    try:
        pos = 5 + 4 + 2 + 32  # Handshake header(4) + version(2) + random(32)
        if pos >= len(raw_bytes):
            return None
        session_id_len = raw_bytes[pos]
        pos += 1 + session_id_len
        if pos + 2 > len(raw_bytes):
            return None
        cipher_len = int.from_bytes(raw_bytes[pos : pos + 2], "big")
        pos += 2 + cipher_len
        if pos >= len(raw_bytes):
            return None
        comp_len = raw_bytes[pos]
        pos += 1 + comp_len
        if pos + 2 > len(raw_bytes):
            return None
        ext_total_len = int.from_bytes(raw_bytes[pos : pos + 2], "big")
        pos += 2
        ext_end = min(len(raw_bytes), pos + ext_total_len)

        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(raw_bytes[pos : pos + 2], "big")
            ext_len = int.from_bytes(raw_bytes[pos + 2 : pos + 4], "big")
            pos += 4
            if pos + ext_len > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:
                # server_name_list_len(2) + name_type(1) + name_len(2) + hostname
                name_type = raw_bytes[pos + 2]
                name_len = int.from_bytes(raw_bytes[pos + 3 : pos + 5], "big")
                if name_type == 0x00 and pos + 5 + name_len <= pos + ext_len:
                    host = raw_bytes[pos + 5 : pos + 5 + name_len].decode("ascii", errors="ignore").strip().lower()
                    if host and "." in host:
                        return host
                return None
            pos += ext_len
    except Exception:
        return None
    return None


def parse_packet(pkt) -> Optional[dict]:
    """Extract normalized packet metadata from a Scapy packet."""
    now = time.time()
    src_mac = ""
    dst_mac = ""
    if pkt.haslayer(Ether):
        src_mac = (pkt[Ether].src or "").lower()
        dst_mac = (pkt[Ether].dst or "").lower()

    src_ip = ""
    dst_ip = ""
    arp_op = None

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        src_ip = str(arp.psrc or "")
        dst_ip = str(arp.pdst or "")
        src_mac = (arp.hwsrc or src_mac or "").lower()
        dst_mac = (arp.hwdst or dst_mac or "").lower()
        arp_op = int(arp.op) if getattr(arp, "op", None) is not None else None
    elif pkt.haslayer(IP):
        ip = pkt[IP]
        src_ip = str(ip.src)
        dst_ip = str(ip.dst)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_ip = str(ip6.src)
        dst_ip = str(ip6.dst)
    else:
        return None

    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags = ""
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = str(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        src_port = int(udp.sport)
        dst_port = int(udp.dport)

    protocol = _classify_protocol(pkt, src_port, dst_port)

    dns_queries: list[str] = []
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        if getattr(dns, "qr", 0) == 0 and pkt.haslayer(DNSQR):
            try:
                qname = pkt[DNSQR].qname
                if isinstance(qname, bytes):
                    domain = qname.decode("utf-8", errors="ignore").rstrip(".").lower()
                else:
                    domain = str(qname).rstrip(".").lower()
                if domain:
                    dns_queries.append(domain)
            except Exception:
                pass

    http_post = None
    sni_host = ""
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        try:
            raw_payload = bytes(pkt[Raw].load)
            http_post = _extract_http_post_cred_fields(raw_payload, dst_ip, dst_port)
            if dst_port == 443:
                sni_host = _parse_tls_client_hello_sni(raw_payload) or ""
        except Exception:
            http_post = None

    size = int(len(pkt))
    time_str = datetime.fromtimestamp(now).strftime("%H:%M:%S.%f")[:-3]

    return {
        "timestamp": now,
        "time": time_str,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "size": size,
        "src_mac": src_mac,
        "dst_mac": dst_mac,
        "arp_op": arp_op,
        "tcp_flags": tcp_flags,
        "dns_queries": dns_queries,
        "http_post": http_post,
        "sni": sni_host,
    }


def format_permission_error(exc: Exception) -> str:
    """Return a clear, actionable message for Windows admin/Npcap errors."""
    msg = str(exc)
    lower = msg.lower()
    if os.name == "nt" and not is_admin():
        return (
            "PERMISSION ERROR: SentinelLite must run as Administrator to capture live packets. "
            "Close this terminal, right-click PowerShell or Command Prompt -> 'Run as administrator', "
            "and launch app.py again."
        )
    if "winpcap is not installed" in lower or "npcap" in lower or "wpcap" in lower or not conf.use_pcap:
        return (
            "CAPTURE DRIVER ERROR: Npcap is required for Layer 2 live sniffing on Windows. "
            "Install Npcap from https://npcap.com/ (check 'Install Npcap in WinPcap API-compatible Mode'), "
            "then run SentinelLite in an Administrator terminal."
        )
    if isinstance(exc, PermissionError) or "access is denied" in lower or "operation not permitted" in lower:
        return (
            "PERMISSION ERROR: Packet capture access denied. "
            "Please run your terminal as Administrator and verify Npcap is installed."
        )
    return f"SNIFFER ERROR: {msg}"


class PacketSniffer:
    """Background Scapy packet sniffer with batched SocketIO-ready buffering."""

    def __init__(
        self,
        iface_name: Optional[str] = None,
        local_ip: Optional[str] = None,
        gateway_ip: Optional[str] = None,
        on_packet_parsed: Optional[Callable[[dict], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.iface_name = iface_name
        self.local_ip = local_ip
        self.gateway_ip = gateway_ip
        self.on_packet_parsed = on_packet_parsed
        self.on_error = on_error

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

        self.started_at = time.time()
        self.status = "initializing"
        self.error_message: Optional[str] = None

        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts: Counter[str] = Counter()
        self._recent_log: deque[dict] = deque(maxlen=config.PACKET_LOG_LIMIT)
        self._timeline_log: deque[dict] = deque(maxlen=2000)
        self._raw_buffer: deque = deque(maxlen=config.RAW_PCAP_BUFFER_SIZE)
        self._pending_batch: list[dict] = []
        self._sni_cache: dict[str, tuple[str, float]] = {}
        self._sec_packets = 0
        self._sec_bytes = 0
        self._last_sec_ts = time.time()
        self.current_pps = 0
        self.current_bps = 0
        self.pps_history: deque[dict] = deque(maxlen=120)

    def start(self) -> bool:
        """Validate capture prerequisites and start background sniff thread."""
        if os.name == "nt" and not conf.use_pcap:
            err = format_permission_error(RuntimeError("winpcap is not installed"))
            self.status = "error"
            self.error_message = err
            if self.on_error:
                self.on_error(err)
            return False

        if not self.iface_name:
            err = "INTERFACE ERROR: No active network interface detected. Pass --iface <name> to select one."
            self.status = "error"
            self.error_message = err
            if self.on_error:
                self.on_error(err)
            return False

        self._stop_event.clear()
        self.started_at = time.time()
        self.status = "running"
        self.error_message = None
        self._thread = threading.Thread(target=self._run_loop, name="SentinelSniffer", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        """Signal the sniffer loop to stop."""
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if self.status == "running":
            self.status = "stopped"

    def _on_sniff_packet(self, pkt) -> None:
        self.process_packet(pkt)

    def _run_loop(self) -> None:
        """Run Scapy sniff() with store=False."""
        try:
            sniff(
                iface=self.iface_name,
                prn=self._on_sniff_packet,
                store=False,
                stop_filter=lambda _pkt: self._stop_event.is_set(),
            )
        except Exception as exc:
            err = format_permission_error(exc)
            logger.error(err)
            self.status = "error"
            self.error_message = err
            if self.on_error:
                self.on_error(err)

    def process_packet(self, pkt) -> Optional[dict]:
        """Parse and dispatch a single captured Scapy packet."""
        parsed = parse_packet(pkt)
        if parsed is None:
            return None

        now = parsed["timestamp"]
        sni_ttl = config.TLS_SNI_CONFIG["cache_ttl_seconds"]
        sni_max = config.TLS_SNI_CONFIG["cache_max_entries"]
        with self._lock:
            if parsed.get("sni") and parsed["dst_ip"]:
                if len(self._sni_cache) >= sni_max:
                    cutoff = now - sni_ttl
                    self._sni_cache = {k: v for k, v in self._sni_cache.items() if v[1] >= cutoff}
                self._sni_cache[parsed["dst_ip"]] = (parsed["sni"], now)
            elif not parsed.get("sni") and parsed["protocol"] == "HTTPS":
                cached = self._sni_cache.get(parsed["dst_ip"]) or self._sni_cache.get(parsed["src_ip"])
                if cached and (now - cached[1]) < sni_ttl:
                    parsed["sni_cached"] = cached[0]

            self.total_packets += 1
            self.total_bytes += parsed["size"]
            self.protocol_counts[parsed["protocol"]] += 1
            self._sec_packets += 1
            self._sec_bytes += parsed["size"]
            ui_pkt = self._to_ui_packet(parsed)
            self._recent_log.appendleft(ui_pkt)
            self._timeline_log.append(ui_pkt)
            self._raw_buffer.append(pkt)
            self._pending_batch.append(parsed)

        if self.on_packet_parsed:
            try:
                self.on_packet_parsed(parsed)
            except Exception as exc:
                logger.exception("Error in packet callback: %s", exc)

        return parsed

    @staticmethod
    def _to_ui_packet(parsed: dict) -> dict:
        """Create a compact JSON-serializable dict for the browser UI."""
        return {
            "t": parsed["time"],
            "ts": parsed["timestamp"],
            "src": parsed["src_ip"],
            "dst": parsed["dst_ip"],
            "proto": parsed["protocol"],
            "sport": parsed["src_port"],
            "dport": parsed["dst_port"],
            "size": parsed["size"],
            "mac": parsed["src_mac"],
            "alert": bool(parsed.get("alert_flagged", False)),
            "dns": (
                parsed["dns_queries"][0]
                if parsed.get("dns_queries")
                else (parsed.get("sni") or parsed.get("sni_cached") or "")
            ),
        }

    def pop_batch(self, max_packets: int = config.BATCH_MAX_PACKETS) -> tuple[list[dict], int]:
        """Return up to max_packets UI dicts (uniformly sampled if heavier) and dropped count."""
        with self._lock:
            batch = self._pending_batch
            self._pending_batch = []

        total = len(batch)
        if total == 0:
            return [], 0

        if total <= max_packets:
            return [self._to_ui_packet(p) for p in batch], 0

        # Prioritize alerted or high-signal packets, then uniformly sample the rest
        priority = [p for p in batch if p.get("alert_flagged") or p["protocol"] in ("ARP", "HTTP", "DNS")]
        others = [p for p in batch if not (p.get("alert_flagged") or p["protocol"] in ("ARP", "HTTP", "DNS"))]

        selected: list[dict] = []
        if len(priority) >= max_packets:
            step = len(priority) / max_packets
            selected = [priority[int(i * step)] for i in range(max_packets)]
        else:
            selected.extend(priority)
            remaining = max_packets - len(selected)
            if others and remaining > 0:
                step = len(others) / remaining
                selected.extend(others[int(i * step)] for i in range(remaining))

        selected.sort(key=lambda p: p["timestamp"])
        return [self._to_ui_packet(p) for p in selected], total - len(selected)

    def tick_second_stats(self) -> dict:
        """Snapshot and roll over per-second counters."""
        now = time.time()
        with self._lock:
            elapsed = max(0.2, now - self._last_sec_ts)
            pps = int(round(self._sec_packets / elapsed))
            bps = int(round(self._sec_bytes / elapsed))
            self._sec_packets = 0
            self._sec_bytes = 0
            self._last_sec_ts = now
            self.current_pps = pps
            self.current_bps = bps
            point = {
                "t": datetime.fromtimestamp(now).strftime("%H:%M:%S"),
                "pps": pps,
                "bps": bps,
            }
            self.pps_history.append(point)
            proto_counts = dict(self.protocol_counts)
            total_packets = self.total_packets
            total_bytes = self.total_bytes

        return {
            "pps": pps,
            "bps": bps,
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "protocols": proto_counts,
            "uptime": int(now - self.started_at),
            "status": self.status,
            "error": self.error_message,
            "iface": self.iface_name or "none",
            "local_ip": self.local_ip or "",
            "gateway_ip": self.gateway_ip or "",
            "history": list(self.pps_history),
        }

    def get_recent_packets(self) -> list[dict]:
        """Return newest-first list of recent packets (up to PACKET_LOG_LIMIT)."""
        with self._lock:
            return list(self._recent_log)

    def get_node_timeline(self, ip: str, before_ts: float, window_sec: float = 30.0) -> list[dict]:
        """Return packets involving ip within [before_ts - window_sec, before_ts]."""
        start_ts = before_ts - window_sec
        with self._lock:
            matches = [
                p
                for p in self._timeline_log
                if (p["src"] == ip or p["dst"] == ip) and start_ts <= p["ts"] <= (before_ts + 2.0)
            ]
        return matches[-60:]

    def write_evidence_pcap(self, alert_id: int) -> Optional[str]:
        """Write rolling raw packet buffer to evidence/<alert_id>.pcap and enforce 200 MB cap."""
        with self._lock:
            packets = list(self._raw_buffer)
        if not packets:
            return None

        ev_dir = Path(config.EVIDENCE_DIR)
        ev_dir.mkdir(parents=True, exist_ok=True)
        filename = f"{alert_id}.pcap"
        out_path = ev_dir / filename
        wrpcap(str(out_path), packets)

        # Enforce 200 MB cap by deleting oldest .pcap files first
        try:
            files = sorted(
                (p for p in ev_dir.glob("*.pcap") if p.is_file()),
                key=lambda p: p.stat().st_mtime,
            )
            total_size = sum(p.stat().st_size for p in files)
            while total_size > config.EVIDENCE_MAX_BYTES and len(files) > 1:
                oldest = files.pop(0)
                sz = oldest.stat().st_size
                oldest.unlink(missing_ok=True)
                total_size -= sz
        except OSError:
            pass

        return filename
