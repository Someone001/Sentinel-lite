"""Intrusion detection rules: one class per detector with config thresholds."""

from __future__ import annotations

import math
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from typing import Optional

import config
from sentinel.devices import is_local_ip, is_valid_unicast_ip, lookup_external_org


class BaseDetector:
    """Base interface for SentinelLite packet detectors."""

    name: str = "BASE"

    def inspect(self, parsed: dict) -> list[dict]:
        """Inspect a parsed packet and return zero or more alert dicts."""
        return []


class PortScanDetector(BaseDetector):
    """Detect 15+ distinct ports on one host or 15+ hosts on one port in 10s."""

    name = "PORT_SCAN"

    def __init__(self, cfg: Optional[dict] = None) -> None:
        c = cfg or config.PORT_SCAN_CONFIG
        self.distinct_ports_threshold = int(c["distinct_ports_threshold"])
        self.distinct_hosts_threshold = int(c["distinct_hosts_threshold"])
        self.inbound_hosts_threshold = int(c.get("inbound_hosts_threshold", 3))
        self.window_seconds = float(c["window_seconds"])
        self._lock = threading.Lock()
        # (src_ip, dst_ip) -> deque[(ts, dst_port)]
        self._ports_per_host: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        # (src_ip, dst_port) -> deque[(ts, dst_ip)]
        self._hosts_per_port: dict[tuple[str, int], deque[tuple[float, str]]] = defaultdict(deque)
        # (client_ip, server_ip) -> last_ack_ts for completed TCP handshakes
        self._completed_handshakes: dict[tuple[str, str], float] = {}
        # external src_ip -> deque[(ts, internal_dst_ip)] for inbound SYN probing
        self._inbound_targets: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
        self._ops = 0

    def inspect(self, parsed: dict) -> list[dict]:
        proto = parsed["protocol"]
        if proto not in ("TCP", "UDP", "HTTP", "HTTPS"):
            return []

        src_ip = parsed["src_ip"]
        dst_ip = parsed["dst_ip"]
        dst_port = parsed["dst_port"]
        if not src_ip or not dst_ip or dst_port is None:
            return []
        if not is_valid_unicast_ip(dst_ip):
            return []

        now = parsed["timestamp"]
        cutoff = now - self.window_seconds

        # Track completed TCP handshakes (ACK/SYN-ACK) and ignore return traffic for scan counting
        flags = parsed.get("tcp_flags", "")
        if proto in ("TCP", "HTTP", "HTTPS") and flags and "A" in flags:
            with self._lock:
                self._completed_handshakes[(src_ip, dst_ip)] = now
                self._completed_handshakes[(dst_ip, src_ip)] = now
            return []

        alerts: list[dict] = []

        with self._lock:
            self._ops += 1
            if self._ops % 2000 == 0:
                self._prune_all(cutoff)

            # Mode A: one source hitting N+ distinct ports on one destination host
            host_key = (src_ip, dst_ip)
            q_ports = self._ports_per_host[host_key]
            q_ports.append((now, dst_port))
            while q_ports and q_ports[0][0] < cutoff:
                q_ports.popleft()
            distinct_ports = {p for _, p in q_ports}
            if len(distinct_ports) >= self.distinct_ports_threshold:
                sample_ports = sorted(distinct_ports)[:8]
                alerts.append(
                    {
                        "type": "PORT_SCAN",
                        "severity": "HIGH",
                        "src": src_ip,
                        "dst": dst_ip,
                        "dedup_key": f"PORT_SCAN:PORTS:{src_ip}:{dst_ip}",
                        "details": (
                            f"{src_ip} probed {len(distinct_ports)} distinct ports on {dst_ip} "
                            f"within {int(self.window_seconds)}s (sample: {sample_ports})"
                        ),
                        "what_happened": (
                            f"A device ({src_ip}) rapidly knocked on {len(distinct_ports)} different network doors "
                            f"(ports) on {dst_ip} in under {int(self.window_seconds)} seconds."
                        ),
                        "why_it_matters": (
                            "Attackers and automated scanners probe many ports quickly to find open services or "
                            "weak spots they can break into."
                        ),
                        "recommended_action": (
                            f"Check whether {src_ip} is an authorized admin tool or an unfamiliar device. "
                            "If you do not recognize it, disconnect or remove it from your Wi-Fi/router and check "
                            "that your computer firewall is turned on."
                        ),
                    }
                )

            # Mode B: one source hitting N+ distinct hosts on the same port
            # For web ports (80, 443), ignore known CDN/cloud orgs and completed handshakes
            is_web_port = dst_port in (80, 443)
            skip_web_host = False
            if is_web_port:
                if lookup_external_org(dst_ip) != "OTHER":
                    skip_web_host = True
                elif (src_ip, dst_ip) in self._completed_handshakes and (now - self._completed_handshakes[(src_ip, dst_ip)]) <= self.window_seconds:
                    skip_web_host = True

            if not skip_web_host:
                port_key = (src_ip, dst_port)
                q_hosts = self._hosts_per_port[port_key]
                q_hosts.append((now, dst_ip))
                while q_hosts and q_hosts[0][0] < cutoff:
                    q_hosts.popleft()
                # Filter out hosts that subsequently completed a handshake within window
                distinct_hosts = {
                    h for _, h in q_hosts
                    if not (is_web_port and (src_ip, h) in self._completed_handshakes and (now - self._completed_handshakes[(src_ip, h)]) <= self.window_seconds)
                }
                if len(distinct_hosts) >= self.distinct_hosts_threshold:
                    alerts.append(
                        {
                            "type": "PORT_SCAN",
                            "severity": "HIGH",
                            "src": src_ip,
                            "dst": f"*:{dst_port}",
                            "dedup_key": f"PORT_SCAN:SWEEP:{src_ip}:{dst_port}",
                            "details": (
                                f"{src_ip} swept port {dst_port} across {len(distinct_hosts)} distinct hosts "
                                f"within {int(self.window_seconds)}s"
                            ),
                            "what_happened": (
                                f"A device ({src_ip}) checked the same service door (port {dst_port}) on "
                                f"{len(distinct_hosts)} different computers in under {int(self.window_seconds)} seconds."
                            ),
                            "why_it_matters": (
                                "This horizontal sweep is a classic way malware or an intruder searches a network "
                                "for vulnerable devices running a specific service."
                            ),
                            "recommended_action": (
                                f"Verify if {src_ip} is running a legitimate network discovery tool. If not, "
                                "disconnect that device from your network and run an antivirus scan on it."
                            ),
                        }
                    )

            # Mode C: external IP sending unexpected inbound SYNs to multiple internal LAN devices
            if (
                not is_local_ip(src_ip)
                and is_local_ip(dst_ip)
                and proto in ("TCP", "HTTP", "HTTPS")
                and flags
                and "S" in flags
                and "A" not in flags
            ):
                q_in = self._inbound_targets[src_ip]
                q_in.append((now, dst_ip))
                while q_in and q_in[0][0] < cutoff:
                    q_in.popleft()
                distinct_internal = sorted({h for _, h in q_in})
                if len(distinct_internal) >= self.inbound_hosts_threshold:
                    alerts.append(
                        {
                            "type": "INBOUND_SCAN",
                            "severity": "HIGH",
                            "src": src_ip,
                            "dst": ", ".join(distinct_internal[:4]),
                            "dedup_key": f"INBOUND_SCAN:{src_ip}",
                            "details": (
                                f"External device probing your network: {src_ip} sent inbound SYN packets "
                                f"to {len(distinct_internal)} internal devices ({', '.join(distinct_internal[:4])}) "
                                f"within {int(self.window_seconds)}s"
                            ),
                            "what_happened": (
                                f"External device probing your network: {src_ip} sent unexpected inbound "
                                f"connection attempts (SYN) to {len(distinct_internal)} internal LAN devices."
                            ),
                            "why_it_matters": (
                                "An external host is actively probing multiple devices on your local network "
                                "for reachable services or open ports."
                            ),
                            "recommended_action": (
                                f"Use BLOCK IP to block external IP {src_ip} in Windows Defender Firewall."
                            ),
                        }
                    )

        return alerts

    def _prune_all(self, cutoff: float) -> None:
        for k in list(self._ports_per_host.keys()):
            q = self._ports_per_host[k]
            while q and q[0][0] < cutoff:
                q.popleft()
            if not q:
                del self._ports_per_host[k]
        for k in list(self._hosts_per_port.keys()):
            q = self._hosts_per_port[k]
            while q and q[0][0] < cutoff:
                q.popleft()
            if not q:
                del self._hosts_per_port[k]
        for k in list(self._inbound_targets.keys()):
            q = self._inbound_targets[k]
            while q and q[0][0] < cutoff:
                q.popleft()
            if not q:
                del self._inbound_targets[k]
        for k in list(self._completed_handshakes.keys()):
            if self._completed_handshakes[k] < cutoff:
                del self._completed_handshakes[k]


class ARPSpoofDetector(BaseDetector):
    """Detect genuine ARP reply MAC conflicts while ignoring ARP requests/sweeps."""

    name = "ARP_SPOOF"

    def __init__(
        self,
        gateway_ip: Optional[str] = None,
        local_ip: Optional[str] = None,
        local_mac: Optional[str] = None,
        cfg: Optional[dict] = None,
    ) -> None:
        c = cfg or config.ARP_SPOOF_CONFIG
        self.enabled = bool(c.get("enabled", True))
        self.cooldown_seconds = float(c.get("cooldown_seconds", 300.0))
        self.gateway_ip = gateway_ip
        self.local_ip = local_ip
        self.local_mac = (local_mac or "").lower()
        self._lock = threading.Lock()
        self._ip_to_mac: dict[str, str] = {}
        self._last_alert: dict[tuple[str, str], float] = {}

    def inspect(self, parsed: dict) -> list[dict]:
        if not self.enabled or parsed["protocol"] != "ARP":
            return []

        # Only inspect ARP replies (op=2); ignore ARP requests (op=1) including active ARP sweeps
        arp_op = parsed.get("arp_op")
        if arp_op is not None and arp_op != 2:
            return []

        src_ip = parsed["src_ip"]
        src_mac = (parsed["src_mac"] or "").lower()
        dst_ip = parsed["dst_ip"] or "LAN"
        if not src_ip or src_ip == "0.0.0.0":
            return []
        if not src_mac or src_mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return []

        # Exclude our own host's legitimate ARP frames
        if self.local_ip and self.local_mac and src_ip == self.local_ip and src_mac == self.local_mac:
            return []

        now = float(parsed.get("timestamp") or time.time())
        alerts: list[dict] = []
        with self._lock:
            prev_mac = self._ip_to_mac.get(src_ip)
            if prev_mac is None:
                self._ip_to_mac[src_ip] = src_mac
                return []

            if prev_mac != src_mac:
                # Per-(attacker_mac, victim_ip) cooldown so ongoing spoofs don't spam every 60s
                dedup_pair = (src_mac, dst_ip)
                last_ts = self._last_alert.get(dedup_pair)
                if last_ts is not None and (now - last_ts) < self.cooldown_seconds:
                    return []
                self._last_alert[dedup_pair] = now

                is_gateway = bool(self.gateway_ip and src_ip == self.gateway_ip)
                # Do not silently overwrite gateway MAC so ongoing spoof frames still show conflict.
                if not is_gateway:
                    self._ip_to_mac[src_ip] = src_mac

                if is_gateway:
                    alerts.append(
                        {
                            "type": "ARP_SPOOF",
                            "severity": "CRITICAL",
                            "src": src_ip,
                            "dst": dst_ip,
                            "dedup_key": f"ARP_SPOOF:GW:{src_ip}:{src_mac}:{dst_ip}",
                            "details": (
                                f"Gateway IP {src_ip} MAC conflict: expected {prev_mac}, "
                                f"now claimed by {src_mac}"
                            ),
                            "what_happened": "Another device is pretending to be your router.",
                            "why_it_matters": "Someone on this network may be intercepting your traffic.",
                            "recommended_action": "Disconnect from this Wi-Fi and do not log in to anything.",
                        }
                    )
                else:
                    alerts.append(
                        {
                            "type": "ARP_SPOOF",
                            "severity": "HIGH",
                            "src": src_ip,
                            "dst": dst_ip,
                            "dedup_key": f"ARP_SPOOF:HOST:{src_ip}:{src_mac}:{dst_ip}",
                            "details": f"IP {src_ip} changed MAC from {prev_mac} to {src_mac}",
                            "what_happened": (
                                f"A device on your network changed its hardware identity for IP {src_ip} "
                                f"(from {prev_mac} to {src_mac})."
                            ),
                            "why_it_matters": (
                                "On normal networks a device's hardware address stays steady during a session. "
                                "A sudden switch can mean another device is impersonating it to eavesdrop on traffic."
                            ),
                            "recommended_action": (
                                "Disconnect from this network if you are on public Wi-Fi, or check if a device "
                                "was recently replaced/reconfigured with the same IP address."
                            ),
                        }
                    )

        return alerts


class CleartextCredsDetector(BaseDetector):
    """Detect HTTP POST (port 80) submissions containing credential field names."""

    name = "CLEARTEXT_CREDENTIALS"

    def __init__(self, cfg: Optional[dict] = None) -> None:
        c = cfg or config.CLEARTEXT_CREDS_CONFIG
        self.ports = set(c["ports"])
        self.field_names = set(f.lower() for f in c["field_names"])

    def inspect(self, parsed: dict) -> list[dict]:
        http_post = parsed.get("http_post")
        if not http_post:
            return []
        if parsed.get("dst_port") not in self.ports:
            return []

        fields = http_post.get("fields") or []
        if not fields:
            return []

        host = http_post.get("host") or parsed["dst_ip"]
        path = http_post.get("path") or "/"
        fields_str = ", ".join(fields)

        return [
            {
                "type": "CLEARTEXT_CREDENTIALS",
                "severity": "HIGH",
                "src": parsed["src_ip"],
                "dst": parsed["dst_ip"],
                "dedup_key": f"CLEARTEXT_CREDENTIALS:{parsed['src_ip']}:{host}",
                "details": f"HTTP POST to {host}{path} contained field(s): {fields_str} (values not stored)",
                "what_happened": (
                    f"Device {parsed['src_ip']} sent login or secret form fields ({fields_str}) to "
                    f"{host} over an unencrypted HTTP connection."
                ),
                "why_it_matters": (
                    "Because this website or app used plain HTTP instead of HTTPS, anyone on the same "
                    "Wi-Fi or network path could read the password or token in plain text."
                ),
                "recommended_action": (
                    f"Stop using that login page on {host}, change the password you just entered on a "
                    "secure HTTPS site, and avoid entering credentials on non-HTTPS pages."
                ),
            }
        ]


class MaliciousDNSDetector(BaseDetector):
    """Check DNS queries against blocklist.txt and reload daily."""

    name = "MALICIOUS_DNS"

    def __init__(
        self,
        blocklist_path: str = config.BLOCKLIST_PATH,
        cfg: Optional[dict] = None,
    ) -> None:
        c = cfg or config.MALICIOUS_DNS_CONFIG
        self.blocklist_path = Path(blocklist_path)
        self.reload_seconds = float(c["reload_seconds"])
        self._lock = threading.Lock()
        self._domains: set[str] = set()
        self._last_loaded = 0.0
        self._last_mtime = 0.0
        self.reload_blocklist(force=True)

    def reload_blocklist(self, force: bool = False) -> int:
        """Load domains from blocklist.txt if due for daily reload or file changed."""
        now = time.time()
        try:
            mtime = os.path.getmtime(self.blocklist_path) if self.blocklist_path.exists() else 0.0
        except OSError:
            mtime = 0.0

        if not force:
            if (now - self._last_loaded) < self.reload_seconds and mtime == self._last_mtime:
                return len(self._domains)

        loaded: set[str] = set()
        if self.blocklist_path.exists():
            try:
                with open(self.blocklist_path, "r", encoding="utf-8", errors="ignore") as fh:
                    for raw_line in fh:
                        line = raw_line.strip()
                        if not line or line.startswith("#"):
                            continue
                        # Support both plain domain lines and hostfile format ("127.0.0.1 evil.com")
                        if "#" in line:
                            line = line.split("#", 1)[0].strip()
                        parts = line.split()
                        domain = parts[-1].rstrip(".").lower() if parts else ""
                        if domain and "." in domain and domain not in ("localhost", "localhost.localdomain"):
                            loaded.add(domain)
            except OSError:
                pass

        with self._lock:
            self._domains = loaded
            self._last_loaded = now
            self._last_mtime = mtime
            return len(self._domains)

    @property
    def domain_count(self) -> int:
        with self._lock:
            return len(self._domains)

    def _match_domain(self, query: str) -> Optional[str]:
        q = query.rstrip(".").lower()
        if not q:
            return None
        with self._lock:
            if q in self._domains:
                return q
            labels = q.split(".")
            for idx in range(1, len(labels) - 1):
                parent = ".".join(labels[idx:])
                if parent in self._domains:
                    return parent
        return None

    def inspect(self, parsed: dict) -> list[dict]:
        candidates: list[tuple[str, str]] = []
        for q in parsed.get("dns_queries") or ():
            candidates.append(("DNS", q))
        sni = parsed.get("sni")
        if sni:
            candidates.append(("TLS SNI", sni))

        if not candidates:
            return []

        # Periodic reload check (also picks up updated blocklist.txt automatically)
        self.reload_blocklist(force=False)

        alerts: list[dict] = []
        for source_kind, domain in candidates:
            matched = self._match_domain(domain)
            if not matched:
                continue
            alerts.append(
                {
                    "type": "MALICIOUS_DNS",
                    "severity": "CRITICAL",
                    "src": parsed["src_ip"],
                    "dst": domain,
                    "dedup_key": f"MALICIOUS_DNS:{parsed['src_ip']}:{matched}",
                    "details": f"{source_kind} for '{domain}' matched URLhaus blocklisted domain '{matched}'",
                    "what_happened": "Your device is talking to a known malware server.",
                    "why_it_matters": (
                        f"Device {parsed['src_ip']} contacted '{domain}' ({source_kind}), which is listed on the "
                        "abuse.ch URLhaus malware blocklist."
                    ),
                    "recommended_action": (
                        f"Close any suspicious browser tabs or apps on {parsed['src_ip']}, disconnect from the "
                        "network if unexpected, and run a full antivirus/malware scan."
                    ),
                }
            )
        return alerts


class TrafficSpikeDetector(BaseDetector):
    """Detect a device sending > 5x its 30-second rolling average."""

    name = "TRAFFIC_SPIKE"

    def __init__(self, cfg: Optional[dict] = None) -> None:
        c = cfg or config.TRAFFIC_SPIKE_CONFIG
        self.window_seconds = float(c["window_seconds"])
        self.multiplier = float(c["multiplier"])
        self.min_baseline_bytes = int(c["min_baseline_bytes"])
        self.min_windows = int(c["min_windows"])
        self._lock = threading.Lock()
        # src_ip -> {"bucket": int, "bytes": int, "history": deque[int]}
        self._state: dict[str, dict] = {}

    def inspect(self, parsed: dict) -> list[dict]:
        src_ip = parsed["src_ip"]
        if not src_ip or not is_local_ip(src_ip):
            return []

        ts = parsed["timestamp"]
        size = parsed["size"]
        bucket = int(ts // self.window_seconds)

        alerts: list[dict] = []
        with self._lock:
            st = self._state.get(src_ip)
            if st is None:
                self._state[src_ip] = {
                    "bucket": bucket,
                    "bytes": size,
                    "history": deque(maxlen=10),
                }
                return []

            if bucket > st["bucket"]:
                # Close completed window; clamp extreme spikes out of baseline
                completed_bytes = st["bytes"]
                hist: deque[int] = st["history"]
                if len(hist) >= self.min_windows:
                    avg_prev = sum(hist) / len(hist)
                    if avg_prev >= self.min_baseline_bytes and completed_bytes > avg_prev * self.multiplier:
                        # Keep baseline stable instead of letting a spike poison future averages
                        pass
                    else:
                        hist.append(completed_bytes)
                else:
                    hist.append(completed_bytes)

                # Fill skipped silent buckets with 0 (capped to history maxlen)
                skipped = min(bucket - st["bucket"] - 1, 10)
                for _ in range(skipped):
                    hist.append(0)

                st["bucket"] = bucket
                st["bytes"] = size
            else:
                st["bytes"] += size

            hist = st["history"]
            if len(hist) >= self.min_windows:
                rolling_avg = sum(hist) / len(hist)
                current = st["bytes"]
                if rolling_avg >= self.min_baseline_bytes and current > rolling_avg * self.multiplier:
                    ratio = current / rolling_avg
                    kb_now = current / 1024.0
                    kb_avg = rolling_avg / 1024.0
                    alerts.append(
                        {
                            "type": "TRAFFIC_SPIKE",
                            "severity": "MEDIUM",
                            "src": src_ip,
                            "dst": parsed["dst_ip"] or "external",
                            "dedup_key": f"TRAFFIC_SPIKE:{src_ip}",
                            "details": (
                                f"{src_ip} sent {kb_now:.1f} KB in {int(self.window_seconds)}s "
                                f"({ratio:.1f}x rolling avg of {kb_avg:.1f} KB)"
                            ),
                            "what_happened": (
                                f"Device {src_ip} suddenly uploaded {kb_now:.0f} KB in {int(self.window_seconds)} seconds, "
                                f"which is {ratio:.1f}x higher than its recent average ({kb_avg:.0f} KB)."
                            ),
                            "why_it_matters": (
                                "If you did not just start a large upload, cloud backup, or video call, a sudden "
                                "outbound data surge can mean an app is quietly sending files off your device."
                            ),
                            "recommended_action": (
                                f"Check if {src_ip} is uploading a file, backing up photos, or updating software. "
                                "If nothing explains it, open Task Manager / Activity Monitor to see which app is using the network."
                            ),
                        }
                    )

        return alerts


class ThreatIntelIPDetector(BaseDetector):
    """Check external IPs against the abuse.ch Feodo Tracker IP blocklist."""

    name = "THREAT_INTEL_IP"

    def __init__(
        self,
        feodo_path: str = config.FEODO_BLOCKLIST_PATH,
        cfg: Optional[dict] = None,
    ) -> None:
        c = cfg or config.THREAT_INTEL_CONFIG
        self.feodo_path = Path(feodo_path)
        self.reload_seconds = float(c["refresh_seconds"])
        self._lock = threading.Lock()
        self._ips: set[str] = set()
        self._last_loaded = 0.0
        self._last_mtime = 0.0
        self.reload_ips(force=True)

    def reload_ips(self, force: bool = False) -> int:
        now = time.time()
        try:
            mtime = os.path.getmtime(self.feodo_path) if self.feodo_path.exists() else 0.0
        except OSError:
            mtime = 0.0

        if not force and (now - self._last_loaded) < self.reload_seconds and mtime == self._last_mtime:
            return len(self._ips)

        loaded: set[str] = set()
        if self.feodo_path.exists():
            try:
                with open(self.feodo_path, "r", encoding="utf-8", errors="ignore") as fh:
                    for raw_line in fh:
                        line = raw_line.strip()
                        if not line or line.startswith("#"):
                            continue
                        ip_str = line.split("#", 1)[0].strip()
                        if ip_str:
                            loaded.add(ip_str)
            except OSError:
                pass

        with self._lock:
            self._ips = loaded
            self._last_loaded = now
            self._last_mtime = mtime
            return len(self._ips)

    @property
    def ip_count(self) -> int:
        with self._lock:
            return len(self._ips)

    def inspect(self, parsed: dict) -> list[dict]:
        self.reload_ips(force=False)
        dst_ip = parsed["dst_ip"]
        src_ip = parsed["src_ip"]

        matched_ip = None
        peer_ip = src_ip
        with self._lock:
            if dst_ip and not is_local_ip(dst_ip) and dst_ip in self._ips:
                matched_ip = dst_ip
                peer_ip = src_ip
            elif src_ip and not is_local_ip(src_ip) and src_ip in self._ips:
                matched_ip = src_ip
                peer_ip = dst_ip

        if not matched_ip:
            return []

        return [
            {
                "type": "THREAT_INTEL_IP",
                "severity": "CRITICAL",
                "src": peer_ip or src_ip,
                "dst": matched_ip,
                "dedup_key": f"THREAT_INTEL_IP:{peer_ip}:{matched_ip}",
                "details": f"Traffic matched abuse.ch Feodo Tracker C2 IP {matched_ip}",
                "what_happened": "Your device is talking to a known malware server.",
                "why_it_matters": (
                    f"The IP address {matched_ip} is listed on the abuse.ch Feodo Tracker botnet/malware "
                    "command-and-control blocklist."
                ),
                "recommended_action": (
                    "Disconnect this device from the network immediately and run a full antivirus/malware scan."
                ),
            }
        ]


class BeaconingDetector(BaseDetector):
    """Detect periodic C2-style callbacks (8+ connections, interval std < 10% of mean, mean 5s-10m)."""

    name = "BEACONING"

    def __init__(self, cfg: Optional[dict] = None) -> None:
        c = cfg or config.BEACONING_CONFIG
        self.min_connections = int(c["min_connections"])
        self.max_cv = float(c["max_cv"])
        self.min_mean_seconds = float(c["min_mean_seconds"])
        self.max_mean_seconds = float(c["max_mean_seconds"])
        self.max_timestamps = int(c["max_timestamps_per_flow"])
        self.allowlist_ports = set(c["allowlist_ports"])
        self.allowlist_domains = tuple(d.lower() for d in c["allowlist_domains"])
        self.allowlist_orgs = set(c["allowlist_orgs"])
        self._lock = threading.Lock()
        self._flows: dict[tuple[str, str, int], deque[float]] = defaultdict(
            lambda: deque(maxlen=self.max_timestamps)
        )

    def _is_allowlisted(self, dst_ip: str, dst_port: int, domain: str) -> bool:
        if dst_port in self.allowlist_ports:
            return True
        dl = (domain or "").lower()
        if dl and any(dl == a or dl.endswith("." + a) for a in self.allowlist_domains):
            return True
        org = lookup_external_org(dst_ip, dl)
        if org in self.allowlist_orgs:
            return True
        return False

    def inspect(self, parsed: dict) -> list[dict]:
        src_ip = parsed["src_ip"]
        dst_ip = parsed["dst_ip"]
        dst_port = parsed["dst_port"]
        proto = parsed["protocol"]
        if not src_ip or not dst_ip or dst_port is None:
            return []
        if not is_valid_unicast_ip(dst_ip):
            return []
        if not is_local_ip(src_ip) or is_local_ip(dst_ip):
            return []
        if proto not in ("TCP", "UDP", "HTTP", "HTTPS", "DNS"):
            return []

        # Only count connection-initiation frames for TCP (SYN without ACK)
        flags = parsed.get("tcp_flags", "")
        if proto in ("TCP", "HTTP", "HTTPS") and flags and ("S" not in flags or "A" in flags):
            return []

        domain = (
            parsed["dns_queries"][0]
            if parsed.get("dns_queries")
            else (parsed.get("sni") or parsed.get("sni_cached") or "")
        )
        if self._is_allowlisted(dst_ip, dst_port, domain):
            return []

        ts = parsed["timestamp"]
        key = (src_ip, dst_ip, dst_port)

        with self._lock:
            q = self._flows[key]
            # Ignore duplicate sub-second retransmits
            if q and (ts - q[-1]) < 1.0:
                return []
            q.append(ts)
            if len(q) < self.min_connections:
                return []
            times = list(q)

        intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
        mean_iv = sum(intervals) / len(intervals)
        if mean_iv < self.min_mean_seconds or mean_iv > self.max_mean_seconds:
            return []

        variance = sum((iv - mean_iv) ** 2 for iv in intervals) / len(intervals)
        std_dev = math.sqrt(variance)
        cv = std_dev / mean_iv if mean_iv > 0 else 1.0
        if cv >= self.max_cv:
            return []

        dest_label = domain or dst_ip
        return [
            {
                "type": "BEACONING",
                "severity": "MEDIUM",
                "src": src_ip,
                "dst": dest_label,
                "dedup_key": f"BEACONING:{src_ip}:{dst_ip}:{dst_port}",
                "details": (
                    f"{len(times)} periodic connections from {src_ip} to {dest_label}:{dst_port} "
                    f"(mean={mean_iv:.1f}s, std={std_dev:.2f}s, cv={cv*100:.1f}%)"
                ),
                "what_happened": "Possible beaconing / C2 callback",
                "why_it_matters": (
                    f"Device {src_ip} is contacting {dest_label} on port {dst_port} on a strict repeating "
                    f"timer every ~{mean_iv:.0f} seconds, which can indicate malware checking in for commands."
                ),
                "recommended_action": (
                    f"Check which application on {src_ip} is connecting to {dest_label}:{dst_port} in the "
                    "App Activity panel. If unfamiliar, close the app and run a malware scan."
                ),
            }
        ]


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


class DNSTunnelingDetector(BaseDetector):
    """Detect DNS tunneling / DGA via label length, SLD entropy, or subdomain burst."""

    name = "DNS_TUNNELING"

    def __init__(self, cfg: Optional[dict] = None) -> None:
        c = cfg or config.DNS_TUNNELING_CONFIG
        self.max_label_length = int(c["max_label_length"])
        self.entropy_threshold = float(c["entropy_threshold"])
        self.entropy_min_length = int(c["entropy_min_length"])
        self.unique_subdomains_threshold = int(c["unique_subdomains_threshold"])
        self.window_seconds = float(c["window_seconds"])
        self.allowlist_domains = tuple(d.lower() for d in c.get("allowlist_domains", ()))
        self.allowlist_prefixes = tuple(p.lower() for p in c.get("allowlist_prefixes", ()))
        self._lock = threading.Lock()
        # (src_ip, parent_domain) -> deque[(ts, full_domain)]
        self._subdomains: dict[tuple[str, str], deque[tuple[float, str]]] = defaultdict(deque)
        # (src_ip, domain) -> last_https_ts (suppresses DNS_TUNNELING when followed by HTTPS)
        self._https_seen: dict[tuple[str, str], float] = {}
        # (src_ip, domain) -> first_long_label_ts (require repeat pure-DNS without HTTPS)
        self._pending_long_dns: dict[tuple[str, str], float] = {}

    def _is_allowlisted(self, domain: str) -> bool:
        if any(domain == a or domain.endswith("." + a) for a in self.allowlist_domains):
            return True
        if any(p in domain for p in self.allowlist_prefixes):
            return True
        return False

    def inspect(self, parsed: dict) -> list[dict]:
        src_ip = parsed["src_ip"]
        ts = parsed["timestamp"]

        # Record legitimate HTTPS follow-up traffic for resolved domains
        sni = (parsed.get("sni") or parsed.get("sni_cached") or "").rstrip(".").lower()
        if sni and (parsed["protocol"] == "HTTPS" or parsed.get("dst_port") == 443):
            with self._lock:
                self._https_seen[(src_ip, sni)] = ts
                self._pending_long_dns.pop((src_ip, sni), None)

        queries = parsed.get("dns_queries")
        if not queries:
            return []

        cutoff = ts - self.window_seconds
        alerts: list[dict] = []

        for raw_domain in queries:
            domain = raw_domain.rstrip(".").lower()
            if not domain or domain.endswith(".local") or domain.endswith(".arpa"):
                continue
            if self._is_allowlisted(domain):
                continue
            with self._lock:
                https_ts = self._https_seen.get((src_ip, domain), 0.0)
            if https_ts and (ts - https_ts) <= 120.0:
                continue

            labels = [lbl for lbl in domain.split(".") if lbl]
            if len(labels) < 2:
                continue

            longest_label = max(labels, key=len)
            sld = labels[-2]
            sld_entropy = _shannon_entropy(sld)
            parent = ".".join(labels[-2:])

            reasons: list[str] = []
            has_long_label = len(longest_label) > self.max_label_length
            has_high_entropy = len(sld) > self.entropy_min_length and sld_entropy > self.entropy_threshold
            if has_long_label:
                reasons.append(f"long label ({len(longest_label)} chars > {self.max_label_length})")
            if has_high_entropy:
                reasons.append(f"high SLD entropy ({sld_entropy:.2f} > {self.entropy_threshold}, len={len(sld)})")

            unique_count = 0
            if len(labels) >= 3:
                with self._lock:
                    q = self._subdomains[(src_ip, parent)]
                    q.append((ts, domain))
                    while q and q[0][0] < cutoff:
                        q.popleft()
                    unique_count = len({d for _, d in q})
                if unique_count > self.unique_subdomains_threshold:
                    reasons.append(f"{unique_count} unique subdomains of {parent} in {int(self.window_seconds)}s")

            if not reasons:
                continue

            # If only flagged for a long subdomain (not DGA entropy or subdomain burst),
            # wait for a repeat DNS query without an intervening HTTPS connection.
            if has_long_label and not has_high_entropy and unique_count <= self.unique_subdomains_threshold:
                with self._lock:
                    first_ts = self._pending_long_dns.get((src_ip, domain))
                    if first_ts is None or (ts - first_ts) > self.window_seconds:
                        self._pending_long_dns[(src_ip, domain)] = ts
                        continue

            alerts.append(
                {
                    "type": "DNS_TUNNELING",
                    "severity": "MEDIUM",
                    "src": src_ip,
                    "dst": domain,
                    "dedup_key": f"DNS_TUNNELING:{src_ip}:{parent}",
                    "details": (
                        f"Suspicious DNS query '{domain}' (SLD entropy={sld_entropy:.2f}): "
                        + "; ".join(reasons)
                    ),
                    "what_happened": (
                        f"Device {src_ip} made an unusual DNS lookup ('{domain}') that looks randomly "
                        "generated or encoded to hide data inside DNS requests."
                    ),
                    "why_it_matters": (
                        "Malware uses randomly generated domain names (DGA) or oversized DNS queries (DNS tunneling) "
                        "to sneak data out or locate hidden command servers."
                    ),
                    "recommended_action": (
                        f"Check which app on {src_ip} is generating these lookups and run an antivirus/malware scan."
                    ),
                }
            )

        return alerts


class DetectorManager:
    """Runs all active detectors and forwards alerts into AlertStore."""

    def __init__(
        self,
        gateway_ip: Optional[str],
        alert_store,
        local_ip: Optional[str] = None,
        local_mac: Optional[str] = None,
    ) -> None:
        self.port_scan = PortScanDetector()
        self.arp_spoof = ARPSpoofDetector(
            gateway_ip=gateway_ip,
            local_ip=local_ip,
            local_mac=local_mac,
        )
        self.cleartext_creds = CleartextCredsDetector()
        self.malicious_dns = MaliciousDNSDetector()
        self.threat_intel_ip = ThreatIntelIPDetector()
        self.traffic_spike = TrafficSpikeDetector()
        self.beaconing = BeaconingDetector()
        self.dns_tunneling = DNSTunnelingDetector()
        self.detectors: list[BaseDetector] = [
            self.port_scan,
            self.arp_spoof,
            self.cleartext_creds,
            self.malicious_dns,
            self.threat_intel_ip,
            self.traffic_spike,
            self.beaconing,
            self.dns_tunneling,
        ]
        self.alert_store = alert_store
        self.last_feed_refresh = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def reload_feeds(self) -> dict:
        urlhaus_cnt = self.malicious_dns.reload_blocklist(force=True)
        feodo_cnt = self.threat_intel_ip.reload_ips(force=True)
        self.last_feed_refresh = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return {
            "feeds_loaded": int(urlhaus_cnt > 0) + int(feodo_cnt > 0),
            "feodo_count": feodo_cnt,
            "urlhaus_count": urlhaus_cnt,
            "total_entries": urlhaus_cnt + feodo_cnt,
            "last_updated": self.last_feed_refresh,
        }

    def get_threat_intel_status(self) -> dict:
        feodo_cnt = self.threat_intel_ip.ip_count
        urlhaus_cnt = self.malicious_dns.domain_count
        return {
            "feeds_loaded": int(feodo_cnt > 0) + int(urlhaus_cnt > 0),
            "total_feeds": 2,
            "feodo_count": feodo_cnt,
            "urlhaus_count": urlhaus_cnt,
            "total_entries": feodo_cnt + urlhaus_cnt,
            "last_updated": self.last_feed_refresh,
        }

    def inspect_packet(self, parsed: dict) -> list[dict]:
        """Run all detectors on a parsed packet; return newly persisted alerts."""
        saved_alerts: list[dict] = []
        for det in self.detectors:
            try:
                triggered = det.inspect(parsed)
            except Exception:
                continue
            for alert in triggered:
                parsed["alert_flagged"] = True
                saved = self.alert_store.record_alert(alert)
                if saved is not None:
                    saved_alerts.append(saved)
        return saved_alerts
