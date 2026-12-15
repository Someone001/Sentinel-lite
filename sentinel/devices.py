"""Live LAN device discovery, OUI vendor lookup, and non-blocking rDNS."""

from __future__ import annotations

import ipaddress
import logging
import queue
import socket
import threading
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Callable, Optional

import psutil
import config

logger = logging.getLogger("sentinel.devices")

# Compact built-in OUI prefix -> vendor table (first 3 MAC bytes, uppercase XX:XX:XX)
OUI_VENDORS: dict[str, str] = {
    "00:00:0C": "Cisco",
    "00:01:42": "Cisco",
    "00:05:69": "VMware",
    "00:0C:29": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
    "00:16:3E": "Xen / Virtual",
    "00:1A:11": "Google",
    "00:1B:63": "Apple",
    "00:1C:42": "Parallels",
    "00:1D:D8": "Microsoft",
    "00:1E:C2": "Apple",
    "00:21:6A": "Intel",
    "00:22:48": "Microsoft",
    "00:23:12": "Apple",
    "00:24:D7": "Intel",
    "00:25:00": "Apple",
    "00:26:BB": "Apple",
    "00:50:56": "VMware",
    "00:E0:4C": "Realtek",
    "04:D9:F5": "ASUS",
    "08:00:27": "VirtualBox",
    "0C:9D:92": "ASUS",
    "10:BF:48": "ASUS",
    "14:DD:A9": "ASUS",
    "18:31:BF": "ASUS",
    "18:FE:34": "Espressif",
    "1C:1B:0D": "Giga-Byte",
    "1C:69:7A": "EliteGroup",
    "20:DF:B9": "Google",
    "24:0A:C4": "Espressif",
    "24:5E:BE": "QNAP",
    "28:CF:E9": "Apple",
    "2C:F0:5D": "Micro-Star",
    "30:AE:A4": "Espressif",
    "34:97:F6": "ASUS",
    "38:F9:D3": "Apple",
    "3C:22:FB": "Apple",
    "3C:5A:B4": "Google",
    "40:B0:76": "ASUS",
    "44:65:0D": "Amazon",
    "48:2C:A0": "Xiaomi",
    "48:A4:72": "Intel",
    "4C:CC:6A": "Micro-Star",
    "50:C7:BF": "TP-Link",
    "52:54:00": "QEMU / KVM",
    "54:BF:64": "Dell",
    "58:EF:68": "Belkin / Linksys",
    "5C:CF:7F": "Espressif",
    "60:01:94": "Espressif",
    "60:A4:4C": "ASUS",
    "64:16:66": "Nest / Google",
    "68:54:FD": "Amazon",
    "6C:2B:59": "Dell",
    "70:85:C2": "ASRock",
    "74:DA:38": "Edimax",
    "78:4F:43": "Apple",
    "7C:2F:80": "Gigaset",
    "80:7D:3A": "Espressif",
    "84:3A:4B": "Intel",
    "88:71:B1": "ARRIS",
    "8C:85:90": "Apple",
    "90:9F:33": "D-Link",
    "94:E9:79": "Liteon / Realtek",
    "98:DA:C4": "TP-Link",
    "9C:B6:D0": "Rivet / Killer",
    "A0:99:9B": "Apple",
    "A4:5E:60": "Apple",
    "A4:83:E7": "Apple",
    "A8:5E:45": "ASUS",
    "AC:84:C6": "TP-Link",
    "B0:BE:76": "TP-Link",
    "B4:2E:99": "Giga-Byte",
    "B8:27:EB": "Raspberry Pi",
    "BC:5F:F4": "ASRock",
    "C0:25:E9": "TP-Link",
    "C4:E9:84": "TP-Link",
    "C8:2A:14": "Apple",
    "CC:2D:E0": "Routerboard / MikroTik",
    "D0:50:99": "ASRock",
    "D4:3D:7E": "Micro-Star",
    "D8:3A:DD": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E0:D5:5E": "Giga-Byte",
    "E4:5F:01": "Raspberry Pi",
    "E8:48:B8": "TP-Link",
    "E8:6F:38": "Chongqing Fugui / Realtek",
    "EC:08:6B": "TP-Link",
    "F0:18:98": "Apple",
    "F4:F5:D8": "Google",
    "F8:FF:C2": "Apple",
    "FC:EC:DA": "Ubiquiti",
}


def lookup_vendor(mac: str) -> str:
    """Return vendor name from the first 3 bytes of a MAC address."""
    if not mac:
        return "Unknown"
    clean = mac.strip().upper().replace("-", ":")
    parts = clean.split(":")
    if len(parts) < 3:
        return "Unknown"
    prefix = ":".join(p.zfill(2) for p in parts[:3])
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    # Locally administered bit check (second hex digit in 2, 6, A, E)
    if len(parts[0]) == 2 and parts[0][1] in ("2", "6", "A", "E"):
        return "Private / Randomized MAC"
    return "Unknown"


def is_valid_unicast_ip(ip: str) -> bool:
    """Return True if ip is a concrete unicast address (not broadcast/multicast/unspecified)."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_multicast or addr.is_unspecified:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        if str(addr) == "255.255.255.255" or str(addr).endswith(".255"):
            return False
    return True


def is_local_ip(ip: str) -> bool:
    """Return True ONLY for IPv4 private addresses (10.x, 192.168.x, 172.16-31.x)."""
    if not is_valid_unicast_ip(ip):
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    return addr.is_private


ORG_CIDRS: list[tuple[ipaddress.IPv4Network, str]] = [
    (ipaddress.ip_network("8.8.8.0/24"), "Google"),
    (ipaddress.ip_network("8.8.4.0/24"), "Google"),
    (ipaddress.ip_network("142.250.0.0/15"), "Google"),
    (ipaddress.ip_network("172.217.0.0/16"), "Google"),
    (ipaddress.ip_network("216.58.0.0/16"), "Google"),
    (ipaddress.ip_network("74.125.0.0/16"), "Google"),
    (ipaddress.ip_network("1.1.1.0/24"), "Cloudflare"),
    (ipaddress.ip_network("1.0.0.0/24"), "Cloudflare"),
    (ipaddress.ip_network("104.16.0.0/12"), "Cloudflare"),
    (ipaddress.ip_network("172.64.0.0/13"), "Cloudflare"),
    (ipaddress.ip_network("13.64.0.0/11"), "Microsoft"),
    (ipaddress.ip_network("20.0.0.0/11"), "Microsoft"),
    (ipaddress.ip_network("40.64.0.0/10"), "Microsoft"),
    (ipaddress.ip_network("52.96.0.0/12"), "Microsoft"),
    (ipaddress.ip_network("204.79.197.0/24"), "Microsoft"),
    (ipaddress.ip_network("3.0.0.0/8"), "Amazon"),
    (ipaddress.ip_network("13.32.0.0/15"), "Amazon"),
    (ipaddress.ip_network("18.0.0.0/8"), "Amazon"),
    (ipaddress.ip_network("52.0.0.0/11"), "Amazon"),
    (ipaddress.ip_network("54.0.0.0/8"), "Amazon"),
    (ipaddress.ip_network("99.84.0.0/16"), "Amazon"),
    (ipaddress.ip_network("31.13.24.0/21"), "Meta"),
    (ipaddress.ip_network("31.13.64.0/18"), "Meta"),
    (ipaddress.ip_network("157.240.0.0/16"), "Meta"),
    (ipaddress.ip_network("179.60.192.0/22"), "Meta"),
    (ipaddress.ip_network("17.0.0.0/8"), "Apple"),
    (ipaddress.ip_network("23.0.0.0/12"), "Akamai"),
    (ipaddress.ip_network("104.64.0.0/10"), "Akamai"),
    (ipaddress.ip_network("151.101.0.0/16"), "Fastly"),
    (ipaddress.ip_network("199.232.0.0/16"), "Fastly"),
    (ipaddress.ip_network("140.82.112.0/20"), "GitHub"),
]

DOMAIN_ORG_HINTS: tuple[tuple[str, str], ...] = (
    ("1e100.net", "Google"),
    ("google", "Google"),
    ("gstatic", "Google"),
    ("youtube", "Google"),
    ("amazonaws", "Amazon"),
    ("cloudfront", "Amazon"),
    ("amazon", "Amazon"),
    ("microsoft", "Microsoft"),
    ("azure", "Microsoft"),
    ("office", "Microsoft"),
    ("live.com", "Microsoft"),
    ("msn.com", "Microsoft"),
    ("cloudflare", "Cloudflare"),
    ("fbcdn", "Meta"),
    ("facebook", "Meta"),
    ("instagram", "Meta"),
    ("whatsapp", "Meta"),
    ("apple", "Apple"),
    ("icloud", "Apple"),
    ("akamai", "Akamai"),
    ("fastly", "Fastly"),
    ("github", "GitHub"),
)


def lookup_external_org(ip: str, domain: str = "") -> str:
    """Resolve an external IP + optional domain into a clean organization or short domain label."""
    if domain:
        dl = domain.lower()
        for hint, org in DOMAIN_ORG_HINTS:
            if hint in dl:
                return org
    try:
        addr = ipaddress.ip_address(ip)
        if isinstance(addr, ipaddress.IPv4Address):
            for net, org in ORG_CIDRS:
                if addr in net:
                    return org
    except ValueError:
        pass
    if domain:
        parts = domain.strip(".").split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return domain
    return "OTHER"


def _query_netbios_name(ip: str, timeout: float = 0.35) -> str:
    """Send a single UDP/137 NetBIOS NBSTAT query to resolve a LAN device name."""
    query = (
        b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (ip, 137))
            data, _ = sock.recvfrom(1024)
        if len(data) < 57:
            return ""
        num_names = data[56]
        offset = 57
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            raw_name = data[offset : offset + 15]
            name_type = data[offset + 15]
            flags = int.from_bytes(data[offset + 16 : offset + 18], "big")
            offset += 18
            is_group = bool(flags & 0x8000)
            if not is_group and name_type in (0x00, 0x20):
                clean = raw_name.decode("ascii", errors="ignore").strip()
                if clean:
                    return clean
    except Exception:
        pass
    return ""


def get_local_subnet_cidr(local_ip: Optional[str]) -> Optional[str]:
    """Derive the local IPv4 subnet CIDR (e.g. 192.168.1.0/24) from local_ip and netmask."""
    if not local_ip or not is_local_ip(local_ip):
        return None
    netmask = None
    try:
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address == local_ip and addr.netmask:
                    netmask = addr.netmask
                    break
            if netmask:
                break
    except Exception:
        netmask = None
    try:
        if netmask:
            return str(ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False))
        return str(ipaddress.IPv4Network(f"{local_ip}/24", strict=False))
    except ValueError:
        return None


class DeviceTracker:
    """Thread-safe tracker for LAN devices, external destinations, and rDNS."""

    def __init__(
        self,
        local_ip: Optional[str] = None,
        local_mac: Optional[str] = None,
        gateway_ip: Optional[str] = None,
        iface_name: Optional[str] = None,
        on_new_device: Optional[Callable[[dict], None]] = None,
        enable_arp_sweep: bool = True,
    ) -> None:
        self.local_ip = local_ip
        self.local_mac = (local_mac or "").lower()
        self.gateway_ip = gateway_ip
        self.iface_name = iface_name
        self.on_new_device = on_new_device
        self.started_at = time.time()

        self._lock = threading.Lock()
        self._devices: dict[str, dict] = {}
        self._mac_to_ip: dict[str, str] = {}
        self._external: dict[str, dict] = {}
        self._rdns_cache: dict[str, str] = {}
        self._rdns_pending: set[str] = set()
        self._rdns_queue: queue.Queue[str] = queue.Queue(maxsize=512)
        self._stop_event = threading.Event()
        self._rdns_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="RDNSLookup")

        # Pre-seed local host and gateway so they are not flagged as NEW DEVICE
        if local_ip and is_local_ip(local_ip):
            self._seed_device(local_ip, self.local_mac, is_local=True, is_gateway=False)
        if gateway_ip and is_local_ip(gateway_ip):
            self._seed_device(gateway_ip, "", is_local=False, is_gateway=True)

        self._workers: list[threading.Thread] = []
        for idx in range(2):
            t = threading.Thread(
                target=self._rdns_worker,
                name=f"SentinelRDNS-{idx}",
                daemon=True,
            )
            t.start()
            self._workers.append(t)

        self._arp_thread: Optional[threading.Thread] = None
        if enable_arp_sweep and local_ip and is_local_ip(local_ip):
            self._arp_thread = threading.Thread(
                target=self._arp_sweep_loop,
                name="SentinelARPSweep",
                daemon=True,
            )
            self._arp_thread.start()

    def _seed_device(self, ip: str, mac: str, is_local: bool, is_gateway: bool) -> None:
        now = time.time()
        vendor = lookup_vendor(mac) if mac else ("Gateway" if is_gateway else "Unknown")
        self._devices[ip] = {
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "hostname": "",
            "first_seen": now,
            "last_seen": now,
            "last_traffic": 0.0,
            "first_seen_str": datetime.fromtimestamp(now).strftime("%H:%M:%S"),
            "last_seen_str": datetime.fromtimestamp(now).strftime("%H:%M:%S"),
            "bytes_in": 0,
            "bytes_out": 0,
            "packets_in": 0,
            "packets_out": 0,
            "is_new": False,
            "is_local": is_local,
            "is_gateway": is_gateway,
            "destinations": Counter(),
            "protocols": Counter(),
            "bw_window": deque(maxlen=1500),
            "bw_in_window": deque(maxlen=1500),
            "bw_out_window": deque(maxlen=1500),
        }
        if mac and not is_gateway:
            self._mac_to_ip[mac] = ip
        self._enqueue_rdns(ip)

    def stop(self) -> None:
        self._stop_event.set()
        self._rdns_pool.shutdown(wait=False)

    def _arp_sweep_loop(self) -> None:
        """Run an active ARP sweep across the local subnet every ARP_SWEEP_INTERVAL_SEC seconds."""
        # Brief initial delay so runtime/SocketIO listeners are ready
        if self._stop_event.wait(1.0):
            return
        while not self._stop_event.is_set():
            try:
                self.run_arp_sweep_once()
            except Exception as exc:
                logger.debug("ARP sweep error: %s", exc)
            if self._stop_event.wait(config.ARP_SWEEP_INTERVAL_SEC):
                break

    def run_arp_sweep_once(self) -> list[tuple[str, str]]:
        """Execute a single Scapy ARP broadcast sweep on the local subnet and merge results."""
        cidr = get_local_subnet_cidr(self.local_ip)
        if not cidr:
            return []
        from scapy.all import ARP, Ether, srp  # local import to avoid circularity

        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
        kwargs: dict = {"timeout": 2, "verbose": False}
        if self.iface_name:
            kwargs["iface"] = self.iface_name
        ans, _ = srp(pkt, **kwargs)
        results: list[tuple[str, str]] = []
        for _sent, recv in ans:
            ip = str(getattr(recv, "psrc", "") or "").strip()
            mac = str(getattr(recv, "hwsrc", "") or "").strip().lower()
            if ip and mac:
                results.append((ip, mac))
        if results:
            self.merge_arp_sweep(results)
        return results

    def merge_arp_sweep(self, results: list[tuple[str, str]]) -> list[dict]:
        """Merge active ARP sweep (ip, mac) pairs into the device table without fabricating traffic."""
        now = time.time()
        now_str = datetime.fromtimestamp(now).strftime("%H:%M:%S")
        new_payloads: list[dict] = []

        with self._lock:
            for ip, mac in results:
                if not is_local_ip(ip):
                    continue
                clean_mac = mac.strip().lower() if mac else ""
                existed = ip in self._devices or (clean_mac and clean_mac in self._mac_to_ip)
                dev = self._get_or_create_by_ip_or_mac_locked(ip, clean_mac, now, now_str)
                dev["last_seen"] = now
                dev["last_seen_str"] = now_str
                if not existed and dev["is_new"]:
                    new_payloads.append(self._serialize_device(dev, now=now))

        if self.on_new_device:
            for payload in new_payloads:
                try:
                    self.on_new_device(payload)
                except Exception:
                    pass
        return new_payloads

    def _enqueue_rdns(self, ip: str) -> None:
        if ip in self._rdns_cache or ip in self._rdns_pending:
            return
        if len(self._rdns_cache) >= config.RDNS_CACHE_MAX:
            return
        self._rdns_pending.add(ip)
        try:
            self._rdns_queue.put_nowait(ip)
        except queue.Full:
            self._rdns_pending.discard(ip)

    def _rdns_worker(self) -> None:
        """Resolve hostnames asynchronously with a short timeout."""
        while not self._stop_event.is_set():
            try:
                ip = self._rdns_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            hostname = ""
            try:
                fut = self._rdns_pool.submit(socket.gethostbyaddr, ip)
                hostname = fut.result(timeout=config.RDNS_TIMEOUT_SEC)[0]
            except Exception:
                hostname = ""

            if not hostname and is_local_ip(ip):
                hostname = _query_netbios_name(ip, timeout=0.35)

            with self._lock:
                self._rdns_cache[ip] = hostname
                self._rdns_pending.discard(ip)
                if ip in self._devices and hostname:
                    self._devices[ip]["hostname"] = hostname
                if ip in self._external and hostname and not self._external[ip]["domain"]:
                    self._external[ip]["domain"] = hostname

    def observe_packet(self, parsed: dict) -> Optional[dict]:
        """Update device and external endpoint statistics from a parsed packet."""
        src_ip = parsed["src_ip"]
        dst_ip = parsed["dst_ip"]
        size = parsed["size"]
        src_mac = parsed["src_mac"]
        dst_mac = parsed["dst_mac"]
        now = parsed["timestamp"]
        now_str = datetime.fromtimestamp(now).strftime("%H:%M:%S")
        dns_domain = (
            parsed["dns_queries"][0]
            if parsed.get("dns_queries")
            else (parsed.get("sni") or parsed.get("sni_cached") or "")
        )

        new_device_payload: Optional[dict] = None

        with self._lock:
            src_valid = is_valid_unicast_ip(src_ip)
            dst_valid = is_valid_unicast_ip(dst_ip)
            src_local = is_local_ip(src_ip)
            dst_local = is_local_ip(dst_ip)

            # Update source LAN device (IPv4 private only, deduplicated by MAC)
            is_arp_broadcast = (
                parsed.get("protocol") == "ARP"
                and (not dst_mac or dst_mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"))
            )
            is_real_traffic = parsed.get("protocol") != "ARP"

            if src_valid and src_local and not str(src_ip).endswith(".0"):
                dev = self._get_or_create_by_ip_or_mac_locked(src_ip, src_mac, now, now_str)
                if dev["is_new"] and dev["packets_out"] == 0 and dev["packets_in"] == 0:
                    new_device_payload = self._serialize_device(dev, now=now)
                dev["last_seen"] = now
                dev["last_seen_str"] = now_str
                if is_real_traffic:
                    dev["last_traffic"] = now
                dev["bytes_out"] += size
                dev["packets_out"] += 1
                dev["protocols"][parsed["protocol"]] += 1
                dev["bw_window"].append((now, size))
                dev["bw_out_window"].append((now, size))
                if dst_valid and dst_ip != src_ip and not is_arp_broadcast:
                    dest_label = dns_domain or lookup_external_org(dst_ip, dns_domain)
                    if dest_label == "OTHER":
                        dest_label = dst_ip
                    dev["destinations"][dest_label] += size

            # Update destination LAN device (skip ARP broadcast who-has targets so sweeps don't create phantom hosts)
            if dst_valid and dst_local and not is_arp_broadcast and not str(dst_ip).endswith(".0"):
                in_mac = dst_mac if (dst_mac and dst_mac != "ff:ff:ff:ff:ff:ff" and not dst_mac.startswith("01:00:5e")) else ""
                dev = self._get_or_create_by_ip_or_mac_locked(dst_ip, in_mac, now, now_str)
                if new_device_payload is None and dev["is_new"] and dev["packets_out"] == 0 and dev["packets_in"] == 0:
                    new_device_payload = self._serialize_device(dev, now=now)
                dev["last_seen"] = now
                dev["last_seen_str"] = now_str
                if is_real_traffic:
                    dev["last_traffic"] = now
                dev["bytes_in"] += size
                dev["packets_in"] += 1
                dev["protocols"][parsed["protocol"]] += 1
                dev["bw_window"].append((now, size))
                dev["bw_in_window"].append((now, size))

            # Update external IPv4 destination tracking (ignore IPv6/multicast/loopback)
            if src_valid and not src_local:
                try:
                    s_addr = ipaddress.ip_address(src_ip)
                    if isinstance(s_addr, ipaddress.IPv4Address) and not s_addr.is_loopback:
                        self._touch_external_locked(src_ip, size, inbound=True, now=now, domain="")
                except ValueError:
                    pass
            if dst_valid and not dst_local:
                try:
                    d_addr = ipaddress.ip_address(dst_ip)
                    if isinstance(d_addr, ipaddress.IPv4Address) and not d_addr.is_loopback:
                        self._touch_external_locked(dst_ip, size, inbound=False, now=now, domain=dns_domain)
                except ValueError:
                    pass

        if new_device_payload and self.on_new_device:
            try:
                self.on_new_device(new_device_payload)
            except Exception:
                pass

        return new_device_payload

    def _get_or_create_by_ip_or_mac_locked(self, ip: str, mac: str, now: float, now_str: str) -> dict:
        dev = self._devices.get(ip)
        if dev is not None:
            self._update_mac_locked(dev, mac)
            return dev

        clean_mac = mac if (mac and mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")) else ""
        if clean_mac and clean_mac in self._mac_to_ip:
            existing_ip = self._mac_to_ip[clean_mac]
            existing = self._devices.get(existing_ip)
            if existing is not None and not existing["is_gateway"]:
                return existing

        dev = self._create_device_locked(ip, clean_mac, now, now_str)
        if clean_mac and not dev["is_gateway"]:
            self._mac_to_ip[clean_mac] = ip
        return dev

    def _create_device_locked(self, ip: str, mac: str, now: float, now_str: str) -> dict:
        vendor = lookup_vendor(mac)
        cached_host = self._rdns_cache.get(ip, "")
        is_gw = bool(self.gateway_ip and ip == self.gateway_ip)
        is_loc = bool(self.local_ip and ip == self.local_ip)
        dev = {
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "hostname": cached_host,
            "first_seen": now,
            "last_seen": now,
            "last_traffic": 0.0,
            "first_seen_str": now_str,
            "last_seen_str": now_str,
            "bytes_in": 0,
            "bytes_out": 0,
            "packets_in": 0,
            "packets_out": 0,
            "is_new": not (is_gw or is_loc),
            "is_local": is_loc,
            "is_gateway": is_gw,
            "destinations": Counter(),
            "protocols": Counter(),
            "bw_window": deque(maxlen=1500),
            "bw_in_window": deque(maxlen=1500),
            "bw_out_window": deque(maxlen=1500),
        }
        self._devices[ip] = dev
        self._enqueue_rdns(ip)
        return dev

    def _update_mac_locked(self, dev: dict, mac: str) -> None:
        if mac and mac != "00:00:00:00:00:00" and mac != "ff:ff:ff:ff:ff:ff":
            if dev["mac"] != mac:
                dev["mac"] = mac
                dev["vendor"] = lookup_vendor(mac)

    def _touch_external_locked(self, ip: str, size: int, inbound: bool, now: float, domain: str) -> None:
        ext = self._external.get(ip)
        if ext is None:
            ext = {
                "ip": ip,
                "domain": domain or self._rdns_cache.get(ip, ""),
                "bytes": 0,
                "packets": 0,
                "last_seen": now,
            }
            self._external[ip] = ext
            self._enqueue_rdns(ip)
        elif domain and not ext["domain"]:
            ext["domain"] = domain
        ext["bytes"] += size
        ext["packets"] += 1
        ext["last_seen"] = now

    @staticmethod
    def _serialize_device(dev: dict, now: Optional[float] = None) -> dict:
        if now is None:
            now = time.time()
        top_dests = [
            {"target": k, "bytes": v}
            for k, v in dev["destinations"].most_common(8)
        ]
        last_traffic = float(dev.get("last_traffic", 0.0) or 0.0)
        has_traffic = (dev["bytes_in"] + dev["bytes_out"]) > 0
        is_idle = (not has_traffic) or ((now - last_traffic) > config.STALE_NODE_SEC)

        rate_window = 5.0
        cutoff = now - rate_window
        bw_in = dev.get("bw_in_window")
        bw_out = dev.get("bw_out_window")
        in_bps = 0.0
        out_bps = 0.0
        if bw_in is not None:
            while bw_in and bw_in[0][0] < cutoff:
                bw_in.popleft()
            in_bps = sum(b for _, b in bw_in) / rate_window
        if bw_out is not None:
            while bw_out and bw_out[0][0] < cutoff:
                bw_out.popleft()
            out_bps = sum(b for _, b in bw_out) / rate_window

        if dev["is_gateway"]:
            display_name = dev["hostname"] or "ROUTER / GATEWAY"
        elif dev["is_local"]:
            display_name = "THIS PC (you)"
        elif dev["hostname"]:
            display_name = dev["hostname"]
        elif dev["vendor"] and dev["vendor"] != "Unknown":
            display_name = dev["vendor"]
        else:
            display_name = dev["ip"]

        return {
            "ip": dev["ip"],
            "mac": dev["mac"] or "-",
            "vendor": dev["vendor"],
            "hostname": dev["hostname"],
            "display_name": display_name,
            "first_seen": dev["first_seen"],
            "last_seen": dev["last_seen"],
            "last_traffic": last_traffic,
            "first_seen_str": dev["first_seen_str"],
            "last_seen_str": dev["last_seen_str"],
            "bytes_in": dev["bytes_in"],
            "bytes_out": dev["bytes_out"],
            "rate_in_bps": round(in_bps, 1),
            "rate_out_bps": round(out_bps, 1),
            "packets_in": dev["packets_in"],
            "packets_out": dev["packets_out"],
            "is_new": dev["is_new"],
            "is_local": dev["is_local"],
            "is_gateway": dev["is_gateway"],
            "has_traffic": has_traffic,
            "is_idle": is_idle,
            "top_destinations": top_dests,
            "protocols": dict(dev["protocols"]),
        }

    def get_top_talkers(self, limit: int = 5, window_sec: float = 60.0) -> list[dict]:
        """Return top local devices by bandwidth in the last window_sec seconds."""
        cutoff = time.time() - window_sec
        results: list[dict] = []
        with self._lock:
            for dev in self._devices.values():
                bw = dev["bw_window"]
                while bw and bw[0][0] < cutoff:
                    bw.popleft()
                total_60s = sum(b for _, b in bw)
                if total_60s > 0:
                    results.append(
                        {
                            "ip": dev["ip"],
                            "label": "THIS PC" if dev["is_local"] else (dev["hostname"] or dev["ip"]),
                            "bytes": total_60s,
                        }
                    )
        results.sort(key=lambda x: x["bytes"], reverse=True)
        return results[:limit]

    def get_ip_info(self, ip: str) -> dict:
        """Return cached domain/org and observed bytes for a remote IP."""
        with self._lock:
            ext = self._external.get(ip)
            domain = (ext["domain"] if ext else "") or self._rdns_cache.get(ip, "")
            total_bytes = ext["bytes"] if ext else 0
        org = lookup_external_org(ip, domain)
        return {"ip": ip, "domain": domain, "org": org, "bytes": total_bytes}

    def get_devices(self) -> list[dict]:
        """Return all discovered local devices sorted by activity."""
        now = time.time()
        with self._lock:
            items = [self._serialize_device(d, now=now) for d in self._devices.values()]
        items.sort(key=lambda d: (not (d["is_local"] and not d["is_gateway"]), not d["is_gateway"], -(d["bytes_in"] + d["bytes_out"])))
        return items

    def get_device_counts(self) -> tuple[int, int]:
        """Return (discovered_count, active_count) for the top bar."""
        now = time.time()
        with self._lock:
            discovered = len(self._devices)
            active = sum(
                1
                for d in self._devices.values()
                if (d["bytes_in"] + d["bytes_out"]) > 0
                and (now - float(d.get("last_traffic", 0.0) or 0.0)) <= config.STALE_NODE_SEC
            )
        return discovered, active

    def get_external_nodes(self, limit: int = 8) -> list[dict]:
        """Group active external IPv4s (seen within STALE_NODE_SEC + STALE_FADE_SEC) into at most 8 org/domain nodes."""
        cutoff = time.time() - (config.STALE_NODE_SEC + config.STALE_FADE_SEC)
        with self._lock:
            grouped: dict[str, dict] = {}
            for ext in self._external.values():
                if ext["last_seen"] < cutoff:
                    continue
                org = lookup_external_org(ext["ip"], ext["domain"])
                if org not in grouped:
                    grouped[org] = {
                        "id": org,
                        "ip": ext["ip"],
                        "ips": [],
                        "domain": org,
                        "bytes": 0,
                        "packets": 0,
                        "last_seen": ext["last_seen"],
                    }
                grouped[org]["ips"].append(ext["ip"])
                grouped[org]["bytes"] += ext["bytes"]
                grouped[org]["packets"] += ext["packets"]
                if ext["last_seen"] > grouped[org]["last_seen"]:
                    grouped[org]["last_seen"] = ext["last_seen"]

        other = grouped.pop("OTHER", None)
        named = sorted(grouped.values(), key=lambda x: x["bytes"], reverse=True)
        max_named = max(1, limit - 1)
        top_named = named[:max_named]
        overflow = named[max_named:]

        if overflow:
            if other is None:
                other = {
                    "id": "OTHER",
                    "ip": overflow[0]["ip"],
                    "ips": [],
                    "domain": "OTHER",
                    "bytes": 0,
                    "packets": 0,
                    "last_seen": 0.0,
                }
            for item in overflow:
                other["ips"].extend(item["ips"])
                other["bytes"] += item["bytes"]
                other["packets"] += item["packets"]
                if item["last_seen"] > other["last_seen"]:
                    other["last_seen"] = item["last_seen"]

        result = top_named
        if other and (other["bytes"] > 0 or other["packets"] > 0):
            result.append(other)
        return result[:limit]
