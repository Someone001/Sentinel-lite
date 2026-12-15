"""Local process network activity monitor using psutil.net_connections."""

from __future__ import annotations

import threading
import time
from collections import Counter
from typing import Optional

import psutil

SUSPICIOUS_PORTS = {
    21, 23, 25, 135, 139, 445, 1433, 3389, 4444, 5555, 5900, 6666, 6667, 1337, 31337
}


class AppActivityMonitor:
    """Maps active inet sockets on this PC to process names, domains, and flags."""

    def __init__(self, device_tracker, malicious_dns_detector=None) -> None:
        self.device_tracker = device_tracker
        self.malicious_dns = malicious_dns_detector
        self._lock = threading.Lock()
        self._pid_cache: dict[int, tuple[str, float]] = {}
        self._last_snapshot: list[dict] = []
        self._last_poll = 0.0

    def _get_proc_name(self, pid: Optional[int], now: float) -> str:
        if not pid:
            return "System"
        cached = self._pid_cache.get(pid)
        if cached and (now - cached[1]) < 30.0:
            return cached[0]
        try:
            name = psutil.Process(pid).name()
        except Exception:
            name = f"pid:{pid}"
        self._pid_cache[pid] = (name, now)
        if len(self._pid_cache) > 512:
            cutoff = now - 30.0
            self._pid_cache = {k: v for k, v in self._pid_cache.items() if v[1] >= cutoff}
        return name

    def get_activity(self, min_interval: float = 2.0) -> list[dict]:
        """Poll psutil.net_connections(kind='inet') at most once every min_interval seconds."""
        now = time.time()
        with self._lock:
            if (now - self._last_poll) < min_interval and self._last_snapshot:
                return list(self._last_snapshot)

        apps: dict[str, dict] = {}
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            conns = []

        for c in conns:
            if not c.raddr:
                continue
            rip = c.raddr.ip
            rport = c.raddr.port
            if not rip or rip.startswith("127.") or rip == "::1" or rip == "0.0.0.0":
                continue

            proc_name = self._get_proc_name(c.pid, now)
            entry = apps.get(proc_name)
            if entry is None:
                entry = {
                    "name": proc_name,
                    "connections": 0,
                    "remote_ips": set(),
                    "domains": Counter(),
                    "bytes": 0,
                    "flagged": False,
                    "flag_reason": "",
                }
                apps[proc_name] = entry

            entry["connections"] += 1
            if rip not in entry["remote_ips"]:
                entry["remote_ips"].add(rip)
                info = self.device_tracker.get_ip_info(rip)
                label = info["domain"] or (info["org"] if info["org"] != "OTHER" else rip)
                entry["domains"][label] += max(1, info["bytes"])
                entry["bytes"] += info["bytes"]

                if self.malicious_dns and info["domain"]:
                    matched = self.malicious_dns._match_domain(info["domain"])
                    if matched:
                        entry["flagged"] = True
                        entry["flag_reason"] = f"BLOCKLISTED: {matched}"

            if rport in SUSPICIOUS_PORTS and not entry["flagged"]:
                entry["flagged"] = True
                entry["flag_reason"] = f"UNUSUAL PORT: {rport}"

        ranked: list[dict] = []
        for a in apps.values():
            top_domain = a["domains"].most_common(1)[0][0] if a["domains"] else "-"
            ranked.append(
                {
                    "name": a["name"],
                    "connections": a["connections"],
                    "remote_ips": sorted(a["remote_ips"])[:15],
                    "top_domain": top_domain,
                    "bytes": a["bytes"],
                    "flagged": a["flagged"],
                    "flag_reason": a["flag_reason"],
                }
            )

        ranked.sort(key=lambda x: (not x["flagged"], -x["connections"], -x["bytes"]))
        snapshot = ranked[:12]

        with self._lock:
            self._last_poll = now
            self._last_snapshot = snapshot
            return list(snapshot)
