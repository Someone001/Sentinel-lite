"""Fetch and cache abuse.ch Threat Intel feeds (Feodo Tracker IPs + URLhaus domains)."""

from __future__ import annotations

import argparse
import ipaddress
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests

import config
from download_blocklist import download_urlhaus_blocklist


def download_feodo_ip_blocklist(
    url: str = config.FEODO_IP_BLOCKLIST_URL,
    output_path: str | Path = config.FEODO_BLOCKLIST_PATH,
    timeout: int = 30,
) -> int:
    """Fetch abuse.ch Feodo Tracker IP blocklist and save valid IPv4s locally."""
    headers = {"User-Agent": "SentinelLite/1.0 (local network monitor)"}
    resp = requests.get(url, headers=headers, timeout=timeout)
    resp.raise_for_status()

    ips: list[str] = []
    seen: set[str] = set()
    for raw_line in resp.text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        ip_str = line.split("#", 1)[0].strip()
        try:
            addr = ipaddress.ip_address(ip_str)
            norm = str(addr)
            if norm not in seen:
                seen.add(norm)
                ips.append(norm)
        except ValueError:
            continue

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("# SentinelLite Feodo Tracker IP blocklist\n")
        fh.write(f"# Source: {url}\n")
        fh.write(f"# Updated: {ts} ({len(ips)} IPs)\n")
        for ip in ips:
            fh.write(f"{ip}\n")

    return len(ips)


def refresh_all_feeds(auth_key: Optional[str] = None) -> dict:
    """Download both Feodo Tracker IP list and URLhaus domain list."""
    result = {
        "feodo_count": 0,
        "urlhaus_count": 0,
        "feeds_loaded": 0,
        "total_entries": 0,
        "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "errors": [],
    }

    try:
        feodo_cnt = download_feodo_ip_blocklist()
        result["feodo_count"] = feodo_cnt
        if feodo_cnt > 0:
            result["feeds_loaded"] += 1
    except Exception as exc:
        result["errors"].append(f"Feodo: {exc}")

    try:
        urlhaus_cnt, _src = download_urlhaus_blocklist(auth_key=auth_key)
        result["urlhaus_count"] = urlhaus_cnt
        if urlhaus_cnt > 0:
            result["feeds_loaded"] += 1
    except Exception as exc:
        result["errors"].append(f"URLhaus: {exc}")

    result["total_entries"] = result["feodo_count"] + result["urlhaus_count"]
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Download abuse.ch Threat Intel feeds for SentinelLite")
    parser.add_argument(
        "--auth-key",
        default=os.environ.get("URLHAUS_AUTH_KEY"),
        help="Optional abuse.ch Auth-Key for direct URLhaus API export",
    )
    args = parser.parse_args()

    print("[SentinelLite] Refreshing Threat Intel feeds (Feodo Tracker IPs + URLhaus domains)...")
    summary = refresh_all_feeds(auth_key=args.auth_key)
    print(
        f"[SentinelLite] Feodo IPs: {summary['feodo_count']} | "
        f"URLhaus domains: {summary['urlhaus_count']} | "
        f"Feeds loaded: {summary['feeds_loaded']}/2 | "
        f"Updated: {summary['last_updated']}"
    )
    if summary["errors"]:
        print(f"[SentinelLite] Feed warnings: {summary['errors']}")


if __name__ == "__main__":
    main()
