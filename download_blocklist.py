"""Download URLhaus malicious domain hostfile from abuse.ch (with mirror fallback) into blocklist.txt."""

from __future__ import annotations

import argparse
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

import requests

import config


def _parse_hostfile_domains(text: str) -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        parts = line.split()
        if not parts:
            continue
        domain = parts[-1].rstrip(".").lower()
        if (
            domain
            and "." in domain
            and domain not in ("localhost", "localhost.localdomain")
            and not domain.replace(".", "").isdigit()
            and domain not in seen
        ):
            seen.add(domain)
            domains.append(domain)
    return domains


def download_urlhaus_blocklist(
    urls: Optional[Iterable[str]] = None,
    output_path: str | Path = config.BLOCKLIST_PATH,
    auth_key: Optional[str] = None,
    timeout: int = 30,
) -> tuple[int, str]:
    """Fetch URLhaus hostfile and write unique domains to output_path."""
    candidate_urls: list[str] = []
    if auth_key:
        candidate_urls.append(f"https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key.strip()}/hostfile.txt")
    if urls:
        candidate_urls.extend(urls)
    else:
        candidate_urls.append(config.URLHAUS_HOSTFILE_URL)
        candidate_urls.extend(config.URLHAUS_FALLBACK_URLS)

    headers = {"User-Agent": "SentinelLite/1.0 (local network monitor)"}
    last_error: Optional[Exception] = None
    used_url = ""
    domains: list[str] = []

    for url in candidate_urls:
        try:
            resp = requests.get(url, headers=headers, timeout=timeout)
            resp.raise_for_status()
            parsed = _parse_hostfile_domains(resp.text)
            if parsed:
                domains = parsed
                used_url = url
                break
        except Exception as exc:
            last_error = exc
            continue

    if not domains:
        raise RuntimeError(f"All blocklist sources failed. Last error: {last_error}")

    out = Path(output_path)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write("# SentinelLite malicious domain blocklist\n")
        fh.write(f"# Source: {used_url}\n")
        fh.write(f"# Updated: {ts} ({len(domains)} domains)\n")
        for d in domains:
            fh.write(f"{d}\n")

    return len(domains), used_url


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch URLhaus domain blocklist for SentinelLite")
    parser.add_argument("--url", help="Override hostfile URL")
    parser.add_argument(
        "--auth-key",
        default=os.environ.get("URLHAUS_AUTH_KEY"),
        help="Optional abuse.ch Auth-Key for direct urlhaus-api.abuse.ch export",
    )
    parser.add_argument("--out", default=config.BLOCKLIST_PATH, help="Output blocklist file path")
    args = parser.parse_args()

    urls = [args.url] if args.url else None
    print("[SentinelLite] Downloading URLhaus malicious domain blocklist...")
    try:
        count, source = download_urlhaus_blocklist(
            urls=urls,
            output_path=args.out,
            auth_key=args.auth_key,
        )
        print(f"[SentinelLite] Saved {count} domains from {source} -> {args.out}")
    except Exception as exc:
        print(f"[SentinelLite] Failed to download blocklist: {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
