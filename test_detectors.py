"""Synthetic packet test suite for all SentinelLite detectors & safety checks.

Run: python test_detectors.py
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, Ether, IP, Raw, TCP, UDP

import config
from sentinel.alerts import AlertStore
from sentinel.detectors import DetectorManager
from sentinel.sniffer import PacketSniffer


def _build_tls_client_hello(hostname: str) -> bytes:
    host = hostname.encode("ascii")
    sni_ext = (
        b"\x00\x00"
        + (len(host) + 5).to_bytes(2, "big")
        + (len(host) + 3).to_bytes(2, "big")
        + b"\x00"
        + len(host).to_bytes(2, "big")
        + host
    )
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00\x00\x02\x13\x01\x01\x00" + len(sni_ext).to_bytes(2, "big") + sni_ext
    return b"\x16\x03\x01" + (len(body) + 4).to_bytes(2, "big") + b"\x01" + len(body).to_bytes(3, "big") + body


def run_suite() -> int:
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)

    store = AlertStore(db_path=db_path, dedup_seconds=60)
    dm = DetectorManager(gateway_ip="192.168.1.1", alert_store=store)
    sniffer = PacketSniffer(on_packet_parsed=dm.inspect_packet)
    results: list[tuple[str, bool, str]] = []

    def check(name: str, condition: bool, detail: str) -> None:
        results.append((name, condition, detail))
        status = "PASS" if condition else "FAIL"
        print(f"[{status}] {name}: {detail}")

    # 1. Port Scan (15+ distinct ports in 10s)
    for port in range(2000, 2016):
        sniffer.process_packet(
            Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
            / IP(src="192.168.1.50", dst="192.168.1.10")
            / TCP(sport=44000, dport=port, flags="S")
        )
    alerts = store.get_alerts(alert_type="PORT_SCAN")
    check("PortScanDetector", len(alerts) >= 1 and alerts[0]["mitre_id"] == "T1046", f"mitre={alerts[0]['mitre_id'] if alerts else '-'}")

    # 2. ARP Spoofing (gateway MAC change)
    sniffer.process_packet(
        Ether(src="aa:aa:aa:aa:aa:01", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, psrc="192.168.1.1", hwsrc="aa:aa:aa:aa:aa:01", pdst="192.168.1.10")
    )
    sniffer.process_packet(
        Ether(src="bb:bb:bb:bb:bb:02", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=2, psrc="192.168.1.1", hwsrc="bb:bb:bb:bb:bb:02", pdst="192.168.1.10")
    )
    alerts = store.get_alerts(alert_type="ARP_SPOOF")
    check("ARPSpoofDetector", len(alerts) >= 1 and alerts[0]["mitre_id"] == "T1557.002", f"severity={alerts[0]['severity'] if alerts else '-'}")

    # 3. Cleartext Credentials (HTTP POST port 80; never store password value)
    sniffer.process_packet(
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
        / IP(src="192.168.1.50", dst="93.184.216.34")
        / TCP(sport=50001, dport=80, flags="PA")
        / Raw(load=b"POST /login HTTP/1.1\r\nHost: demo.local\r\n\r\nuser=alice&password=NeverStoreThisSecret")
    )
    alerts = store.get_alerts(alert_type="CLEARTEXT_CREDENTIALS")
    check(
        "CleartextCredsDetector",
        len(alerts) >= 1 and "NeverStoreThisSecret" not in str(alerts[0]) and alerts[0]["mitre_id"] == "T1040",
        f"mitre={alerts[0]['mitre_id'] if alerts else '-'}",
    )

    # 4. Malicious DNS + TLS SNI (URLhaus)
    urlhaus_domain = next(iter(dm.malicious_dns._domains)) if dm.malicious_dns._domains else "evil.example.com"
    if not dm.malicious_dns._domains:
        dm.malicious_dns._domains.add(urlhaus_domain)
    sniffer.process_packet(
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
        / IP(src="192.168.1.50", dst="93.184.216.34")
        / TCP(sport=50002, dport=443, flags="PA")
        / Raw(load=_build_tls_client_hello(urlhaus_domain))
    )
    alerts = store.get_alerts(alert_type="MALICIOUS_DNS")
    check("MaliciousDNS/SNIDetector", len(alerts) >= 1 and alerts[0]["severity"] == "CRITICAL", f"domain={urlhaus_domain}")

    # 5. Threat Intel IP (Feodo Tracker)
    feodo_ip = next(iter(dm.threat_intel_ip._ips)) if dm.threat_intel_ip._ips else "203.0.113.99"
    if not dm.threat_intel_ip._ips:
        dm.threat_intel_ip._ips.add(feodo_ip)
    sniffer.process_packet(
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
        / IP(src="192.168.1.50", dst=feodo_ip)
        / TCP(sport=50003, dport=443, flags="S")
    )
    alerts = store.get_alerts(alert_type="THREAT_INTEL_IP")
    check("ThreatIntelIPDetector", len(alerts) >= 1 and alerts[0]["severity"] == "CRITICAL", f"ip={feodo_ip}")

    # 6. Traffic Spike (>5x 30s rolling average)
    base_ts = 1700000000.0
    for w in range(3):
        dm.inspect_packet(
            {
                "timestamp": base_ts + w * 30 + 1,
                "time": "12:00:00.000",
                "src_ip": "192.168.1.60",
                "dst_ip": "1.1.1.1",
                "protocol": "TCP",
                "src_port": 1234,
                "dst_port": 443,
                "size": 60000,
                "src_mac": "aa:bb:cc:dd:ee:60",
                "dst_mac": "00:00:0c:01:02:03",
                "arp_op": None,
                "tcp_flags": "",
                "dns_queries": [],
                "http_post": None,
                "sni": "",
            }
        )
    dm.inspect_packet(
        {
            "timestamp": base_ts + 92,
            "time": "12:01:32.000",
            "src_ip": "192.168.1.60",
            "dst_ip": "1.1.1.1",
            "protocol": "TCP",
            "src_port": 1234,
            "dst_port": 443,
            "size": 400000,
            "src_mac": "aa:bb:cc:dd:ee:60",
            "dst_mac": "00:00:0c:01:02:03",
            "arp_op": None,
            "tcp_flags": "",
            "dns_queries": [],
            "http_post": None,
            "sni": "",
        }
    )
    alerts = store.get_alerts(alert_type="TRAFFIC_SPIKE")
    check("TrafficSpikeDetector", len(alerts) >= 1 and alerts[0]["mitre_id"] == "T1030", f"mitre={alerts[0]['mitre_id'] if alerts else '-'}")

    # 7. Beaconing (8+ periodic connections)
    for i in range(8):
        dm.inspect_packet(
            {
                "timestamp": base_ts + i * 10.0,
                "time": "12:05:00.000",
                "src_ip": "192.168.1.70",
                "dst_ip": "45.33.32.156",
                "protocol": "TCP",
                "src_port": 51000 + i,
                "dst_port": 8443,
                "size": 66,
                "src_mac": "aa:bb:cc:dd:ee:70",
                "dst_mac": "00:00:0c:01:02:03",
                "arp_op": None,
                "tcp_flags": "S",
                "dns_queries": [],
                "http_post": None,
                "sni": "",
            }
        )
    alerts = store.get_alerts(alert_type="BEACONING")
    check("BeaconingDetector", len(alerts) >= 1 and alerts[0]["mitre_id"] == "T1071", f"severity={alerts[0]['severity'] if alerts else '-'}")

    # 8. DNS Tunneling / DGA
    sniffer.process_packet(
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
        / IP(src="192.168.1.50", dst="8.8.8.8")
        / UDP(sport=54000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="a9f3k8m2q7z1x5p4w0n6.com"))
    )
    alerts = store.get_alerts(alert_type="DNS_TUNNELING")
    check("DNSTunnelingDetector", len(alerts) >= 1 and "entropy=" in alerts[0]["details"], f"mitre={alerts[0]['mitre_id'] if alerts else '-'}")

    # 9. Evidence PCAP
    sample_id = alerts[0]["id"]
    pcap_name = sniffer.write_evidence_pcap(sample_id)
    pcap_path = Path(config.EVIDENCE_DIR) / (pcap_name or "missing.pcap")
    check("EvidencePCAP", bool(pcap_name) and pcap_path.exists(), f"file={pcap_name}")
    if pcap_path.exists():
        pcap_path.unlink(missing_ok=True)

    # 10. Regression: 15 distinct hosts on port 443 with completed handshakes must NOT trigger PORT_SCAN
    for idx in range(1, 16):
        ext_ip = f"198.51.100.{idx}"
        sniffer.process_packet(
            Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
            / IP(src="192.168.1.50", dst=ext_ip)
            / TCP(sport=52000 + idx, dport=443, flags="S")
        )
        sniffer.process_packet(
            Ether(src="00:00:0c:01:02:03", dst="aa:bb:cc:dd:ee:01")
            / IP(src=ext_ip, dst="192.168.1.50")
            / TCP(sport=443, dport=52000 + idx, flags="SA")
        )
        sniffer.process_packet(
            Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
            / IP(src="192.168.1.50", dst=ext_ip)
            / TCP(sport=52000 + idx, dport=443, flags="A")
        )
    sweep_443 = [a for a in store.get_alerts(alert_type="PORT_SCAN") if a["dst"] == "*:443"]
    check("PortScan443NoFalsePositive", len(sweep_443) == 0, f"443_sweep_alerts={len(sweep_443)}")

    # 11. Regression: dev-tool/updater domains & DNS+HTTPS follow-up must NOT trigger DNS_TUNNELING
    for qname in (
        "antigravity-ide-auto-updater-0123456789abcdef0123456789abcdef.us-central1.run.app",
        "very-long-static-site-release-tag-0123456789abcdef0123456789.github.io",
    ):
        sniffer.process_packet(
            Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
            / IP(src="192.168.1.51", dst="8.8.8.8")
            / UDP(sport=54100, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
    long_legit = "session-0123456789abcdef0123456789abcdef0123456789abcdef.example.org"
    sniffer.process_packet(
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
        / IP(src="192.168.1.51", dst="8.8.8.8")
        / UDP(sport=54101, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=long_legit))
    )
    sniffer.process_packet(
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:00:0c:01:02:03")
        / IP(src="192.168.1.51", dst="93.184.216.34")
        / TCP(sport=54102, dport=443, flags="PA")
        / Raw(load=_build_tls_client_hello(long_legit))
    )
    fp_dns = [a for a in store.get_alerts(alert_type="DNS_TUNNELING") if a["src"] == "192.168.1.51"]
    check("DNSTunnelingAllowlistNoFalsePositive", len(fp_dns) == 0, f"fp_alerts={len(fp_dns)}")

    # 12. Regression: multicast/broadcast destinations must NOT trigger BEACONING
    for mcast in ("224.0.0.251", "239.255.255.250", "255.255.255.255"):
        for i in range(8):
            dm.inspect_packet(
                {
                    "timestamp": base_ts + 500 + i * 10.0,
                    "time": "12:10:00.000",
                    "src_ip": "192.168.1.75",
                    "dst_ip": mcast,
                    "protocol": "UDP",
                    "src_port": 5353,
                    "dst_port": 5353,
                    "size": 80,
                    "src_mac": "aa:bb:cc:dd:ee:75",
                    "dst_mac": "01:00:5e:00:00:fb",
                    "arp_op": None,
                    "tcp_flags": "",
                    "dns_queries": [],
                    "http_post": None,
                    "sni": "",
                }
            )
    fp_beacon = [a for a in store.get_alerts(alert_type="BEACONING") if a["src"] == "192.168.1.75"]
    check("BeaconingMulticastNoFalsePositive", len(fp_beacon) == 0, f"fp_alerts={len(fp_beacon)}")

    # 13. Regression: new legitimate device joining + ARP sweep must NOT trigger ARP_SPOOF;
    #     real conflicting ARP reply for established gateway IP MUST fire once (deduped across 300s).
    sniffer.process_packet(
        Ether(src="4a:65:cd:27:2b:3e", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, psrc="192.168.1.99", hwsrc="4a:65:cd:27:2b:3e", pdst="192.168.1.1")
    )
    sniffer.process_packet(
        Ether(src="4a:65:cd:27:2b:3e", dst="00:00:0c:01:02:03")
        / ARP(op=2, psrc="192.168.1.99", hwsrc="4a:65:cd:27:2b:3e", pdst="192.168.1.1")
    )
    new_dev_arp = [a for a in store.get_alerts(alert_type="ARP_SPOOF") if a["src"] == "192.168.1.99"]
    # Real gateway spoof from attacker MAC cc:cc:cc:cc:cc:03 targeting 192.168.1.99 (3 replies, >60s apart)
    for step in range(3):
        dm.inspect_packet(
            {
                "timestamp": base_ts + 1000 + step * 70.0,
                "time": "12:20:00.000",
                "src_ip": "192.168.1.1",
                "dst_ip": "192.168.1.99",
                "protocol": "ARP",
                "src_port": None,
                "dst_port": None,
                "size": 42,
                "src_mac": "cc:cc:cc:cc:cc:03",
                "dst_mac": "4a:65:cd:27:2b:3e",
                "arp_op": 2,
                "tcp_flags": "",
                "dns_queries": [],
                "http_post": None,
                "sni": "",
            }
        )
    gw_spoof = [
        a for a in store.get_alerts(alert_type="ARP_SPOOF")
        if a["src"] == "192.168.1.1" and "cc:cc:cc:cc:cc:03" in a["details"]
    ]
    check(
        "ARPSpoofNewDeviceAndCooldown",
        len(new_dev_arp) == 0 and len(gw_spoof) == 1,
        f"new_dev_alerts={len(new_dev_arp)}, gw_spoof_alerts={len(gw_spoof)}",
    )

    os.remove(db_path)
    failed = [r for r in results if not r[1]]
    print(f"\nSummary: {len(results) - len(failed)}/{len(results)} passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(run_suite())
