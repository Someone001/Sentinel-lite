"""SentinelLite Flask + Flask-SocketIO backend entrypoint."""

from __future__ import annotations

import argparse
import html
import logging
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from flask import Flask, Response, jsonify, render_template, request, send_from_directory
from flask_socketio import SocketIO, emit
from scapy.all import conf

import config
from sentinel.alerts import AlertStore
from sentinel.apps import AppActivityMonitor
from sentinel.detectors import DetectorManager
from sentinel.devices import DeviceTracker
from sentinel.sniffer import (
    PacketSniffer,
    is_admin,
    list_interfaces,
    print_interfaces,
    resolve_interface,
)

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
# Silence noisy werkzeug request logs during 100ms streaming
logging.getLogger("werkzeug").setLevel(logging.WARNING)
logger = logging.getLogger("sentinel.app")


class SentinelRuntime:
    """Coordinates sniffer, device tracker, detectors, alerts, and SocketIO emitter."""

    def __init__(self, socketio: SocketIO, iface_arg: Optional[str] = None, debug_stream: bool = False) -> None:
        self.socketio = socketio
        self.iface_arg = iface_arg
        self.debug_stream = debug_stream
        self.interfaces = list_interfaces()
        self.selected_iface, self.local_ip, self.gateway_ip = resolve_interface(iface_arg)

        iface_name = self.selected_iface["name"] if self.selected_iface else None
        local_mac = self.selected_iface["mac"] if self.selected_iface else ""

        self.alert_store = AlertStore(
            db_path=config.DB_PATH,
            dedup_seconds=config.ALERT_DEDUP_SECONDS,
            on_alert=self._emit_alert,
        )
        self.devices = DeviceTracker(
            local_ip=self.local_ip,
            local_mac=local_mac,
            gateway_ip=self.gateway_ip,
            iface_name=iface_name,
            on_new_device=self._emit_new_device,
        )
        self.detectors = DetectorManager(
            gateway_ip=self.gateway_ip,
            alert_store=self.alert_store,
            local_ip=self.local_ip,
            local_mac=local_mac,
        )
        self.apps = AppActivityMonitor(
            device_tracker=self.devices,
            malicious_dns_detector=self.detectors.malicious_dns,
        )
        self.sniffer = PacketSniffer(
            iface_name=iface_name,
            local_ip=self.local_ip,
            gateway_ip=self.gateway_ip,
            on_packet_parsed=self._handle_packet,
            on_error=self._emit_sniffer_error,
        )
        self._emitter_started = False

    def _handle_packet(self, parsed: dict) -> None:
        self.devices.observe_packet(parsed)
        self.detectors.inspect_packet(parsed)

    def _emit_alert(self, alert_dict: dict) -> None:
        if alert_dict.get("severity") in ("MEDIUM", "HIGH", "CRITICAL"):
            try:
                pcap_name = self.sniffer.write_evidence_pcap(alert_dict["id"])
                if pcap_name:
                    updated = self.alert_store.set_pcap_file(alert_dict["id"], pcap_name)
                    if updated:
                        alert_dict = updated
            except Exception as exc:
                logger.warning("Failed writing evidence PCAP: %s", exc)
        self.socketio.emit("new_alert", alert_dict)

    def _emit_new_device(self, device_dict: dict) -> None:
        self.socketio.emit("new_device", device_dict)

    def _emit_sniffer_error(self, msg: str) -> None:
        print(f"\n[SentinelLite] {msg}\n", file=sys.stderr)
        self.socketio.emit("sniffer_status", {"status": "error", "error": msg})

    def start(self) -> bool:
        print_interfaces(self.interfaces)
        if self.selected_iface:
            print(
                f"[SentinelLite] Chosen interface: {self.selected_iface['name']} | "
                f"IP: {self.local_ip or '-'} | MAC: {self.selected_iface['mac'] or '-'} | "
                f"Gateway: {self.gateway_ip or '-'}"
            )
        else:
            print("[SentinelLite] No matching interface found.", file=sys.stderr)

        print(f"[SentinelLite] Blocklist loaded: {self.detectors.malicious_dns.domain_count} domains")
        started = self.sniffer.start()
        if not self._emitter_started:
            self._emitter_started = True
            self.socketio.start_background_task(self._stream_loop)
            self.socketio.start_background_task(self._feed_refresh_loop)
        return started

    def _feed_refresh_loop(self) -> None:
        """Refresh Feodo + URLhaus Threat Intel feeds every 12 hours."""
        interval = config.THREAT_INTEL_CONFIG["refresh_seconds"]
        while True:
            self.socketio.sleep(interval)
            try:
                from download_feeds import refresh_all_feeds
                refresh_all_feeds()
                self.detectors.reload_feeds()
            except Exception as exc:
                logger.warning("Threat Intel feed refresh failed: %s", exc)

    def _stream_loop(self) -> None:
        batch_sleep = config.BATCH_INTERVAL_MS / 1000.0
        last_stats = time.time()
        emitted_this_sec = 0
        while True:
            self.socketio.sleep(batch_sleep)
            packets, dropped = self.sniffer.pop_batch(config.BATCH_MAX_PACKETS)
            if packets:
                emitted_this_sec += len(packets)
                self.socketio.emit(
                    "packet_batch",
                    {
                        "packets": packets,
                        "dropped": dropped,
                    },
                )

            now = time.time()
            if (now - last_stats) >= config.STATS_INTERVAL_SEC:
                last_stats = now
                if self.debug_stream:
                    print(
                        f"[DEBUG] SocketIO emitted {emitted_this_sec} packets in last 1s "
                        f"(total captured: {self.sniffer.total_packets})",
                        flush=True,
                    )
                emitted_this_sec = 0
                stats = self.get_stats_payload(tick=True)
                self.socketio.emit("stats_update", stats)

    def get_stats_payload(self, tick: bool = False) -> dict:
        if tick:
            stats = self.sniffer.tick_second_stats()
        else:
            stats = {
                "pps": self.sniffer.current_pps,
                "bps": self.sniffer.current_bps,
                "total_packets": self.sniffer.total_packets,
                "total_bytes": self.sniffer.total_bytes,
                "protocols": dict(self.sniffer.protocol_counts),
                "uptime": int(time.time() - self.sniffer.started_at),
                "status": self.sniffer.status,
                "error": self.sniffer.error_message,
                "iface": self.sniffer.iface_name or "none",
                "local_ip": self.sniffer.local_ip or "",
                "gateway_ip": self.sniffer.gateway_ip or "",
                "history": list(self.sniffer.pps_history),
            }
        stats["open_alerts"] = self.alert_store.open_alert_count()
        stats["unacked_alerts"] = self.alert_store.unacknowledged_count()
        stats["alerted_ips"] = sorted(self.alert_store.get_alerted_ips())
        discovered_cnt, active_cnt = self.devices.get_device_counts()
        stats["device_count"] = discovered_cnt
        stats["device_discovered"] = discovered_cnt
        stats["device_active"] = active_cnt
        stats["blocklist_domains"] = self.detectors.malicious_dns.domain_count
        stats["threat_intel"] = self.detectors.get_threat_intel_status()
        stats["detector_count"] = len(self.detectors.detectors)
        stats["npcap_loaded"] = bool(conf.use_pcap)
        stats["is_admin"] = is_admin()
        stats["top_talkers"] = self.devices.get_top_talkers(limit=5, window_sec=60.0)
        stats["app_activity"] = self.apps.get_activity(min_interval=2.0)
        health, threat = self.get_health_and_threat(stats)
        stats["health"] = health
        stats["threat"] = threat
        stats["interfaces"] = [
            {"index": i["index"], "name": i["name"], "ip": i["ip"], "mac": i["mac"]}
            for i in self.interfaces
        ]
        return stats

    def get_health_and_threat(self, stats: dict) -> tuple[dict, dict]:
        """Compute Network Health Score (0-100) with deduction reasons and Threat Status."""
        open_alerts = self.alert_store.get_alerts(status="open", limit=100)
        devices = self.devices.get_devices()
        protocols = stats.get("protocols", {})
        app_activity = stats.get("app_activity", [])

        score = 100
        reasons: list[str] = []

        crit_count = sum(1 for a in open_alerts if a["severity"] == "CRITICAL")
        high_count = sum(1 for a in open_alerts if a["severity"] == "HIGH")
        med_count = sum(1 for a in open_alerts if a["severity"] == "MEDIUM")
        low_count = sum(1 for a in open_alerts if a["severity"] == "LOW")
        arp_count = sum(1 for a in open_alerts if a["type"] == "ARP_SPOOF")

        if crit_count or high_count or med_count or low_count:
            ded = min(55, crit_count * 25 + high_count * 15 + med_count * 8 + low_count * 3)
            score -= ded
            reasons.append(f"-{ded} pts: {len(open_alerts)} open security alert(s)")

        if arp_count:
            score -= 15
            reasons.append("-15 pts: ARP spoofing anomaly detected")

        http_cnt = int(protocols.get("HTTP", 0))
        https_cnt = int(protocols.get("HTTPS", 0))
        web_total = http_cnt + https_cnt
        if web_total >= 20 and http_cnt > 0:
            http_share = http_cnt / web_total
            if http_share > 0.10:
                ded = min(15, int(round(http_share * 25)))
                if ded > 0:
                    score -= ded
                    reasons.append(f"-{ded} pts: {int(http_share * 100)}% unencrypted HTTP web traffic")

        unknown_new = sum(1 for d in devices if d.get("is_new") and d.get("vendor") == "Unknown")
        if unknown_new:
            ded = min(15, unknown_new * 3)
            score -= ded
            reasons.append(f"-{ded} pts: {unknown_new} unknown new device(s) on LAN")

        flagged_apps = [a for a in app_activity if a.get("flagged")]
        if flagged_apps:
            ded = min(15, len(flagged_apps) * 8)
            score -= ded
            reasons.append(f"-{ded} pts: {len(flagged_apps)} flagged local app connection(s)")

        score = max(0, min(100, score))
        if not reasons:
            reasons.append("No active threats or anomalies detected")

        if crit_count > 0 or high_count > 0:
            threat_status = "UNDER ATTACK"
            summary = (
                f"{crit_count + high_count} high-severity alert(s) active. "
                "Inspect the red node and alert feed immediately."
            )
        elif med_count > 0 or low_count > 0 or flagged_apps:
            threat_status = "SUSPICIOUS"
            summary = (
                f"{len(open_alerts)} open alert(s) or flagged app connections need review."
            )
        else:
            threat_status = "SECURE"
            summary = (
                f"Monitoring {len(devices)} LAN device(s) on {stats.get('iface', '--')}. "
                "No active intrusions detected."
            )

        return {"score": score, "reasons": reasons[:4]}, {"status": threat_status, "summary": summary}

    def get_init_payload(self) -> dict:
        return {
            "stats": self.get_stats_payload(tick=False),
            "packets": self.sniffer.get_recent_packets(),
            "devices": self.devices.get_devices(),
            "external_nodes": self.devices.get_external_nodes(),
            "alerts": self.alert_store.get_alerts(limit=200),
        }


def create_app(
    iface_arg: Optional[str] = None,
    start_sniffer: bool = True,
    debug_stream: bool = False,
) -> tuple[Flask, SocketIO, SentinelRuntime]:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["SECRET_KEY"] = "sentinellite-local-console"
    socketio = SocketIO(app, async_mode="threading", cors_allowed_origins="*")
    runtime = SentinelRuntime(socketio=socketio, iface_arg=iface_arg, debug_stream=debug_stream)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/alerts", methods=["GET"])
    def api_alerts():
        status = request.args.get("status")
        severity = request.args.get("severity")
        alert_type = request.args.get("type")
        search = request.args.get("search")
        limit = min(max(request.args.get("limit", default=300, type=int), 1), 1000)
        return jsonify(
            {
                "alerts": runtime.alert_store.get_alerts(
                    status=status,
                    severity=severity,
                    alert_type=alert_type,
                    search=search,
                    limit=limit,
                )
            }
        )

    @app.route("/api/alerts/<int:alert_id>/acknowledge", methods=["POST"])
    def api_acknowledge_alert(alert_id: int):
        updated = runtime.alert_store.acknowledge_alert(alert_id)
        if not updated:
            return jsonify({"error": "Alert not found"}), 404
        socketio.emit("alert_updated", updated)
        return jsonify({"alert": updated, "unacked_alerts": runtime.alert_store.unacknowledged_count()})

    @app.route("/api/alerts/acknowledge_all", methods=["POST"])
    def api_acknowledge_all():
        count = runtime.alert_store.acknowledge_all()
        socketio.emit("alerts_acknowledged_all", {"count": count})
        return jsonify({"count": count, "unacked_alerts": 0})

    @app.route("/api/alerts/<int:alert_id>/notes", methods=["POST"])
    def api_alert_notes(alert_id: int):
        data = request.get_json(silent=True) or {}
        notes = str(data.get("notes", ""))
        updated = runtime.alert_store.update_notes(alert_id, notes)
        if not updated:
            return jsonify({"error": "Alert not found"}), 404
        socketio.emit("alert_updated", updated)
        return jsonify({"alert": updated})

    @app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
    def api_resolve_alert(alert_id: int):
        updated = runtime.alert_store.resolve_alert(alert_id)
        if not updated:
            return jsonify({"error": "Alert not found"}), 404
        socketio.emit("alert_resolved", updated)
        return jsonify(
            {
                "alert": updated,
                "open_alerts": runtime.alert_store.open_alert_count(),
                "unacked_alerts": runtime.alert_store.unacknowledged_count(),
            }
        )

    @app.route("/api/evidence/<int:alert_id>.pcap", methods=["GET"])
    def api_download_evidence(alert_id: int):
        ev_dir = Path(config.EVIDENCE_DIR)
        filename = f"{alert_id}.pcap"
        if not (ev_dir / filename).is_file():
            return jsonify({"error": "Evidence PCAP not found"}), 404
        return send_from_directory(str(ev_dir), filename, as_attachment=True)

    @app.route("/api/devices", methods=["GET"])
    def api_devices():
        return jsonify(
            {
                "devices": runtime.devices.get_devices(),
                "external_nodes": runtime.devices.get_external_nodes(),
            }
        )

    @app.route("/api/stats", methods=["GET"])
    def api_stats():
        return jsonify(runtime.get_stats_payload(tick=False))

    @app.route("/api/export", methods=["GET"])
    def api_export():
        csv_data = runtime.alert_store.export_csv()
        return Response(
            csv_data,
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=sentinellite_alerts.csv"},
        )

    @app.route("/api/node/<path:node_ip>/timeline", methods=["GET"])
    def api_node_timeline(node_ip: str):
        before = request.args.get("before", default=time.time(), type=float)
        window = min(max(request.args.get("window", default=30.0, type=float), 5.0), 120.0)
        packets = runtime.sniffer.get_node_timeline(node_ip, before_ts=before, window_sec=window)
        return jsonify({"ip": node_ip, "packets": packets})

    @app.route("/api/report", methods=["GET"])
    def api_report():
        stats = runtime.get_stats_payload(tick=False)
        alerts = runtime.alert_store.get_alerts(limit=200)
        devices = runtime.devices.get_devices()
        ext_nodes = runtime.devices.get_external_nodes(limit=8)
        apps = stats.get("app_activity", [])
        health = stats.get("health", {"score": 100, "reasons": []})
        threat = stats.get("threat", {"status": "SECURE", "summary": ""})
        generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        alert_rows = "".join(
            f"<tr><td>{html.escape(a['time'])}</td><td>{html.escape(a['severity'])}</td>"
            f"<td>{html.escape(a['type'])}</td><td>{html.escape((a.get('mitre_id','') + ' ' + a.get('mitre_name','')).strip() or '-')}</td>"
            f"<td>{html.escape(a['src'])} -&gt; {html.escape(a['dst'])}</td>"
            f"<td>{html.escape(a['what_happened'])}</td><td>{html.escape(a['status'].upper())}</td></tr>"
            for a in alerts
        ) or "<tr><td colspan='7'>No alerts recorded during this session.</td></tr>"

        device_rows = "".join(
            f"<tr><td>{html.escape(d['ip'])}</td><td>{html.escape(d['mac'])}</td>"
            f"<td>{html.escape(d['vendor'])}</td><td>{html.escape(d['hostname'] or '-')}</td>"
            f"<td>{d['bytes_in']} B / {d['bytes_out']} B</td></tr>"
            for d in devices[:40]
        ) or "<tr><td colspan='5'>No local devices recorded.</td></tr>"

        app_rows = "".join(
            f"<tr><td>{html.escape(a['name'])}</td><td>{a['connections']}</td>"
            f"<td>{html.escape(a['top_domain'])}</td><td>{html.escape(a['flag_reason'] or 'OK')}</td></tr>"
            for a in apps
        ) or "<tr><td colspan='4'>No active external app sockets observed.</td></tr>"

        dest_rows = "".join(
            f"<tr><td>{html.escape(e['domain'] or e['id'])}</td><td>{e['packets']}</td><td>{e['bytes']} B</td></tr>"
            for e in ext_nodes
        ) or "<tr><td colspan='3'>No external destinations recorded.</td></tr>"

        reasons_html = "".join(f"<li>{html.escape(r)}</li>" for r in health.get("reasons", []))

        report_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SentinelLite Security Report - {generated}</title>
<style>
  body {{ background:#000; color:#b7ffc8; font-family:Consolas, monospace; font-size:12px; margin:24px; }}
  h1, h2 {{ color:#00ff41; letter-spacing:1.5px; text-transform:uppercase; border-bottom:1px solid #0a8f2a; padding-bottom:4px; }}
  .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin:12px 0 20px; }}
  .box {{ border:1px solid #0a8f2a; background:#050805; padding:10px; }}
  .val {{ font-size:20px; color:#00ff41; font-weight:700; margin-top:4px; }}
  table {{ width:100%; border-collapse:collapse; margin-bottom:20px; }}
  th, td {{ border:1px solid #0a8f2a; padding:6px 8px; text-align:left; }}
  th {{ background:#050805; color:#00ff41; text-transform:uppercase; font-size:11px; }}
</style>
</head>
<body>
  <h1>SentinelLite // Session Security Report</h1>
  <p>Generated: {generated} | Interface: {html.escape(str(stats['iface']))} | Threat Status: <strong>{html.escape(threat['status'])}</strong></p>
  <p>{html.escape(threat['summary'])}</p>
  <div class="grid">
    <div class="box"><div>HEALTH SCORE</div><div class="val">{health['score']} / 100</div></div>
    <div class="box"><div>TOTAL PACKETS</div><div class="val">{stats['total_packets']:,}</div></div>
    <div class="box"><div>OPEN ALERTS</div><div class="val">{stats['open_alerts']}</div></div>
    <div class="box"><div>LOCAL DEVICES</div><div class="val">{len(devices)}</div></div>
  </div>
  <h2>Health Score Factors</h2>
  <ul>{reasons_html}</ul>
  <h2>Alerts ({len(alerts)})</h2>
  <table><thead><tr><th>Time</th><th>Severity</th><th>Type</th><th>MITRE ATT&amp;CK</th><th>Flow</th><th>Summary</th><th>Status</th></tr></thead><tbody>{alert_rows}</tbody></table>
  <h2>Top Applications</h2>
  <table><thead><tr><th>Process</th><th>Connections</th><th>Top Remote</th><th>Status</th></tr></thead><tbody>{app_rows}</tbody></table>
  <h2>Top External Destinations</h2>
  <table><thead><tr><th>Organization / Domain</th><th>Packets</th><th>Bytes</th></tr></thead><tbody>{dest_rows}</tbody></table>
  <h2>Discovered Local IPv4 Devices</h2>
  <table><thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>In / Out</th></tr></thead><tbody>{device_rows}</tbody></table>
</body>
</html>"""

        return Response(
            report_html,
            mimetype="text/html",
            headers={"Content-Disposition": "attachment; filename=sentinellite_security_report.html"},
        )

    @socketio.on("connect")
    def on_connect():
        emit("init_state", runtime.get_init_payload())

    if start_sniffer:
        runtime.start()

    return app, socketio, runtime


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SentinelLite real-time network monitor & IDS")
    parser.add_argument("--iface", help="Network interface name, GUID, or # index from startup list")
    parser.add_argument("--host", default=config.HOST, help=f"Bind address (default {config.HOST})")
    parser.add_argument("--port", type=int, default=config.PORT, help=f"HTTP port (default {config.PORT})")
    parser.add_argument("--list-ifaces", action="store_true", help="List available interfaces and exit")
    parser.add_argument("--debug", action="store_true", help="Print per-second SocketIO packet emission counts")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.list_ifaces:
        print_interfaces(list_interfaces())
        return

    app, socketio, _runtime = create_app(iface_arg=args.iface, start_sniffer=True, debug_stream=args.debug)
    url = f"http://{args.host}:{args.port}"
    print(f"[SentinelLite] Dashboard live at {url}")
    print("[SentinelLite] Press Ctrl+C to stop.\n")
    socketio.run(
        app,
        host=args.host,
        port=args.port,
        debug=False,
        use_reloader=False,
        allow_unsafe_werkzeug=True,
    )


if __name__ == "__main__":
    main()
