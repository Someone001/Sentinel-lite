"""SQLite alert storage, MITRE enrichment, and Alert Center state."""

from __future__ import annotations

from contextlib import closing
import csv
import io
import sqlite3
import threading
import time
from datetime import datetime
from typing import Callable, Optional

import config


class AlertStore:
    """Thread-safe SQLite alert persistence with deduplication."""

    def __init__(
        self,
        db_path: str = config.DB_PATH,
        dedup_seconds: int = config.ALERT_DEDUP_SECONDS,
        on_alert: Optional[Callable[[dict], None]] = None,
    ) -> None:
        self.db_path = db_path
        self.dedup_seconds = dedup_seconds
        self.on_alert = on_alert
        self._lock = threading.Lock()
        self._recent_keys: dict[str, float] = {}
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock:
            with closing(self._connect()) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        time TEXT NOT NULL,
                        type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        src TEXT NOT NULL,
                        dst TEXT NOT NULL,
                        details TEXT NOT NULL,
                        explanation TEXT NOT NULL,
                        what_happened TEXT NOT NULL,
                        why_it_matters TEXT NOT NULL,
                        recommended_action TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'open',
                        created_at REAL NOT NULL,
                        mitre_id TEXT NOT NULL DEFAULT '',
                        mitre_name TEXT NOT NULL DEFAULT '',
                        mitre_url TEXT NOT NULL DEFAULT '',
                        pcap_file TEXT NOT NULL DEFAULT '',
                        notes TEXT NOT NULL DEFAULT '',
                        acknowledged INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                # Safe migrations for existing alerts.db files
                existing_cols = {
                    r["name"] for r in conn.execute("PRAGMA table_info(alerts)").fetchall()
                }
                migrations = {
                    "mitre_id": "TEXT NOT NULL DEFAULT ''",
                    "mitre_name": "TEXT NOT NULL DEFAULT ''",
                    "mitre_url": "TEXT NOT NULL DEFAULT ''",
                    "pcap_file": "TEXT NOT NULL DEFAULT ''",
                    "notes": "TEXT NOT NULL DEFAULT ''",
                    "acknowledged": "INTEGER NOT NULL DEFAULT 0",
                }
                for col, col_def in migrations.items():
                    if col not in existing_cols:
                        conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {col_def}")

                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC)")
                conn.commit()

    def record_alert(self, alert: dict) -> Optional[dict]:
        """Persist alert unless the same alert key fired within dedup_seconds."""
        now = time.time()
        alert_type = str(alert["type"])
        src = str(alert.get("src", "") or "")
        dst = str(alert.get("dst", "") or "")
        dedup_key = str(alert.get("dedup_key") or f"{alert_type}:{src}:{dst}")

        mitre = config.MITRE_MAPPING.get(alert_type, {})
        mitre_id = str(alert.get("mitre_id") or mitre.get("id", ""))
        mitre_name = str(alert.get("mitre_name") or mitre.get("name", ""))
        mitre_url = str(alert.get("mitre_url") or mitre.get("url", ""))

        what_happened = str(alert.get("what_happened", ""))
        why_it_matters = str(alert.get("why_it_matters", ""))
        explanation = str(alert.get("explanation") or f"{what_happened} {why_it_matters}".strip())
        recommended_action = str(alert.get("recommended_action", ""))
        time_str = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")

        with self._lock:
            last_ts = self._recent_keys.get(dedup_key)
            if last_ts is not None and (now - last_ts) < self.dedup_seconds:
                return None
            self._recent_keys[dedup_key] = now

            if len(self._recent_keys) > 1000:
                cutoff = now - self.dedup_seconds
                self._recent_keys = {k: v for k, v in self._recent_keys.items() if v >= cutoff}

            with closing(self._connect()) as conn:
                cur = conn.execute(
                    """
                    INSERT INTO alerts (
                        time, type, severity, src, dst, details,
                        explanation, what_happened, why_it_matters,
                        recommended_action, status, created_at,
                        mitre_id, mitre_name, mitre_url, pcap_file, notes, acknowledged
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, '', '', 0)
                    """,
                    (
                        time_str,
                        alert_type,
                        str(alert["severity"]),
                        src,
                        dst,
                        str(alert.get("details", "")),
                        explanation,
                        what_happened,
                        why_it_matters,
                        recommended_action,
                        now,
                        mitre_id,
                        mitre_name,
                        mitre_url,
                    ),
                )
                alert_id = cur.lastrowid
                conn.commit()
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                saved = dict(row)

        if self.on_alert:
            try:
                self.on_alert(saved)
            except Exception:
                pass

        return saved

    def set_pcap_file(self, alert_id: int, pcap_filename: str) -> Optional[dict]:
        """Attach an evidence PCAP filename to an alert."""
        with self._lock:
            with closing(self._connect()) as conn:
                conn.execute("UPDATE alerts SET pcap_file = ? WHERE id = ?", (pcap_filename, alert_id))
                conn.commit()
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                return dict(row) if row else None

    def get_alert(self, alert_id: int) -> Optional[dict]:
        with self._lock:
            with closing(self._connect()) as conn:
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                return dict(row) if row else None

    def get_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        alert_type: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 300,
    ) -> list[dict]:
        """Return newest alerts first with optional filters."""
        clauses: list[str] = []
        params: list = []

        if status in ("open", "acknowledged", "resolved"):
            clauses.append("status = ?")
            params.append(status)
        if severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            clauses.append("severity = ?")
            params.append(severity)
        if alert_type:
            clauses.append("type = ?")
            params.append(alert_type)
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(src LIKE ? OR dst LIKE ? OR type LIKE ? OR details LIKE ? OR mitre_id LIKE ? OR notes LIKE ?)"
            )
            params.extend([like, like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            with closing(self._connect()) as conn:
                rows = conn.execute(sql, tuple(params)).fetchall()
                return [dict(r) for r in rows]

    def acknowledge_alert(self, alert_id: int) -> Optional[dict]:
        """Mark an alert as acknowledged."""
        with self._lock:
            with closing(self._connect()) as conn:
                conn.execute(
                    "UPDATE alerts SET acknowledged = 1, status = CASE WHEN status = 'open' THEN 'acknowledged' ELSE status END WHERE id = ?",
                    (alert_id,),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                return dict(row) if row else None

    def acknowledge_all(self) -> int:
        """Acknowledge all open alerts; return count updated."""
        with self._lock:
            with closing(self._connect()) as conn:
                cur = conn.execute(
                    "UPDATE alerts SET acknowledged = 1, status = 'acknowledged' WHERE status = 'open' OR acknowledged = 0"
                )
                conn.commit()
                return cur.rowcount

    def resolve_alert(self, alert_id: int) -> Optional[dict]:
        """Mark an alert as resolved."""
        with self._lock:
            with closing(self._connect()) as conn:
                conn.execute(
                    "UPDATE alerts SET status = 'resolved', acknowledged = 1 WHERE id = ?",
                    (alert_id,),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                return dict(row) if row else None

    def update_notes(self, alert_id: int, notes: str) -> Optional[dict]:
        """Save user notes on an alert."""
        with self._lock:
            with closing(self._connect()) as conn:
                conn.execute("UPDATE alerts SET notes = ? WHERE id = ?", (notes[:2000], alert_id))
                conn.commit()
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                return dict(row) if row else None

    def open_alert_count(self) -> int:
        """Return count of unresolved alerts (open or acknowledged)."""
        with self._lock:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM alerts WHERE status != 'resolved'"
                ).fetchone()
                return int(row["cnt"]) if row else 0

    def unacknowledged_count(self) -> int:
        """Return count of unacknowledged alerts."""
        with self._lock:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM alerts WHERE acknowledged = 0 AND status != 'resolved'"
                ).fetchone()
                return int(row["cnt"]) if row else 0

    def get_alerted_ips(self) -> set[str]:
        """Return set of src/dst IPs currently associated with unresolved alerts."""
        with self._lock:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    "SELECT src, dst FROM alerts WHERE status != 'resolved'"
                ).fetchall()
        ips: set[str] = set()
        for r in rows:
            if r["src"]:
                ips.add(r["src"])
            if r["dst"]:
                ips.add(r["dst"])
        return ips

    def export_csv(self) -> str:
        """Export all alerts including status, MITRE tag, and notes as CSV."""
        alerts = self.get_alerts(limit=5000)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "time",
                "type",
                "severity",
                "mitre_id",
                "mitre_name",
                "src",
                "dst",
                "details",
                "what_happened",
                "why_it_matters",
                "recommended_action",
                "status",
                "notes",
            ]
        )
        for a in alerts:
            writer.writerow(
                [
                    a["id"],
                    a["time"],
                    a["type"],
                    a["severity"],
                    a.get("mitre_id", ""),
                    a.get("mitre_name", ""),
                    a["src"],
                    a["dst"],
                    a["details"],
                    a["what_happened"],
                    a["why_it_matters"],
                    a["recommended_action"],
                    a["status"],
                    a.get("notes", ""),
                ]
            )
        return buf.getvalue()
