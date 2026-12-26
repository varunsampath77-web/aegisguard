"""SQLite persistence layer for AegisGuard assets, incidents, and audit trail."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import sqlite3
    HAS_SQLITE = True
except ImportError:
    sqlite3 = None  # type: ignore[assignment]
    HAS_SQLITE = False

from .sectors import all_assets


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AegisDB:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._use_sqlite = HAS_SQLITE
        self._lock = threading.RLock()
        self._mem_assets: Dict[str, Dict[str, Any]] = {}
        self._mem_incidents: List[Dict[str, Any]] = []
        self._mem_audit: List[Dict[str, Any]] = []
        self._audit_seq = 0

        if self._use_sqlite:
            self._init_schema()
        self.seed_assets()

    def _connect(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS assets (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    sector TEXT NOT NULL,
                    role TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    criticality TEXT NOT NULL,
                    auto_isolate_allowed INTEGER NOT NULL,
                    safety_note TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ONLINE',
                    last_risk_score INTEGER NOT NULL DEFAULT 0,
                    last_seen TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    sector TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    asset_name TEXT NOT NULL,
                    scenario TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    isolation_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    action_summary TEXT NOT NULL,
                    status TEXT NOT NULL,  -- ACTIVE | RESOLVED | ROLLED_BACK
                    telemetry_json TEXT NOT NULL,
                    explanation_json TEXT NOT NULL,
                    drivers_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    asset_id TEXT,
                    incident_id TEXT,
                    detail TEXT NOT NULL
                );
                """
            )

    def seed_assets(self) -> None:
        now = _now_iso()
        if not self._use_sqlite:
            with self._lock:
                for asset in all_assets():
                    self._mem_assets.setdefault(
                        asset.id,
                        {
                            "id": asset.id,
                            "name": asset.name,
                            "sector": asset.sector,
                            "role": asset.role,
                            "ip": asset.ip,
                            "criticality": asset.criticality,
                            "auto_isolate_allowed": asset.auto_isolate_allowed,
                            "safety_note": asset.safety_note,
                            "status": "ONLINE",
                            "last_risk_score": 0,
                            "last_seen": now,
                        },
                    )
            return
        with self._connect() as conn:
            for asset in all_assets():
                conn.execute(
                    """
                    INSERT OR IGNORE INTO assets (
                        id, name, sector, role, ip, criticality,
                        auto_isolate_allowed, safety_note, status, last_risk_score, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'ONLINE', 0, ?)
                    """,
                    (
                        asset.id,
                        asset.name,
                        asset.sector,
                        asset.role,
                        asset.ip,
                        asset.criticality,
                        1 if asset.auto_isolate_allowed else 0,
                        asset.safety_note,
                        now,
                    ),
                )

    def list_assets(self, sector: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self._use_sqlite:
            with self._lock:
                items = list(self._mem_assets.values())
                if sector and sector != "all":
                    items = [a for a in items if a["sector"] == sector]
                items.sort(key=lambda a: (a["sector"], a["name"]))
                items.sort(key=lambda a: {"CRITICAL": 0, "HIGH": 1, "STANDARD": 2}.get(a["criticality"], 3))
                return [dict(a) for a in items]
        with self._connect() as conn:
            if sector and sector != "all":
                rows = conn.execute(
                    "SELECT * FROM assets WHERE sector = ? ORDER BY criticality DESC, name ASC",
                    (sector,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM assets ORDER BY sector ASC, criticality DESC, name ASC"
                ).fetchall()
            return [
                {
                    **dict(r),
                    "auto_isolate_allowed": bool(r["auto_isolate_allowed"]),
                }
                for r in rows
            ]

    def update_asset_state(self, asset_id: str, status: str, risk_score: int) -> None:
        now = _now_iso()
        if not self._use_sqlite:
            with self._lock:
                if asset_id in self._mem_assets:
                    self._mem_assets[asset_id]["status"] = status
                    self._mem_assets[asset_id]["last_risk_score"] = risk_score
                    self._mem_assets[asset_id]["last_seen"] = now
            return
        with self._connect() as conn:
            conn.execute(
                "UPDATE assets SET status = ?, last_risk_score = ?, last_seen = ? WHERE id = ?",
                (status, risk_score, now, asset_id),
            )

    def record_incident(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self._use_sqlite:
            with self._lock:
                self._mem_incidents.insert(0, json.loads(json.dumps(payload)))
                self._audit_seq += 1
                self._mem_audit.insert(
                    0,
                    {
                        "id": self._audit_seq,
                        "created_at": payload["created_at"],
                        "actor": "AegisGuard-AI",
                        "action": payload["action_type"],
                        "asset_id": payload["asset_id"],
                        "incident_id": payload["id"],
                        "detail": payload["action_summary"],
                    },
                )
            return payload
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, created_at, sector, asset_id, asset_name, scenario,
                    risk_score, isolation_score, severity, action_type,
                    action_summary, status, telemetry_json, explanation_json, drivers_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["id"],
                    payload["created_at"],
                    payload["sector"],
                    payload["asset_id"],
                    payload["asset_name"],
                    payload["scenario"],
                    payload["risk_score"],
                    payload["isolation_score"],
                    payload["severity"],
                    payload["action_type"],
                    payload["action_summary"],
                    payload["status"],
                    json.dumps(payload["telemetry"]),
                    json.dumps(payload["explanation"]),
                    json.dumps(payload["top_drivers"]),
                ),
            )
            conn.execute(
                """
                INSERT INTO audit_log (created_at, actor, action, asset_id, incident_id, detail)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["created_at"],
                    "AegisGuard-AI",
                    payload["action_type"],
                    payload["asset_id"],
                    payload["id"],
                    payload["action_summary"],
                ),
            )
        return payload

    def list_incidents(self, sector: Optional[str] = None, limit: int = 30) -> List[Dict[str, Any]]:
        if not self._use_sqlite:
            with self._lock:
                items = self._mem_incidents
                if sector and sector != "all":
                    items = [i for i in items if i["sector"] == sector]
                return [json.loads(json.dumps(i)) for i in items[:limit]]
        with self._connect() as conn:
            if sector and sector != "all":
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE sector = ? ORDER BY created_at DESC LIMIT ?",
                    (sector, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        results: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["telemetry"] = json.loads(d.pop("telemetry_json"))
            d["explanation"] = json.loads(d.pop("explanation_json"))
            d["top_drivers"] = json.loads(d.pop("drivers_json"))
            results.append(d)
        return results

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        if not self._use_sqlite:
            with self._lock:
                for i in self._mem_incidents:
                    if i["id"] == incident_id:
                        return json.loads(json.dumps(i))
            return None
        with self._connect() as conn:
            r = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["telemetry"] = json.loads(d.pop("telemetry_json"))
        d["explanation"] = json.loads(d.pop("explanation_json"))
        d["top_drivers"] = json.loads(d.pop("drivers_json"))
        return d

    def rollback_asset(self, asset_id: str, actor: str = "Human-Operator") -> None:
        now = _now_iso()
        if not self._use_sqlite:
            with self._lock:
                if asset_id in self._mem_assets:
                    self._mem_assets[asset_id]["status"] = "ONLINE"
                    self._mem_assets[asset_id]["last_risk_score"] = 0
                    self._mem_assets[asset_id]["last_seen"] = now
                for inc in self._mem_incidents:
                    if inc["asset_id"] == asset_id and inc["status"] == "ACTIVE":
                        inc["status"] = "ROLLED_BACK"
                self._audit_seq += 1
                self._mem_audit.insert(
                    0,
                    {
                        "id": self._audit_seq,
                        "created_at": now,
                        "actor": actor,
                        "action": "HUMAN_ROLLBACK",
                        "asset_id": asset_id,
                        "incident_id": None,
                        "detail": f"Operator restored {asset_id} back to ONLINE and closed active alerts.",
                    },
                )
            return
        with self._connect() as conn:
            conn.execute(
                "UPDATE assets SET status = 'ONLINE', last_risk_score = 0, last_seen = ? WHERE id = ?",
                (now, asset_id),
            )
            conn.execute(
                "UPDATE incidents SET status = 'ROLLED_BACK' WHERE asset_id = ? AND status = 'ACTIVE'",
                (asset_id,),
            )
            conn.execute(
                """
                INSERT INTO audit_log (created_at, actor, action, asset_id, incident_id, detail)
                VALUES (?, ?, 'HUMAN_ROLLBACK', ?, NULL, ?)
                """,
                (
                    now,
                    actor,
                    asset_id,
                    f"Operator restored {asset_id} back to ONLINE and closed active alerts.",
                ),
            )

    def reset_demo(self) -> None:
        now = _now_iso()
        if not self._use_sqlite:
            with self._lock:
                self._mem_incidents.clear()
                self._mem_audit.clear()
                for a in self._mem_assets.values():
                    a["status"] = "ONLINE"
                    a["last_risk_score"] = 0
                    a["last_seen"] = now
            return
        with self._connect() as conn:
            conn.execute("DELETE FROM incidents")
            conn.execute("DELETE FROM audit_log")
            conn.execute("UPDATE assets SET status = 'ONLINE', last_risk_score = 0, last_seen = ?", (now,))

    def list_audit(self, limit: int = 25) -> List[Dict[str, Any]]:
        if not self._use_sqlite:
            with self._lock:
                return [dict(a) for a in self._mem_audit[:limit]]
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def summary_stats(self, sector: Optional[str] = None) -> Dict[str, Any]:
        assets = self.list_assets(sector)
        incidents = self.list_incidents(sector, limit=200)
        active = [i for i in incidents if i["status"] == "ACTIVE"]
        return {
            "total_assets": len(assets),
            "online_assets": sum(1 for a in assets if a["status"] == "ONLINE"),
            "isolated_assets": sum(1 for a in assets if a["status"] == "ISOLATED"),
            "protected_alert_assets": sum(1 for a in assets if a["status"] == "PROTECTED_ALERT"),
            "throttled_assets": sum(1 for a in assets if a["status"] == "THROTTLED"),
            "critical_assets": sum(1 for a in assets if a["criticality"] == "CRITICAL"),
            "active_incidents": len(active),
            "total_incidents": len(incidents),
            "auto_contained": sum(1 for i in incidents if i["action_type"] == "AUTO_ISOLATE"),
            "safety_overrides": sum(1 for i in incidents if i["action_type"] == "SAFE_HOLD_PROTECTED"),
        }
