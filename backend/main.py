"""AegisGuard FastAPI server — Autonomous Cyber Defense for Public Infrastructure."""

from __future__ import annotations

import asyncio
import json
import os
import random
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .containment import decide_containment
from .db import AegisDB
from .explainer import explain_incident
from .ml_engine import AnomalyEngine
from .sectors import SECTORS, all_assets, get_asset
from .simulator import SCENARIO_LABELS, generate_telemetry

ROOT_DIR = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("AEGISGUARD_DB", str(ROOT_DIR / "data" / "aegisguard.db")))
FRONTEND_INDEX = ROOT_DIR / "frontend" / "index.html"

app = FastAPI(
    title="AegisGuard",
    description="Open-source autonomous cyber defense for hospitals, schools, and public utilities.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

db = AegisDB(DB_PATH)
engine = AnomalyEngine()
clients: List[WebSocket] = []


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


async def _broadcast(event_type: str, data: Dict[str, Any]) -> None:
    if not clients:
        return
    message = json.dumps({"type": event_type, "data": data})
    stale: List[WebSocket] = []
    for ws in list(clients):
        try:
            await ws.send_text(message)
        except Exception:
            stale.append(ws)
    for ws in stale:
        if ws in clients:
            clients.remove(ws)


class SimulateRequest(BaseModel):
    sector: str = Field(default="all", description="hospital | school | utility | all")
    asset_id: Optional[str] = Field(default=None, description="Specific asset id or omit to pick one")
    scenario: str = Field(default="ransomware", description="normal | ransomware | brute_force | data_exfil | rogue_lateral")


class IngestTelemetryRequest(BaseModel):
    asset_id: str
    scenario: str = "custom"
    telemetry: Dict[str, float]


class RollbackRequest(BaseModel):
    actor: str = "Human-Operator"


def _process_telemetry(asset_id: str, scenario: str, telemetry: Dict[str, float]) -> Dict[str, Any]:
    asset = get_asset(asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail=f"Unknown asset_id: {asset_id}")

    ml_result = engine.evaluate(asset.sector, telemetry)
    decision = decide_containment(asset, ml_result)
    explanation = explain_incident(asset, scenario, ml_result, decision)

    incident_id = f"AG-{uuid.uuid4().hex[:6].upper()}"
    incident_status = "ACTIVE" if ml_result["severity"] in ("MEDIUM", "CRITICAL") else "RESOLVED"

    incident_payload: Dict[str, Any] = {
        "id": incident_id,
        "created_at": _now_iso(),
        "sector": asset.sector,
        "asset_id": asset.id,
        "asset_name": asset.name,
        "scenario": scenario,
        "risk_score": int(ml_result["risk_score"]),
        "isolation_score": float(ml_result["isolation_score"]),
        "severity": str(ml_result["severity"]),
        "action_type": decision.action_type,
        "action_summary": decision.summary,
        "status": incident_status,
        "telemetry": telemetry,
        "explanation": explanation,
        "top_drivers": ml_result["top_drivers"],
    }

    db.update_asset_state(asset.id, decision.new_status, int(ml_result["risk_score"]))
    db.record_incident(incident_payload)
    return incident_payload


@app.get("/")
async def serve_dashboard() -> FileResponse:
    if not FRONTEND_INDEX.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    return FileResponse(str(FRONTEND_INDEX))


@app.get("/api/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "AegisGuard",
        "mode": "offline-autonomous-mvp",
        "sectors": list(SECTORS.keys()),
    }


@app.get("/api/meta")
async def meta() -> Dict[str, Any]:
    return {
        "sectors": {
            sid: {
                "id": s.id,
                "label": s.label,
                "short_label": s.short_label,
                "staff_role": s.staff_role,
                "helpline_label": s.helpline_label,
                "description": s.description,
            }
            for sid, s in SECTORS.items()
        },
        "scenarios": SCENARIO_LABELS,
    }


@app.get("/api/state")
async def get_state(sector: str = "all") -> Dict[str, Any]:
    return {
        "sector": sector,
        "stats": db.summary_stats(sector),
        "assets": db.list_assets(sector),
        "incidents": db.list_incidents(sector, limit=25),
        "audit": db.list_audit(limit=20),
    }


@app.post("/api/simulate")
async def simulate_attack(req: SimulateRequest) -> Dict[str, Any]:
    if req.scenario not in SCENARIO_LABELS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {req.scenario}")

    if req.asset_id:
        asset = get_asset(req.asset_id)
        if not asset:
            raise HTTPException(status_code=404, detail=f"Unknown asset_id: {req.asset_id}")
    else:
        pool = all_assets()
        if req.sector != "all":
            pool = [a for a in pool if a.sector == req.sector]
        if not pool:
            raise HTTPException(status_code=404, detail=f"No assets in sector: {req.sector}")
        asset = random.choice(pool)

    telemetry = generate_telemetry(asset, req.scenario)
    incident = _process_telemetry(asset.id, req.scenario, telemetry)

    state = {
        "stats": db.summary_stats("all"),
        "assets": db.list_assets("all"),
        "latest_incident": incident,
    }
    await _broadcast("incident", state)
    return incident


@app.post("/api/telemetry")
async def ingest_telemetry(req: IngestTelemetryRequest) -> Dict[str, Any]:
    incident = _process_telemetry(req.asset_id, req.scenario, req.telemetry)
    await _broadcast(
        "incident",
        {
            "stats": db.summary_stats("all"),
            "assets": db.list_assets("all"),
            "latest_incident": incident,
        },
    )
    return incident


@app.post("/api/assets/{asset_id}/rollback")
async def rollback_asset(asset_id: str, req: RollbackRequest = RollbackRequest()) -> Dict[str, Any]:
    if not get_asset(asset_id):
        raise HTTPException(status_code=404, detail=f"Unknown asset_id: {asset_id}")
    db.rollback_asset(asset_id, actor=req.actor)
    payload = {
        "asset_id": asset_id,
        "status": "ONLINE",
        "stats": db.summary_stats("all"),
        "assets": db.list_assets("all"),
    }
    await _broadcast("rollback", payload)
    return payload


@app.post("/api/reset")
async def reset_demo() -> Dict[str, Any]:
    db.reset_demo()
    payload = {"status": "reset", "stats": db.summary_stats("all"), "assets": db.list_assets("all")}
    await _broadcast("reset", payload)
    return payload


@app.websocket("/ws/live")
async def websocket_live(ws: WebSocket) -> None:
    await ws.accept()
    clients.append(ws)
    try:
        while True:
            # Keep socket alive without busy looping
            await asyncio.sleep(30)
            await ws.send_text(json.dumps({"type": "ping"}))
    except WebSocketDisconnect:
        pass
    finally:
        if ws in clients:
            clients.remove(ws)
