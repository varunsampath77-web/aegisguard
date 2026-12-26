# AegisGuard — Autonomous Cyber Defense for Hospitals, Schools & Public Utilities

AegisGuard is a lightweight, offline-first, open-source MVP designed for underserved public institutions that have **no dedicated IT security team**.

It protects **all three sectors out of the box**:
- **Community Hospitals & Clinics** (`ICU-Monitor-01`, `O2-Flow-Controller`, `EHR-Records-Server`, `Reception-PC-02`, `Pathology-Lab-PC`)
- **Public Schools & Campuses** (`Campus-PA-Alarm`, `Student-Records-DB`, `Computer-Lab-PC-03`, `Principal-Office-PC`, `Library-Kiosk-02`)
- **Water & Power Public Utilities** (`Chlorine-Pump-PLC`, `Substation-Relay-02`, `SCADA-Historian`, `Billing-Desk-PC`, `Field-Laptop-02`)

## Key Safety & AI Features
1. **Zero-Dependency Isolation Forest ML (`backend/ml_engine.py`)**: Pure Python implementation of Liu et al. (2008) Isolation Forest + feature-level Z-score attribution + ransomware entropy burst detection. Runs 100% offline on low-cost hardware (old PCs or Raspberry Pi).
2. **Risk-Tiered Safe Containment (`backend/containment.py`)**:
   - `CRITICAL` safety devices (ICU monitors, oxygen controllers, emergency PA alarms, chlorine pumps, power relays) are **never auto-shut down**—they receive a `SAFE_HOLD_PROTECTED` alert and non-essential traffic throttling only.
   - `STANDARD` / `HIGH` assets are automatically quarantined on critical threats to stop ransomware spread.
   - Every containment action supports **1-click human rollback** (`Restore Device`).
3. **Plain-English Incident Explainer (`backend/explainer.py`)**: Translates ML anomaly scores into calm, step-by-step instructions tailored to Hospital Administrators, School Principals, and Plant Operators.
4. **Safe Attack Simulator (`backend/simulator.py`)**: Simulates ransomware, brute-force logins, bulk data exfiltration, and lateral scanning safely using synthetic telemetry (no real network attacks).

## Quick Start

```bash
chmod +x run.sh
./run.sh
```

Then open `http://localhost:8080`.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## REST API Highlights
- `GET /api/health` — Service status
- `GET /api/state?sector=all|hospital|school|utility` — Assets, stats, incidents, audit trail
- `POST /api/simulate` — Trigger a safe simulated event (`normal`, `ransomware`, `brute_force`, `data_exfil`, `rogue_lateral`)
- `POST /api/telemetry` — Ingest real sensor telemetry JSON for any registered asset
- `POST /api/assets/{asset_id}/rollback` — 1-click human restore to `ONLINE`
- `WS /ws/live` — Live dashboard push updates
