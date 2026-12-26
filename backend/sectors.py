"""Sector profiles, asset criticality allow-lists, and normal baselines.

Supports three underserved public-sector environments out of the box:
- hospital: Rural clinics & community hospitals
- school: K-12 schools & public colleges
- utility: Municipal water treatment & local power distribution
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass(frozen=True)
class AssetProfile:
    id: str
    name: str
    sector: str
    role: str
    ip: str
    criticality: str  # "CRITICAL" | "HIGH" | "STANDARD"
    auto_isolate_allowed: bool
    safety_note: str


@dataclass(frozen=True)
class SectorProfile:
    id: str
    label: str
    short_label: str
    icon: str
    staff_role: str
    helpline_label: str
    description: str
    baseline: Dict[str, tuple[float, float]] = field(default_factory=dict)
    assets: List[AssetProfile] = field(default_factory=list)


FEATURES: List[str] = [
    "file_write_rate",    # files modified per minute
    "file_entropy",       # Shannon entropy 0.0 - 8.0 (encrypted data ~ 7.5-8.0)
    "outbound_mb",        # outbound data transfer MB/min
    "failed_logins",      # failed auth attempts/min
    "new_process_flag",   # 0 or 1 (unseen executable spawned)
    "lateral_scans",      # internal host/port probes per min
    "off_hours_score",    # 0.0 (normal shift) to 1.0 (unusual hour)
]

FEATURE_LABELS: Dict[str, str] = {
    "file_write_rate": "rapid file modifications",
    "file_entropy": "encrypted-looking file contents",
    "outbound_mb": "unusually large outbound data transfer",
    "failed_logins": "repeated failed login attempts",
    "new_process_flag": "an unrecognized program starting",
    "lateral_scans": "internal network scanning of other devices",
    "off_hours_score": "activity outside normal operating hours",
}


SECTORS: Dict[str, SectorProfile] = {
    "hospital": SectorProfile(
        id="hospital",
        label="Community Hospital & Clinic",
        short_label="Hospital",
        icon="hospital",
        staff_role="Hospital Administrator",
        helpline_label="Regional Health IT & Biomedical Safety Desk",
        description="Protects patient records and reception PCs while never interrupting life-support or bedside monitoring.",
        baseline={
            "file_write_rate": (14.0, 6.0),
            "file_entropy": (4.4, 0.55),
            "outbound_mb": (3.2, 1.8),
            "failed_logins": (0.3, 0.6),
            "new_process_flag": (0.04, 0.2),
            "lateral_scans": (0.4, 0.6),
            "off_hours_score": (0.18, 0.15),
        },
        assets=[
            AssetProfile(
                id="hosp-icu-01",
                name="ICU-Monitor-01",
                sector="hospital",
                role="Bedside Patient Vitals",
                ip="10.10.1.11",
                criticality="CRITICAL",
                auto_isolate_allowed=False,
                safety_note="Life-safety device: never auto-isolated. Alert & throttle non-vital ports only.",
            ),
            AssetProfile(
                id="hosp-o2-02",
                name="O2-Flow-Controller",
                sector="hospital",
                role="Medical Gas Telemetry",
                ip="10.10.1.12",
                criticality="CRITICAL",
                auto_isolate_allowed=False,
                safety_note="Life-safety device: never auto-isolated. Require human biomedical sign-off.",
            ),
            AssetProfile(
                id="hosp-ehr-01",
                name="EHR-Records-Server",
                sector="hospital",
                role="Patient Medical Records",
                ip="10.10.2.20",
                criticality="HIGH",
                auto_isolate_allowed=True,
                safety_note="High-value records server: snapshot + isolate on confirmed ransomware.",
            ),
            AssetProfile(
                id="hosp-rec-01",
                name="Reception-PC-02",
                sector="hospital",
                role="Front Desk & Billing",
                ip="10.10.3.42",
                criticality="STANDARD",
                auto_isolate_allowed=True,
                safety_note="Standard workstation: safe to auto-quarantine immediately if compromised.",
            ),
            AssetProfile(
                id="hosp-lab-01",
                name="Pathology-Lab-PC",
                sector="hospital",
                role="Lab Results Upload",
                ip="10.10.3.55",
                criticality="STANDARD",
                auto_isolate_allowed=True,
                safety_note="Standard workstation: safe to auto-quarantine and roll back in 1 click.",
            ),
        ],
    ),
    "school": SectorProfile(
        id="school",
        label="Public School & Campus",
        short_label="School",
        icon="school",
        staff_role="School Principal / Office Coordinator",
        helpline_label="District Education IT Support Desk",
        description="Protects student privacy, exam data, and lab computers while keeping emergency announcements online.",
        baseline={
            "file_write_rate": (18.0, 8.0),
            "file_entropy": (4.6, 0.55),
            "outbound_mb": (5.5, 2.8),
            "failed_logins": (0.8, 1.0),
            "new_process_flag": (0.08, 0.25),
            "lateral_scans": (0.6, 0.8),
            "off_hours_score": (0.12, 0.14),
        },
        assets=[
            AssetProfile(
                id="sch-bell-01",
                name="Campus-PA-Alarm",
                sector="school",
                role="Emergency Bell & Intercom",
                ip="10.20.1.5",
                criticality="CRITICAL",
                auto_isolate_allowed=False,
                safety_note="Safety system: never auto-isolated so emergency alerts always work.",
            ),
            AssetProfile(
                id="sch-sis-01",
                name="Student-Records-DB",
                sector="school",
                role="Attendance & Exam Grades",
                ip="10.20.2.15",
                criticality="HIGH",
                auto_isolate_allowed=True,
                safety_note="Student privacy asset: auto-quarantine on exfiltration or ransomware.",
            ),
            AssetProfile(
                id="sch-lab-03",
                name="Computer-Lab-PC-03",
                sector="school",
                role="Shared Student Workstation",
                ip="10.20.3.33",
                criticality="STANDARD",
                auto_isolate_allowed=True,
                safety_note="Shared lab PC: safe to auto-isolate immediately.",
            ),
            AssetProfile(
                id="sch-off-01",
                name="Principal-Office-PC",
                sector="school",
                role="Admin & Payroll Access",
                ip="10.20.3.18",
                criticality="STANDARD",
                auto_isolate_allowed=True,
                safety_note="Admin workstation: auto-isolate on high-confidence threat.",
            ),
            AssetProfile(
                id="sch-lib-02",
                name="Library-Kiosk-02",
                sector="school",
                role="Public Catalog Terminal",
                ip="10.20.4.61",
                criticality="STANDARD",
                auto_isolate_allowed=True,
                safety_note="Kiosk terminal: safe to auto-isolate immediately.",
            ),
        ],
    ),
    "utility": SectorProfile(
        id="utility",
        label="Water & Power Public Utility",
        short_label="Utility",
        icon="utility",
        staff_role="Plant Operations Supervisor",
        helpline_label="Municipal Utility OT/ICS Incident Desk",
        description="Monitors treatment plants and substation links while protecting physical safety controls from unintended shutdowns.",
        baseline={
            "file_write_rate": (8.0, 3.5),
            "file_entropy": (4.0, 0.45),
            "outbound_mb": (1.8, 1.0),
            "failed_logins": (0.2, 0.5),
            "new_process_flag": (0.02, 0.14),
            "lateral_scans": (0.3, 0.5),
            "off_hours_score": (0.25, 0.18),
        },
        assets=[
            AssetProfile(
                id="util-cl2-01",
                name="Chlorine-Pump-PLC",
                sector="utility",
                role="Water Treatment Control",
                ip="10.30.1.10",
                criticality="CRITICAL",
                auto_isolate_allowed=False,
                safety_note="Physical safety ICS controller: never auto-isolated. Switch to manual safe alert.",
            ),
            AssetProfile(
                id="util-sub-02",
                name="Substation-Relay-02",
                sector="utility",
                role="Grid Load Balancing",
                ip="10.30.1.14",
                criticality="CRITICAL",
                auto_isolate_allowed=False,
                safety_note="Power safety relay: never auto-isolated. Throttle external traffic only.",
            ),
            AssetProfile(
                id="util-hist-01",
                name="SCADA-Historian",
                sector="utility",
                role="Telemetry Log Archive",
                ip="10.30.2.25",
                criticality="HIGH",
                auto_isolate_allowed=True,
                safety_note="Historian server: safe to isolate from IT network while local PLCs keep running.",
            ),
            AssetProfile(
                id="util-bill-01",
                name="Billing-Desk-PC",
                sector="utility",
                role="Customer Metering & Billing",
                ip="10.30.3.40",
                criticality="STANDARD",
                auto_isolate_allowed=True,
                safety_note="Standard IT workstation: safe to auto-quarantine immediately.",
            ),
            AssetProfile(
                id="util-eng-02",
                name="Field-Laptop-02",
                sector="utility",
                role="Maintenance Diagnostics",
                ip="10.30.3.77",
                criticality="STANDARD",
                auto_isolate_allowed=True,
                safety_note="Portable laptop: auto-quarantine on suspicious lateral scan or malware.",
            ),
        ],
    ),
}


def get_asset(asset_id: str) -> AssetProfile | None:
    for sector in SECTORS.values():
        for asset in sector.assets:
            if asset.id == asset_id:
                return asset
    return None


def all_assets() -> List[AssetProfile]:
    items: List[AssetProfile] = []
    for sector in SECTORS.values():
        items.extend(sector.assets)
    return items
