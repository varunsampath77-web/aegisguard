"""Safe telemetry & attack scenario simulator for Hospital, School, and Utility demos.

Generates realistic telemetry feature vectors WITHOUT performing any real network
attacks, file encryption, or destructive system actions.
"""

from __future__ import annotations

import random
from typing import Dict

from .sectors import AssetProfile, FEATURES, SECTORS

SCENARIO_LABELS: Dict[str, str] = {
    "normal": "Normal Baseline Traffic",
    "ransomware": "Ransomware Encryption Burst",
    "brute_force": "Brute-Force Login Attack",
    "data_exfil": "Bulk Data Exfiltration",
    "rogue_lateral": "Rogue Lateral Network Scan",
}


def generate_telemetry(asset: AssetProfile, scenario: str = "normal", rng: random.Random | None = None) -> Dict[str, float]:
    r = rng or random.Random()
    sector = SECTORS[asset.sector]

    sample: Dict[str, float] = {}
    for feat in FEATURES:
        mean, std = sector.baseline[feat]
        val = r.gauss(mean, std * 0.7)
        if feat == "file_entropy":
            val = max(0.5, min(7.9, val))
        elif feat == "off_hours_score":
            val = max(0.0, min(1.0, val))
        elif feat == "new_process_flag":
            val = 0.0
        else:
            val = max(0.0, val)
        sample[feat] = round(val, 2)

    if scenario == "ransomware":
        sample["file_write_rate"] = round(r.uniform(145.0, 290.0), 1)
        sample["file_entropy"] = round(r.uniform(7.55, 7.98), 2)
        sample["new_process_flag"] = 1.0
        sample["outbound_mb"] = round(r.uniform(18.0, 42.0), 1)
        sample["off_hours_score"] = round(r.uniform(0.65, 0.96), 2)
    elif scenario == "brute_force":
        sample["failed_logins"] = round(r.uniform(24.0, 58.0), 0)
        sample["off_hours_score"] = round(r.uniform(0.55, 0.92), 2)
        sample["lateral_scans"] = round(r.uniform(3.0, 8.0), 1)
    elif scenario == "data_exfil":
        sample["outbound_mb"] = round(r.uniform(180.0, 460.0), 1)
        sample["file_entropy"] = round(r.uniform(6.4, 7.35), 2)
        sample["off_hours_score"] = round(r.uniform(0.7, 0.98), 2)
        sample["new_process_flag"] = 1.0
    elif scenario == "rogue_lateral":
        sample["lateral_scans"] = round(r.uniform(22.0, 65.0), 1)
        sample["new_process_flag"] = 1.0
        sample["failed_logins"] = round(r.uniform(8.0, 19.0), 0)
        sample["off_hours_score"] = round(r.uniform(0.6, 0.9), 2)

    return sample
