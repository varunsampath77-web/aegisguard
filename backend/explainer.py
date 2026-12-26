"""Plain-English incident explainer for non-technical public-sector staff."""

from __future__ import annotations

from typing import Dict, List

from .containment import ContainmentDecision
from .sectors import AssetProfile, FEATURE_LABELS, SECTORS

ATTACK_HEADLINES = {
    "ransomware": "Possible ransomware file-encryption attack",
    "brute_force": "Repeated unauthorized password guessing",
    "data_exfil": "Unusual bulk data leaving the building",
    "rogue_lateral": "Suspicious device scanning internal equipment",
    "normal": "Normal daily activity",
}


def explain_incident(
    asset: AssetProfile,
    scenario: str,
    ml_result: Dict[str, object],
    decision: ContainmentDecision,
) -> Dict[str, object]:
    sector = SECTORS[asset.sector]
    severity = str(ml_result["severity"])
    score = int(ml_result["risk_score"])
    drivers: List[Dict[str, object]] = list(ml_result.get("top_drivers", []))  # type: ignore[arg-type]

    driver_phrases = [
        FEATURE_LABELS.get(str(d["feature"]), str(d["feature"]))
        for d in drivers
    ]
    if not driver_phrases:
        driver_phrases = ["behavior noticeably different from the normal daily baseline"]

    what_happened = (
        f"On {asset.name} ({asset.role}), AegisGuard detected "
        f"{', '.join(driver_phrases)} (risk score {score}/100)."
    )

    if decision.action_type == "AUTO_ISOLATE":
        what_we_did = (
            f"AegisGuard automatically disconnected {asset.name} from the local network "
            f"so the threat cannot spread to other {sector.short_label.lower()} devices. "
            f"No critical safety systems were affected."
        )
        next_steps = [
            f"Leave {asset.name} disconnected and do not turn it off (preserve evidence).",
            f"Ask nearby staff not to plug USB drives into {asset.name}.",
            f"Contact your {sector.helpline_label} and read them the incident ID.",
            "Only click 'Restore Device' after IT confirms the machine is clean.",
        ]
    elif decision.action_type == "SAFE_HOLD_PROTECTED":
        what_we_did = (
            f"Because {asset.name} is a CRITICAL safety device ({asset.role}), "
            f"AegisGuard did NOT shut it down. It blocked unnecessary outside traffic "
            f"and alerted your team immediately."
        )
        next_steps = [
            f"Confirm {asset.name} is still operating safely in person right now.",
            f"Switch to your manual backup procedure if readings look unusual.",
            f"Call your {sector.helpline_label} immediately—request on-site verification.",
        ]
    elif decision.action_type == "THROTTLE_ALERT":
        what_we_did = (
            f"AegisGuard slowed down suspicious outside connections from {asset.name} "
            f"while keeping normal work running."
        )
        next_steps = [
            f"Check who is currently using {asset.name} ({asset.ip}).",
            "If the login or download was authorized, click 'Restore Device'.",
            f"If nobody recognizes this activity, notify your {sector.helpline_label}.",
        ]
    else:
        what_we_did = "AegisGuard logged this observation and kept the device running normally."
        next_steps = ["No urgent action needed. Continue normal monitoring."]

    headline = ATTACK_HEADLINES.get(scenario, "Unusual activity detected")
    if severity == "NORMAL":
        headline = "Normal daily baseline"

    return {
        "headline": headline,
        "audience_role": sector.staff_role,
        "what_happened": what_happened,
        "what_we_did": what_we_did,
        "next_steps": next_steps,
        "driver_phrases": driver_phrases,
    }
