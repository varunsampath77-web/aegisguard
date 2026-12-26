"""Risk-tiered safe containment engine with human rollback guarantees.

Golden Rule for hospitals, schools, and utilities:
Never automatically shut down CRITICAL safety assets (ICU monitors, oxygen
controllers, emergency PA systems, chlorine pumps, power relays).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict

from .sectors import AssetProfile


@dataclass(frozen=True)
class ContainmentDecision:
    action_type: str  # NONE | LOG_MONITOR | THROTTLE_ALERT | SAFE_HOLD_PROTECTED | AUTO_ISOLATE
    new_status: str   # ONLINE | THROTTLED | ISOLATED | PROTECTED_ALERT
    auto_applied: bool
    summary: str
    reversible: bool


def decide_containment(asset: AssetProfile, ml_result: Dict[str, object]) -> ContainmentDecision:
    severity = str(ml_result["severity"])

    if severity in ("NORMAL", "LOW"):
        return ContainmentDecision(
            action_type="LOG_MONITOR" if severity == "LOW" else "NONE",
            new_status="ONLINE",
            auto_applied=False,
            summary="No disruptive action taken. Device remains online and monitored.",
            reversible=False,
        )

    if severity == "MEDIUM":
        return ContainmentDecision(
            action_type="THROTTLE_ALERT",
            new_status="THROTTLED",
            auto_applied=True,
            summary=f"Rate-limited suspicious external connections on {asset.name} while keeping core services running.",
            reversible=True,
        )

    # CRITICAL severity
    if not asset.auto_isolate_allowed or asset.criticality == "CRITICAL":
        return ContainmentDecision(
            action_type="SAFE_HOLD_PROTECTED",
            new_status="PROTECTED_ALERT",
            auto_applied=True,
            summary=(
                f"SAFETY OVERRIDE: {asset.name} is marked CRITICAL ({asset.role}). "
                f"AegisGuard blocked non-essential outbound traffic but did NOT shut it down."
            ),
            reversible=True,
        )

    return ContainmentDecision(
        action_type="AUTO_ISOLATE",
        new_status="ISOLATED",
        auto_applied=True,
        summary=(
            f"Automatically quarantined {asset.name} ({asset.ip}) from the network to stop spread "
            f"and preserved a recovery snapshot."
        ),
        reversible=True,
    )
