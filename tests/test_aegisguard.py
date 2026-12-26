"""Automated verification tests for AegisGuard ML, safety overrides, and persistence."""

from __future__ import annotations

import random
import tempfile
import unittest
from pathlib import Path

from backend.containment import decide_containment
from backend.db import AegisDB
from backend.explainer import explain_incident
from backend.ml_engine import AnomalyEngine
from backend.sectors import SECTORS, all_assets, get_asset
from backend.simulator import generate_telemetry


class TestAegisGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AnomalyEngine()
        self.rng = random.Random(2026)

    def test_all_three_sectors_loaded(self) -> None:
        self.assertEqual(set(SECTORS.keys()), {"hospital", "school", "utility"})
        self.assertEqual(len(all_assets()), 15)

    def test_normal_baseline_scores_low(self) -> None:
        for sector_id in ("hospital", "school", "utility"):
            asset = SECTORS[sector_id].assets[-1]
            telemetry = generate_telemetry(asset, "normal", rng=self.rng)
            result = self.engine.evaluate(sector_id, telemetry)
            self.assertLess(result["risk_score"], 52, f"{sector_id} normal scored too high: {result}")
            self.assertIn(result["severity"], ("NORMAL", "LOW"))

    def test_attacks_detected_across_all_sectors(self) -> None:
        for sector_id in ("hospital", "school", "utility"):
            asset = SECTORS[sector_id].assets[-1]
            for scenario in ("ransomware", "data_exfil", "brute_force", "rogue_lateral"):
                telemetry = generate_telemetry(asset, scenario, rng=self.rng)
                result = self.engine.evaluate(sector_id, telemetry)
                self.assertGreaterEqual(
                    result["risk_score"],
                    52,
                    f"{sector_id}/{scenario} missed: {result}",
                )

    def test_critical_assets_never_auto_isolated(self) -> None:
        critical_assets = [a for a in all_assets() if a.criticality == "CRITICAL"]
        self.assertGreaterEqual(len(critical_assets), 5)
        for asset in critical_assets:
            telemetry = generate_telemetry(asset, "ransomware", rng=self.rng)
            result = self.engine.evaluate(asset.sector, telemetry)
            decision = decide_containment(asset, result)
            self.assertEqual(decision.action_type, "SAFE_HOLD_PROTECTED")
            self.assertEqual(decision.new_status, "PROTECTED_ALERT")

            exp = explain_incident(asset, "ransomware", result, decision)
            self.assertIn("did NOT shut it down", exp["what_we_did"])
            self.assertTrue(exp["next_steps"])

    def test_standard_assets_auto_isolate_on_ransomware(self) -> None:
        for asset_id in ("hosp-rec-01", "sch-lab-03", "util-bill-01"):
            asset = get_asset(asset_id)
            assert asset is not None
            telemetry = generate_telemetry(asset, "ransomware", rng=self.rng)
            result = self.engine.evaluate(asset.sector, telemetry)
            self.assertEqual(result["severity"], "CRITICAL")
            decision = decide_containment(asset, result)
            self.assertEqual(decision.action_type, "AUTO_ISOLATE")
            self.assertEqual(decision.new_status, "ISOLATED")

    def test_db_persistence_and_human_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = AegisDB(Path(tmp) / "test.db")
            asset = get_asset("hosp-rec-01")
            assert asset is not None
            telemetry = generate_telemetry(asset, "ransomware", rng=self.rng)
            ml_result = self.engine.evaluate(asset.sector, telemetry)
            decision = decide_containment(asset, ml_result)
            explanation = explain_incident(asset, "ransomware", ml_result, decision)

            db.update_asset_state(asset.id, decision.new_status, int(ml_result["risk_score"]))
            db.record_incident(
                {
                    "id": "AG-TEST01",
                    "created_at": "2026-12-26T10:00:00Z",
                    "sector": asset.sector,
                    "asset_id": asset.id,
                    "asset_name": asset.name,
                    "scenario": "ransomware",
                    "risk_score": int(ml_result["risk_score"]),
                    "isolation_score": float(ml_result["isolation_score"]),
                    "severity": str(ml_result["severity"]),
                    "action_type": decision.action_type,
                    "action_summary": decision.summary,
                    "status": "ACTIVE",
                    "telemetry": telemetry,
                    "explanation": explanation,
                    "top_drivers": ml_result["top_drivers"],
                }
            )
            stats = db.summary_stats("hospital")
            self.assertEqual(stats["isolated_assets"], 1)
            self.assertEqual(stats["active_incidents"], 1)

            db.rollback_asset(asset.id)
            stats_after = db.summary_stats("hospital")
            self.assertEqual(stats_after["isolated_assets"], 0)
            self.assertEqual(stats_after["active_incidents"], 0)
            audit = db.list_audit()
            self.assertEqual(audit[0]["action"], "HUMAN_ROLLBACK")


if __name__ == "__main__":
    unittest.main()
