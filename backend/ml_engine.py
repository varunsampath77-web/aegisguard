"""Zero-dependency Isolation Forest + feature attribution anomaly engine.

Implements Liu et al. (2008) Isolation Forest in pure Python so AegisGuard can
run completely offline on low-cost edge hardware (old PCs, clinic servers,
Raspberry Pi) with zero heavy ML dependencies.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .sectors import FEATURES, SECTORS


def _c(n: int) -> float:
    """Average path length of unsuccessful search in a BST with n nodes."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    euler_gamma = 0.5772156649
    return 2.0 * (math.log(n - 1) + euler_gamma) - (2.0 * (n - 1) / n)


@dataclass
class _Node:
    is_leaf: bool
    size: int
    split_feature: int = -1
    split_value: float = 0.0
    left: Optional["_Node"] = None
    right: Optional["_Node"] = None


class IsolationTree:
    def __init__(self, height_limit: int, rng: random.Random) -> None:
        self.height_limit = height_limit
        self.rng = rng
        self.root: Optional[_Node] = None

    def fit(self, data: List[List[float]]) -> None:
        self.root = self._build(data, 0)

    def _build(self, data: List[List[float]], depth: int) -> _Node:
        n = len(data)
        if depth >= self.height_limit or n <= 1:
            return _Node(is_leaf=True, size=n)

        n_features = len(data[0])
        candidates = list(range(n_features))
        self.rng.shuffle(candidates)

        for feat in candidates:
            vals = [row[feat] for row in data]
            lo, hi = min(vals), max(vals)
            if hi > lo:
                split = self.rng.uniform(lo, hi)
                left = [row for row in data if row[feat] < split]
                right = [row for row in data if row[feat] >= split]
                if left and right:
                    return _Node(
                        is_leaf=False,
                        size=n,
                        split_feature=feat,
                        split_value=split,
                        left=self._build(left, depth + 1),
                        right=self._build(right, depth + 1),
                    )
        return _Node(is_leaf=True, size=n)

    def path_length(self, point: List[float]) -> float:
        node = self.root
        depth = 0
        while node is not None and not node.is_leaf:
            if point[node.split_feature] < node.split_value:
                node = node.left
            else:
                node = node.right
            depth += 1
        return depth + _c(node.size if node else 0)


class SectorIsolationForest:
    """Trained Isolation Forest + per-feature robust baseline for one sector."""

    def __init__(
        self,
        sector_id: str,
        n_trees: int = 80,
        sample_size: int = 128,
        seed: int = 42,
    ) -> None:
        self.sector_id = sector_id
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.rng = random.Random(seed)
        self.trees: List[IsolationTree] = []
        self.means: List[float] = []
        self.stds: List[float] = []
        self._fit_from_baseline()

    def _fit_from_baseline(self) -> None:
        profile = SECTORS[self.sector_id]
        synthetic: List[List[float]] = []

        for _ in range(360):
            row: List[float] = []
            for feat in FEATURES:
                mean, std = profile.baseline[feat]
                val = self.rng.gauss(mean, std)
                if feat == "file_entropy":
                    val = max(0.0, min(8.0, val))
                elif feat == "off_hours_score":
                    val = max(0.0, min(1.0, val))
                elif feat == "new_process_flag":
                    val = 1.0 if self.rng.random() < mean else 0.0
                else:
                    val = max(0.0, val)
                row.append(val)
            synthetic.append(row)

        n_samples = len(synthetic)
        for idx in range(len(FEATURES)):
            col = [r[idx] for r in synthetic]
            m = sum(col) / n_samples
            var = sum((x - m) ** 2 for x in col) / n_samples
            self.means.append(m)
            self.stds.append(max(math.sqrt(var), 0.15))

        height_limit = math.ceil(math.log2(self.sample_size))
        for _ in range(self.n_trees):
            sub = self.rng.sample(synthetic, min(self.sample_size, n_samples))
            tree = IsolationTree(height_limit=height_limit, rng=self.rng)
            tree.fit(sub)
            self.trees.append(tree)

    def score(self, telemetry: Dict[str, float]) -> Dict[str, object]:
        point = [float(telemetry.get(f, 0.0)) for f in FEATURES]
        avg_path = sum(t.path_length(point) for t in self.trees) / len(self.trees)
        raw_if_score = 2.0 ** (-avg_path / _c(self.sample_size))

        # Per-feature positive deviation (z-score above normal baseline)
        z_scores: List[Tuple[str, float, float]] = []
        for idx, feat in enumerate(FEATURES):
            val = point[idx]
            z = max(0.0, (val - self.means[idx]) / self.stds[idx])
            z_scores.append((feat, round(z, 2), round(val, 2)))

        z_scores.sort(key=lambda item: item[1], reverse=True)
        top_z_sum = sum(z for _, z, _ in z_scores[:3])

        # Ransomware-specific entropy + write-rate boost
        entropy = float(telemetry.get("file_entropy", 0.0))
        write_rate = float(telemetry.get("file_write_rate", 0.0))
        ransomware_signal = entropy >= 7.1 and write_rate >= 60.0

        # Blend Isolation Forest score (0-1) with normalized anomaly magnitude
        if_component = max(0.0, min(100.0, (raw_if_score - 0.36) / 0.38 * 100.0))
        z_component = max(0.0, min(100.0, (top_z_sum / 16.0) * 100.0))
        risk_score = 0.55 * if_component + 0.45 * z_component

        if ransomware_signal:
            risk_score = max(risk_score, 88.0)

        risk_score = int(round(max(0.0, min(99.0, risk_score))))

        if risk_score >= 78:
            severity = "CRITICAL"
        elif risk_score >= 52:
            severity = "MEDIUM"
        elif risk_score >= 30:
            severity = "LOW"
        else:
            severity = "NORMAL"

        top_drivers = [
            {"feature": f, "z_score": z, "value": v}
            for f, z, v in z_scores
            if z >= 1.8
        ][:3]

        return {
            "isolation_score": round(raw_if_score, 3),
            "risk_score": risk_score,
            "severity": severity,
            "ransomware_signal": ransomware_signal,
            "top_drivers": top_drivers,
        }


class AnomalyEngine:
    """Manages one Isolation Forest model per public-sector profile."""

    def __init__(self) -> None:
        self.models: Dict[str, SectorIsolationForest] = {
            sector_id: SectorIsolationForest(sector_id=sector_id, seed=100 + i)
            for i, sector_id in enumerate(SECTORS.keys())
        }

    def evaluate(self, sector_id: str, telemetry: Dict[str, float]) -> Dict[str, object]:
        model = self.models.get(sector_id) or self.models["hospital"]
        return model.score(telemetry)
