"""Loads the trained Random Forest + Isolation Forest and produces predictions
with per-feature explanations (exact tree-path contribution decomposition,
the method behind `treeinterpreter`, implemented directly on sklearn trees)."""
from __future__ import annotations

import json
import threading
from bisect import bisect_left
from pathlib import Path

import joblib
import numpy as np

from .features import FEATURE_DESCRIPTIONS, FEATURES

ML_LABELS = {"benign": "Benign", "brute_force": "Brute-Force Attack", "port_scan": "Port Scan",
             "web_attack": "Web Application Attack", "dos_flood": "Traffic Flood / DoS"}


class ModelStore:
    def __init__(self, model_dir: Path):
        self.dir = Path(model_dir)
        self.rf = self.iforest = None
        self.meta: dict = {}
        self.lock = threading.Lock()
        self.error: str | None = None
        self.load()

    @property
    def ready(self) -> bool:
        return self.rf is not None and self.iforest is not None

    def load(self) -> bool:
        with self.lock:
            try:
                meta = json.loads((self.dir / "model_metadata.json").read_text(encoding="utf-8"))
                rf = joblib.load(self.dir / "random_forest.joblib")
                iforest = joblib.load(self.dir / "isolation_forest.joblib")
                if meta.get("features") != FEATURES:
                    raise ValueError("feature list of saved model does not match features.FEATURES; retrain")
                self.rf, self.iforest, self.meta, self.error = rf, iforest, meta, None
                self._benign_scores = sorted(meta["iforest_benign_scores"])
                self._benign_median = meta.get("benign_feature_medians", {})
                return True
            except FileNotFoundError:
                self.error = "models not trained yet (run scripts/train_models.py)"
            except Exception as exc:  # corrupt/mismatched model
                self.error = f"{type(exc).__name__}: {exc}"
            self.rf = self.iforest = None
            return False

    def vector(self, feats: dict) -> np.ndarray:
        return np.array([[feats[k] for k in FEATURES]], dtype=float)

    def anomaly(self, x: np.ndarray) -> tuple[float, float]:
        """Return (normalised anomaly 0..1, raw IF score). Normalised = share of
        benign training windows that looked *more normal* than this sample."""
        raw = float(self.iforest.score_samples(x)[0])
        scores = self._benign_scores
        idx = bisect_left(scores, raw)  # benign scores strictly lower than raw
        return 1.0 - idx / len(scores), raw

    def predict(self, feats: dict) -> dict:
        if not self.ready:
            return {"available": False, "error": self.error}
        x = self.vector(feats)
        with self.lock:
            proba = self.rf.predict_proba(x)[0]
            classes = list(self.rf.classes_)
            k = int(np.argmax(proba))
            contributions = self._contributions(x, k)
            anomaly, raw = self.anomaly(x)
        p_benign = float(proba[classes.index("benign")]) if "benign" in classes else 0.0
        top = sorted(range(len(FEATURES)), key=lambda i: -abs(contributions[i]))[:5]
        reasons = [{"feature": FEATURES[i], "description": FEATURE_DESCRIPTIONS[FEATURES[i]],
                    "value": round(feats[FEATURES[i]], 4), "benign_median": self._benign_median.get(FEATURES[i]),
                    "contribution": round(float(contributions[i]), 4)} for i in top if abs(contributions[i]) > 1e-6]
        return {"available": True, "ml_class": classes[k], "ml_label": ML_LABELS.get(classes[k], classes[k]),
                "confidence": float(proba[k]), "p_malicious": 1.0 - p_benign,
                "probabilities": {c: round(float(p), 4) for c, p in zip(classes, proba)},
                "anomaly_score": anomaly, "anomaly_raw": raw, "top_features": reasons,
                "model_version": self.meta.get("version")}

    def _contributions(self, x: np.ndarray, class_idx: int) -> np.ndarray:
        """Average over trees of Σ(value[child] - value[parent]) per split feature on x's path."""
        total = np.zeros(len(FEATURES))
        for est in self.rf.estimators_:
            t = est.tree_
            values = t.value[:, 0, :]
            values = values / np.clip(values.sum(axis=1, keepdims=True), 1e-12, None)
            node = 0
            while t.children_left[node] != -1:
                feat = t.feature[node]
                child = t.children_left[node] if x[0, feat] <= t.threshold[node] else t.children_right[node]
                total[feat] += values[child, class_idx] - values[node, class_idx]
                node = child
        return total / len(self.rf.estimators_)


def explain_text(pred: dict) -> str:
    if not pred.get("available"):
        return f"ML unavailable: {pred.get('error')}"
    parts = [f"Random Forest: {pred['ml_label']} (p={pred['confidence']:.2f}); "
             f"Isolation Forest anomaly score {pred['anomaly_score']:.2f} "
             f"({'more unusual than' if pred['anomaly_score'] >= 0.5 else 'within'} "
             f"{pred['anomaly_score'] * 100:.1f}% of benign training windows)."]
    if pred["top_features"]:
        sig = []
        for r in pred["top_features"][:4]:
            base = r.get("benign_median")
            sig.append(f"{r['description']} = {r['value']:g}" + (f" (benign median {base:g})" if base is not None else "")
                       + f" [{'+' if r['contribution'] >= 0 else ''}{r['contribution']:.2f}]")
        parts.append("Strongest signals for this class: " + "; ".join(sig) + ".")
    return " ".join(parts)
