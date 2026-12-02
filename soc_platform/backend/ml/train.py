"""Train, evaluate and save the Threat Detection models.

* Random Forest (supervised, multi-class: benign / brute_force / port_scan / web_attack / dos_flood)
* Isolation Forest (unsupervised anomaly detector fitted on BENIGN windows only)

Evaluation uses GroupShuffleSplit by simulation session so overlapping windows
of one run never appear in both train and test. Metrics are saved alongside
the models and in the `ml_models` table, labelled with their data source.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

from ..config import SocConfig as C
from ..database.db import init_db, session_scope
from ..database.models import MLModel
from .build_dataset import DATASET
from .features import FEATURES

DATA_NOTE = ("Trained on application-generated LAB data: simulated benign users and simulated attacks "
             "(brute force, port scan, web attacks, connection floods) run against the TaskFlow target app and "
             "captured live by the SOC collectors. Metrics measure separability of these simulated behaviours and "
             "must NOT be read as real-world detection performance.")


def train(dataset: Path = DATASET, out_dir: Path = C.MODEL_DIR, seed: int = 42, verbose: bool = True) -> dict:
    df = pd.read_csv(dataset)
    if df.empty or df["label"].nunique() < 2:
        raise ValueError("dataset needs at least two classes; generate traffic first")
    X, y, groups = df[FEATURES].astype(float).values, df["label"].values, df["group"].values

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=seed)
    tr, te = next(splitter.split(X, y, groups))
    rf_params = dict(n_estimators=200, max_depth=12, min_samples_leaf=2, class_weight="balanced", n_jobs=-1,
                     random_state=seed)
    rf_eval = RandomForestClassifier(**rf_params).fit(X[tr], y[tr])
    pred = rf_eval.predict(X[te])
    labels = sorted(set(y))
    report = classification_report(y[te], pred, labels=labels, output_dict=True, zero_division=0)
    cm = confusion_matrix(y[te], pred, labels=labels).tolist()

    benign_tr = X[tr][y[tr] == "benign"]
    if_params = dict(n_estimators=200, contamination="auto", random_state=seed)
    if_eval = IsolationForest(**if_params).fit(benign_tr)
    scores_te = -if_eval.score_samples(X[te])
    is_attack = (y[te] != "benign").astype(int)
    if_auc = float(roc_auc_score(is_attack, scores_te)) if 0 < is_attack.sum() < len(is_attack) else None

    # Final models on all data.
    rf = RandomForestClassifier(**rf_params).fit(X, y)
    benign_all = X[y == "benign"]
    iforest = IsolationForest(**if_params).fit(benign_all)
    benign_scores = iforest.score_samples(benign_all)
    quantiles = np.quantile(benign_scores, np.linspace(0, 1, 1001)).tolist()

    version = time.strftime("v%Y%m%d-%H%M%S")
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(rf, out_dir / "random_forest.joblib")
    joblib.dump(iforest, out_dir / "isolation_forest.joblib")
    importances = sorted(zip(FEATURES, rf.feature_importances_.tolist()), key=lambda x: -x[1])
    metrics = {
        "evaluation": "GroupShuffleSplit by simulation session, 30% held-out sessions",
        "n_samples": int(len(df)), "n_train": int(len(tr)), "n_test": int(len(te)),
        "class_counts": {k: int(v) for k, v in df["label"].value_counts().items()},
        "random_forest": {"accuracy": report["accuracy"], "macro_f1": report["macro avg"]["f1-score"],
                          "per_class": {k: {m: round(v, 4) for m, v in report[k].items()} for k in labels},
                          "confusion_matrix": {"labels": labels, "matrix": cm}},
        "isolation_forest": {"roc_auc_attack_vs_benign": if_auc, "fitted_on": "benign windows only"},
        "feature_importance": [{"feature": f, "importance": round(v, 4)} for f, v in importances],
    }
    meta = {"version": version, "trained_at": time.time(), "features": FEATURES, "classes": list(rf.classes_),
            "dataset": str(dataset.name), "data_note": DATA_NOTE, "metrics": metrics,
            "feature_window_seconds": C.ML_FEATURE_WINDOW,
            "benign_feature_medians": {f: float(v) for f, v in df[df.label == "benign"][FEATURES].median().items()},
            "iforest_benign_scores": quantiles, "rf_params": {k: v for k, v in rf_params.items() if k != "n_jobs"},
            "if_params": if_params}
    (out_dir / "model_metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    init_db(verbose=False)
    with session_scope() as s:
        s.query(MLModel).update({"active": False})
        for name, algo, path in (("threat_classifier", "RandomForestClassifier", "random_forest.joblib"),
                                 ("anomaly_detector", "IsolationForest", "isolation_forest.joblib")):
            s.add(MLModel(name=name, algorithm=algo, version=version, trained_at=meta["trained_at"],
                          path=str(out_dir / path), dataset=str(dataset.name), data_note=DATA_NOTE,
                          metrics=metrics["random_forest"] if algo.startswith("Random") else metrics["isolation_forest"],
                          features=FEATURES, active=True))
    if verbose:
        print(f"[train] {version}: RF held-out accuracy {report['accuracy']:.3f}, macro-F1 "
              f"{report['macro avg']['f1-score']:.3f}; IF ROC-AUC {if_auc}")
        print(classification_report(y[te], pred, labels=labels, zero_division=0))
    return {"version": version, "accuracy": report["accuracy"], "macro_f1": report["macro avg"]["f1-score"],
            "if_auc": if_auc, "n_samples": int(len(df))}


if __name__ == "__main__":
    train()
