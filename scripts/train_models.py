"""Build the labelled dataset (optional) and train the ML models.

    python scripts/train_models.py                    # train from datasets/training_features.csv
    python scripts/train_models.py --build-dataset    # rebuild features from captured simulation runs first
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from soc_platform.backend.ml.build_dataset import build  # noqa: E402
from soc_platform.backend.ml.train import train  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build-dataset", action="store_true")
    ap.add_argument("--since", type=float, default=0.0, help="only use simulation sessions started after this epoch time")
    a = ap.parse_args()
    if a.build_dataset:
        build(since=a.since)
    train()
