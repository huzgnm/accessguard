"""Isolation Forest over ten-minute activity windows of normal traffic.

The repository stores the training windows, not a pickled model. Fitting takes well under
a second, works across scikit-learn versions and never loads executable data. A baseline
built from an organisation's own logs in $KEM_RUNTIME/baseline.csv takes precedence.
"""

import csv, os
from functools import lru_cache
from pathlib import Path
import numpy as np
from sklearn.ensemble import IsolationForest

FEATURES = [
    "minute", "volume", "paths", "missing", "failures", "accounts", "sensitive", "off_hours",
]  # fmt: skip
BUNDLED = Path(__file__).with_name("baseline.csv")
QUANTILE = 0.995


def baseline():
    root = Path(__file__).resolve().parents[3]
    custom = Path(os.getenv("KEM_RUNTIME", root / ".runtime")) / "baseline.csv"
    return custom if custom.is_file() else BUNDLED


def transform(rows):
    return np.log1p(np.asarray(rows, dtype=float).reshape(-1, len(FEATURES)))


@lru_cache(maxsize=1)
def train():
    """Return the fitted forest and the score exceeded by 0.5% of normal windows."""
    with baseline().open(newline="") as f:
        reader = csv.reader(f)
        if next(reader) != FEATURES:
            raise ValueError("Tệp baseline không đúng định dạng")
        rows = transform([[int(v) for v in row] for row in reader])
    forest = IsolationForest(n_estimators=100, max_samples=512, random_state=149)
    forest.fit(rows)
    return forest, float(np.quantile(-forest.score_samples(rows), QUANTILE))


def score(vectors):
    if not vectors:
        return [], 1.0
    forest, cutoff = train()
    unique, inverse = np.unique(np.asarray(vectors), axis=0, return_inverse=True)
    values = -forest.score_samples(transform(unique))
    return values[inverse.ravel()].tolist(), cutoff


def save(path, vectors):
    with Path(path).open("w", newline="") as f:
        out = csv.writer(f, lineterminator="\n")
        out.writerow(FEATURES)
        out.writerows(vectors)
