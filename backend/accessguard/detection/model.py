"""Anomaly scores for aggregated activity windows. No network traffic is generated."""

from functools import lru_cache
import numpy as np
from sklearn.ensemble import IsolationForest


@lru_cache
def train():
    rng = np.random.default_rng(149)
    # 14 simulated days, 50 profiles, one window per active hour.
    n = 14 * 50 * 10
    samples = np.column_stack(
        (
            rng.poisson(8, n),
            rng.binomial(3, 0.055, n),
            rng.binomial(5, 0.12, n),
            rng.binomial(1, 0.08, n),
        )
    )
    return IsolationForest(n_estimators=80, random_state=149, contamination=0.02).fit(
        samples
    )


@lru_cache(maxsize=8192)
def anomaly(volume, failures, errors, off_hours):
    return round(
        -100 * train().score_samples([[volume, failures, errors, off_hours]])[0]
    )


def assess(volume, failures, errors, off_hours, decision, threshold=5, limit=60):
    score = anomaly(
        min(volume, 100), min(failures, 20), min(errors, 20), int(off_hours)
    )
    risk = min(
        100, max(0, score - 45) + failures * 12 + errors * 4 + int(off_hours) * 10
    )
    if decision == "block":
        return max(90, risk), score, "Chặn tại proxy"
    if failures >= threshold:
        return max(85, risk), score, "Đăng nhập sai liên tiếp"
    if volume > limit:
        return max(80, risk), score, "Vượt giới hạn tần suất"
    if errors >= 8:
        return max(70, risk), score, "Nhiều lỗi HTTP"
    if decision == "challenge":
        return max(45, risk), score, "Xác minh trình duyệt"
    if failures:
        return max(35, risk), score, "Xác thực thất bại"
    if off_hours:
        return max(40, risk), score, "Đăng nhập ngoài giờ"
    if score >= 68:
        return max(55, risk), score, "Hành vi bất thường"
    return risk, score, "Truy cập hợp lệ"
