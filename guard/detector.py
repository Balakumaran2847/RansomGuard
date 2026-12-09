"""Module 2 runtime: classify each window; returns label, confidence, severity."""
from collections import deque

import joblib
import pandas as pd

from .features import CTX_WINDOW, FEATURES, destroyed


def severity(conf):
    return "HIGH" if conf >= 0.9 else "MEDIUM" if conf >= 0.7 else "LOW"


class Detector:
    def __init__(self, rf="models/rf.joblib", dt="models/dt.joblib"):
        self.rf, self.dt = joblib.load(rf), joblib.load(dt)
        self.hist = deque(maxlen=CTX_WINDOW)

    def predict(self, feats):
        self.hist.append((feats["entropy_jumps"], destroyed(feats)))
        feats = {**feats, "jumps_5": sum(h[0] for h in self.hist), "destroyed_5": sum(h[1] for h in self.hist)}
        x = pd.DataFrame([feats])[FEATURES]
        p_rf = float(self.rf.predict_proba(x)[0][1])
        p_dt = float(self.dt.predict_proba(x)[0][1])
        conf = 0.7 * p_rf + 0.3 * p_dt  # RF-weighted ensemble
        return {"ransomware": conf >= 0.5, "confidence": conf, "severity": severity(conf) if conf >= 0.5 else "NONE"}
