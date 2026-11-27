#!/usr/bin/env python3
"""
ueba.py — UEBA anomaly detection on authentication telemetry.
Features: failed/successful login ratio, distinct source IPs, geo velocity,
odd-hour activity, impossible travel. Model: Isolation Forest (PyOD).
Usage:
  python ueba.py --train data/auth_logs.csv
  python ueba.py --score data/auth_logs.csv
CSV columns: timestamp,user,src_ip,success,country   (success: 0/1)
"""
import argparse, json, logging, os
import pandas as pd
from pyod.models.iforest import IForest
import joblib

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("ueba")
MODEL = "ueba_iforest.joblib"

def engineer(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values(["user", "timestamp"])
    g = df.groupby("user")
    df["failed_ratio"]  = g["success"].transform(lambda s: 1 - s.rolling("1h", on=df["timestamp"]).mean())
    df["distinct_ips"]  = g["src_ip"].transform(lambda s: s.rolling("1h", on=df["timestamp"]).nunique())
    df["odd_hour"]      = df["timestamp"].dt.hour.isin(range(0, 6)).astype(int)
    df["country_change"]= (g["country"].shift() != df["country"]).astype(int)
    # impossible travel proxy: country changed with < 4h between events
    delta = g["timestamp"].diff().dt.total_seconds() / 3600
    df["impossible_travel"] = ((df["country_change"] == 1) & (delta < 4)).astype(int)
    return df.fillna(0)

def train(csv_path: str):
    df = engineer(pd.read_csv(csv_path))
    feats = ["failed_ratio", "distinct_ips", "odd_hour", "impossible_travel"]
    clf = IForest(contamination=0.02, n_estimators=300, random_state=42)
    clf.fit(df[feats])
    joblib.dump({"model": clf, "features": feats}, MODEL)
    log.info("Model trained on %d rows -> %s", len(df), MODEL)

def score(csv_path: str):
    bundle = joblib.load(MODEL)
    df = engineer(pd.read_csv(csv_path))
    preds = bundle["model"].predict(df[bundle["features"]])
    scores = bundle["model"].decision_function(df[bundle["features"]]) * -1
    out = df.loc[preds == 1, ["timestamp", "user", "src_ip", "country"]].copy()
    out["anomaly_score"] = scores[preds == 1].round(3)
    out.to_csv("ueba_anomalies.csv", index=False)
    log.info("%d anomalies written to ueba_anomalies.csv", len(out))
    print(out.to_string(index=False))

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--train", metavar="CSV")
    p.add_argument("--score", metavar="CSV")
    a = p.parse_args()
    if a.train: train(a.train)
    if a.score: score(a.score)
