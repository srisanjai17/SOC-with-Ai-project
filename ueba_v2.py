#!/usr/bin/env python3
"""
ai/v2/ueba_v2.py — Advantage UEBA.
Fixes: baseline noise (allowlists + per-user baselines), memory (chunked stream),
VPN false positives (CIDR allowlist).
"""
import argparse, json, logging, os
import numpy as np, pandas as pd
from pyod.models.iforest import IForest
import joblib
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("ueba_v2")

ALLOWED_USERS = set(l.strip().lower() for l in open("allowlist_users.txt")) if os.path.exists("allowlist_users.txt") else set()
ALLOWED_CIDRS = [l.strip() for l in open("allowlist_cidrs.txt")] if os.path.exists("allowlist_cidrs.txt") else ["10.0.0.0/8","192.168.0.0/16","172.16.0.0/12"]
MODEL_DIR = "ueba_models"; os.makedirs(MODEL_DIR, exist_ok=True)

def in_allowed_cidr(ip):
    import ipaddress
    try: addr = ipaddress.ip_address(ip)
    except ValueError: return False
    return any(addr in ipaddress.ip_network(c, strict=False) for c in ALLOWED_CIDRS)

def features(df):
    df = df.copy(); df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["hour"] = df["timestamp"].dt.hour
    df["is_night"] = df["hour"].isin(range(0,6)).astype(int)
    g = df.groupby("user")
    df["fail_ratio_1h"] = 1 - g["success"].transform(lambda s: s.rolling(10, min_periods=1).mean())
    df["distinct_ips_1h"] = g["src_ip"].transform(lambda s: s.rolling(10, min_periods=1).nunique())
    df["new_ip"] = (g["src_ip"].shift() != df["src_ip"]).astype(int)
    df["src_allowed"] = df["src_ip"].map(in_allowed_cidr).astype(int)
    return df.fillna(0)

FEATS = ["is_night", "fail_ratio_1h", "distinct_ips_1h", "new_ip", "src_allowed"]

def train(csv_path):
    for chunk in pd.read_csv(csv_path, chunksize=100_000):
        chunk = features(chunk)
        chunk = chunk[~chunk["user"].str.lower().isin(ALLOWED_USERS)]
        for user, grp in chunk.groupby("user"):
            if len(grp) < 50: continue  # need baseline volume per user
            clf = IForest(contamination=0.02, n_estimators=200, random_state=42)
            clf.fit(grp[FEATS])
            joblib.dump(clf, f"{MODEL_DIR}/{user}.joblib")
            log.info("per-user baseline saved: %s (%d events)", user, len(grp))

def score(csv_path):
    flagged = []
    for chunk in pd.read_csv(csv_path, chunksize=100_000):
        chunk = features(chunk)
        chunk = chunk[~chunk["user"].str.lower().isin(ALLOWED_USERS)]
        for user, grp in chunk.groupby("user"):
            mpath = f"{MODEL_DIR}/{user}.joblib"
            if not os.path.exists(mpath): continue
            clf = joblib.load(mpath)
            pred = clf.predict(grp[FEATS])
            if (pred == 1).any():
                sub = grp.loc[pred == 1, ["timestamp","user","src_ip","success"]]
                sub["score"] = (-clf.decision_function(grp[FEATS])[pred == 1]).round(3)
                # suppress corporate-internal anomalies unless severe
                sub = sub[(sub["src_allowed"] == 0) | (sub["score"] > 0.6)]
                flagged.append(sub)
    if flagged:
        out = pd.concat(flagged); out.to_csv("ueba_v2_anomalies.csv", index=False)
        log.info("%d anomalies -> ueba_v2_anomalies.csv", len(out)); print(out.to_string(index=False))
    else:
        log.info("no anomalies (allowlists + per-user baselines suppressed noise)")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--train", metavar="CSV"); p.add_argument("--score", metavar="CSV")
    a = p.parse_args()
    if a.train: train(a.train)
    if a.score: score(a.score)
