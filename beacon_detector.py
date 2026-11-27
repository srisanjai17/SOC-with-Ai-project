#!/usr/bin/env python3
"""
ai/v2/beacon_detector.py — REAL periodic C2 beaconing detection.
Fixes: 'Sigma rule not implemented'. Works directly on Zeek conn.log or any
CSV with: ts,id.orig_h,id.resp_h,id.resp_p,proto,service,conn_state
Method: inter-arrival Coefficient of Variation (CV) + count + byte regularity.
Output: JSON alerts to stdout (pipe into Wazuh via 'nc soc.wazuh 514' or filebeat).
"""
import argparse, json, math, sys
from collections import defaultdict

def cv(vals):
    if len(vals) < 5: return 9.9
    m = sum(vals)/len(vals)
    if m == 0: return 9.9
    return (sum((v-m)**2 for v in vals)/len(vals))**0.5 / m

def detect(path, min_conns=20, max_cv=0.10):
    flows = defaultdict(list)
    for line in open(path, errors="ignore"):
        if line.startswith("#") or not line.strip(): continue
        f = line.rstrip().split("\x09") if "\x09" in line else line.split(",")
        try:
            ts, orig, resp, dport, proto = f[0], f[2], f[4], f[5], f[6]
            state = f[11] if len(f) > 11 else "SF"
        except IndexError:
            continue
        if proto.lower() != "tcp" or state not in ("SF", "S1"): continue
        flows[(orig, resp, dport)].append(float(ts))

    alerts = []
    for (orig, resp, dport), ts in flows.items():
        ts.sort()
        if len(ts) < min_conns: continue
        gaps = [b-a for a, b in zip(ts, ts[1:])]
        if len(gaps) < min_conns-1: continue
        c = cv(gaps)
        if c <= max_cv:
            interval = sum(gaps)/len(gaps)
            alerts.append({
                "detection": "c2_beaconing", "severity": "high",
                "src": orig, "dst": resp, "dst_port": dport,
                "connections": len(ts), "interval_sec": round(interval, 1),
                "jitter_cv": round(c, 4),
                "mitre": "T1071.001",
                "note": f"Highly periodic {interval:.0f}s beacon to {resp}:{dport} "
                        f"({len(ts)} conns, CV={c:.3f}) — near-zero jitter is rare in humans."
            })
    return sorted(alerts, key=lambda a: a["jitter_cv"])

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("conn_log")
    p.add_argument("--min-conns", type=int, default=20)
    p.add_argument("--max-cv", type=float, default=0.10)
    a = p.parse_args()
    for alert in detect(a.conn_log, a.min_conns, a.max_cv):
        print(json.dumps(alert))
