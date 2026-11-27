#!/usr/bin/env python3
"""
ai/v2/geoip_enrich.py — Real impossible-travel detection (fixes 'rule won't fire').
Uses ip-api.com free batch endpoint (100/batch, no key). For privacy/offline,
point GEOIP_DB at a local GeoLite2-City.mmdb and set OFFLINE=1.
CSV in:  timestamp,user,src_ip   ->  JSON out with impossible_travel flag,
ready to feed Wazuh custom integration (agentless) or rule 100202.
"""
import argparse, csv, json, os, sys, time
import requests

OFFLINE = os.getenv("OFFLINE", "0") == "1"
DB = os.getenv("GEOIP_DB", "GeoLite2-City.mmdb")
_cache, _geo = {}, None

def locate(ip):
    if ip in _cache: return _cache[ip]
    if OFFLINE:
        import geoip2.database
        global _geo
        if _geo is None: _geo = geoip2.database.Reader(DB)
        try:
            r = _geo.city(ip); loc = {"lat": r.location.latitude, "lon": r.location.longitude,
                                      "country": r.country.iso_code}
        except Exception: loc = None
    else:
        try:
            r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,lat,lon,countryCode",
                             timeout=10).json()
            loc = {"lat": r["lat"], "lon": r["lon"], "country": r["countryCode"]} \
                  if r.get("status") == "success" else None
        except Exception: loc = None
    _cache[ip] = loc; return loc

def haversine_km(a, b):
    import math
    R = 6371.0
    la1, lo1, la2, lo2 = map(math.radians, [a["lat"], a["lon"], b["lat"], b["lon"]])
    h = math.sin((la2-la1)/2)**2 + math.cos(la1)*math.cos(la2)*math.sin((lo2-lo1)/2)**2
    return 2*R*math.asin(math.sqrt(h))

def process(csv_path, min_gap_h=4, min_km=800):
    rows = sorted(csv.DictReader(open(csv_path)), key=lambda r: (r["user"], r["timestamp"]))
    prev = {}
    out = []
    for r in rows:
        loc = locate(r["src_ip"])
        if not loc: continue
        p = prev.get(r["user"])
        if p:
            gap_h = (float(r["timestamp"]) - float(p["ts"])) / 3600
            km = haversine_km(p["loc"], loc)
            if gap_h < min_gap_h and km > min_km:
                out.append({"detection": "impossible_travel", "severity": "high",
                            "user": r["user"], "from_ip": p["ip"], "to_ip": r["src_ip"],
                            "km": round(km), "gap_hours": round(gap_h, 2),
                            "mitre": "T1078", "note":
                            f"{r['user']} moved {km:.0f}km in {gap_h:.1f}h (VPN allowlist may apply)"})
        prev[r["user"]] = {"ts": float(r["timestamp"]), "ip": r["src_ip"], "loc": loc}
    return out

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("csv"); p.add_argument("--ts-epoch", action="store_true",
                      help="timestamps are epoch seconds (default ISO)")
    a = p.parse_args()
    if not a.ts_epoch:  # convert ISO to epoch
        import datetime as dt
        tmp = []
        for r in csv.DictReader(open(a.csv)):
            t = int(dt.datetime.fromisoformat(r["timestamp"]).timestamp())
            tmp.append({"timestamp": t, "user": r["user"], "src_ip": r["src_ip"]})
        import tempfile, os
        fd, path = tempfile.mkstemp(suffix=".csv")
        with os.fdopen(fd, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=["timestamp", "user", "src_ip"]); w.writeheader(); w.writerows(tmp)
        a = type("A", (), {"csv": path})
    for hit in process(a.csv):
        print(json.dumps(hit))
