#!/usr/bin/env python3
"""
enrich.py — IOC enrichment with local caching and rate-limit discipline.
Usage: python enrich.py 1.2.3.4 44d88612fea8a8c36ba82b46f23a... (hash)
       python enrich.py --file iocs.txt
"""
import argparse, json, os, sqlite3, time, requests
from dotenv import load_dotenv
load_dotenv()

CACHE = sqlite3.connect("ioc_cache.db")
CACHE.execute("""CREATE TABLE IF NOT EXISTS iocs
 (ioc TEXT PRIMARY KEY, source TEXT, verdict TEXT, detail TEXT, ts INTEGER)""")

def cached(ioc):
    row = CACHE.execute("SELECT source,verdict,detail,ts FROM iocs WHERE ioc=?", (ioc,)).fetchone()
    return row if row and time.time() - row[3] < 86400 else None  # 24h TTL

def store(ioc, source, verdict, detail):
    CACHE.execute("INSERT OR REPLACE INTO iocs VALUES (?,?,?,?,?)",
                  (ioc, source, verdict, json.dumps(detail), int(time.time())))
    CACHE.commit()

def is_ip(s): return s.count(".") == 3 and all(p.isdigit() for p in s.split("."))

def lookup(ioc: str) -> dict:
    hit = cached(ioc)
    if hit: return {"ioc": ioc, "cached": True, "source": hit[0], "verdict": hit[1], "detail": json.loads(hit[2])}
    if is_ip(ioc):
        out = {"ioc": ioc, "cached": False, "sources": {}}
        key = os.getenv("ABUSEIPDB_API_KEY")
        if key:
            r = requests.get("https://api.abuseipdb.com/api/v2/check",
                             headers={"Key": key, "Accept": "application/json"},
                             params={"ipAddress": ioc, "maxAgeInDays": 90}, timeout=20)
            if r.ok:
                d = r.json()["data"]
                out["sources"]["abuseipdb"] = {"score": d["abuseConfidenceScore"],
                                               "reports": d["totalReports"], "usage": d["usageType"]}
                store(ioc, "abuseipdb", "malicious" if d["abuseConfidenceScore"] > 25 else "clean", d)
        return out
    else:  # treat as hash
        key = os.getenv("VT_API_KEY")
        if not key: return {"ioc": ioc, "error": "VT_API_KEY not set"}
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{ioc}",
                         headers={"x-apikey": key}, timeout=30)
        if r.status_code == 404: return {"ioc": ioc, "verdict": "not_found"}
        r.raise_for_status()
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
        verdict = "malicious" if stats.get("malicious", 0) > 5 else "suspicious" if stats.get("suspicious", 0) > 0 else "clean"
        store(ioc, "virustotal", verdict, stats)
        return {"ioc": ioc, "cached": False, "verdict": verdict, "stats": stats}

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("iocs", nargs="*", help="IPs or file hashes")
    p.add_argument("--file", help="text file, one IOC per line")
    a = p.parse_args()
    targets = a.iocs + ([l.strip() for l in open(a.file) if l.strip()] if a.file else [])
    for ioc in targets:
        print(json.dumps(lookup(ioc), indent=2))
