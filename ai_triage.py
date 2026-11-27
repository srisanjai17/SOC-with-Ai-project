#!/usr/bin/env python3
"""
ai_triage.py — LLM-powered alert triage daemon for Wazuh.
Defensive only. Reads alerts from the Wazuh API (or stdin JSON stream),
classifies false positives, maps MITRE ATT&CK, and recommends playbooks.
Requires: pip install requests rich python-dotenv ; ollama serve + ollama pull llama3.1:8b
"""
import argparse, json, os, sys, time, logging, requests
from dotenv import load_dotenv

load_dotenv()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                    handlers=[logging.FileHandler("ai_triage.log"), logging.StreamHandler()])
log = logging.getLogger("ai_triage")

OLLAMA_URL   = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1:8b")
WAZUH_API    = os.getenv("WAZUH_API_URL", "https://localhost:55000")
WAZUH_USER   = os.getenv("WAZUH_API_USER", "")
WAZUH_PASS   = os.getenv("WAZUH_API_PASS", "")
POLL_SECONDS = 30


def _tls_verify():
    """Verify TLS by default; SOC_CA_BUNDLE selects a private CA bundle."""
    return os.getenv("SOC_CA_BUNDLE", "").strip() or True

TRIAGE_PROMPT = """You are an elite SOC analyst triaging a Wazuh security alert.
Analyze the alert JSON and respond with STRICT JSON only, no prose, matching:
{
 "verdict": "TRUE_POSITIVE|FALSE_POSITIVE|BENIGN_ANOMALY|NEEDS_CONTEXT",
 "confidence": 0-100,
 "severity_adjusted": "low|medium|high|critical",
 "mitre_techniques": ["TXXXX.XXX"],
 "summary": "2-3 sentence analyst-grade summary",
 "recommended_playbook": "isolate_host|disable_account|block_ip|collect_triage|monitor_only",
 "containment_urgency": "none|low|medium|high|immediate"
}
Rules: Sysmon ID 10 to lsass = credential dumping (T1003.001). Mass .encrypted/.locked
renames + vssadmin delete = ransomware (T1486). Be skeptical of single failed logins,
backup software, and admin tools during change windows.
ALERT:
{alert}"""

def ollama_triage(alert: dict) -> dict:
    """Send one alert to the local LLM; parse JSON response with fallbacks."""
    prompt = TRIAGE_PROMPT.format(alert=json.dumps(alert)[:6000])
    try:
        r = requests.post(f"{OLLAMA_URL}/api/generate",
                          json={"model": OLLAMA_MODEL, "prompt": prompt,
                                "format": "json", "stream": False}, timeout=120)
        r.raise_for_status()
        raw = r.json().get("response", "")
        start, end = raw.find("{"), raw.rfind("}")
        return json.loads(raw[start:end + 1]) if start != -1 else {"verdict": "NEEDS_CONTEXT", "confidence": 0, "summary": "LLM parse failure"}
    except Exception as e:
        log.error("Ollama error: %s", e)
        return {"verdict": "NEEDS_CONTEXT", "confidence": 0, "summary": f"LLM unavailable: {e}"}

def wazuh_token() -> str:
    r = requests.post(f"{WAZUH_API}/security/user/authenticate?raw=true",
                      auth=(WAZUH_USER, WAZUH_PASS),
                      verify=_tls_verify(), timeout=15)
    r.raise_for_status()
    return r.text.strip('"')

def fetch_alerts(token: str, last_id: str = "") -> list:
    """Pull recent alerts from Wazuh API."""
    q = "rule.level:>7"  # only escalate L8+ by default — tune to your environment
    url = f"{WAZUH_API}/alerts?limit=50&sort=-timestamp&select=id,rule,agent,full_log,timestamp&q={q}"
    if last_id:
        url += f"&searchAfter={last_id}"
    r = requests.get(
        url,
        headers={"Authorization": f"Bearer {token}"},
        verify=_tls_verify(),
        timeout=30,
    )
    r.raise_for_status()
    return r.json().get("data", {}).get("affected_items", [])

def approve_containment(action: str, alert_id: str) -> bool:
    """Manual human-in-the-loop gate — never automate containment silently."""
    if os.getenv("CONTAINMENT_MODE", "manual") != "manual":
        return False
    print(f"\nCONTAINMENT REQUEST [{action}] for alert {alert_id}")
    return input("Type YES to approve containment: ").strip() == "YES"

def daemon():
    log.info("AI triage daemon starting (model=%s)", OLLAMA_MODEL)
    token, last = wazuh_token(), ""
    while True:
        try:
            for alert in fetch_alerts(token, last):
                last = alert.get("id", last)
                verdict = ollama_triage(alert)
                verdict["alert_id"] = alert.get("id")
                verdict["agent"] = alert.get("agent", {}).get("name")
                print(json.dumps(verdict, indent=2))
                if verdict.get("containment_urgency") in ("high", "immediate") \
                   and verdict.get("verdict") == "TRUE_POSITIVE":
                    if approve_containment(verdict.get("recommended_playbook", "monitor_only"), last):
                        log.warning("Human-approved containment: %s", verdict["recommended_playbook"])
        except Exception as e:
            log.error("Daemon loop error: %s — retrying in %ss", e, POLL_SECONDS)
        time.sleep(POLL_SECONDS)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--daemon", action="store_true", help="run continuously against Wazuh API")
    p.add_argument("--file", help="triage a single JSON alert file")
    a = p.parse_args()
    if a.file:
        print(json.dumps(ollama_triage(json.load(open(a.file))), indent=2))
    elif a.daemon:
        daemon()
    else:
        print("Usage: ai_triage.py --daemon | --file alert.json", file=sys.stderr)
