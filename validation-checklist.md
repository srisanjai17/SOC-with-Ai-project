# Purple-Team Validation Checklist

Validate every detection BEFORE trusting it in production. Lab network only.

## 1. Credential Dumping (T1003.001)
```bash
# Atomic Red Team (from an authorized test host ONLY):
Invoke-AtomicTest T1003.001 -TestNumbers 1
```
Expected: Wazuh rule 100201 fires within 60s; AI triage returns verdict=TRUE_POSITIVE.

## 2. Ransomware Simulation (T1486 + T1490)
```bash
Invoke-AtomicTest T1490 -TestNumbers 1
# then simulate 100+ file renames in a sacrificial folder
```
Expected: rules 100200/100201 chain fires.

## 3. Password Spraying (T1110.003)
Fail 10+ distinct logins from one host within 5 minutes.
Expected: rule 100203 fires.

## 4. Beaconing (T1071)
```bash
while true; do curl -s https://<your-lab-server> > /dev/null; sleep 60; done
```
Expected: rule 100205 fires after ~30 connections.

## 5. Impossible Travel
Feed the UEBA CSV with a synthetic user logging in from two countries 1h apart.
Expected: `ueba_anomalies.csv` flags the user; rule 100202 fires on enrichment.

## Coverage Report
Generate an ATT&CK Navigator layer at https://mitre-attack.github.io/attack-navigator/
marking techniques covered by each rule + Atomic test pair.
