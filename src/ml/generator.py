"""Realistic Alert Generator — simulates a SOC overnight batch of 10,000 alerts.

Distribution (mimics real-world SOC data):
  ~40%  Routine noise (port scans, AV scans, config changes, benign auth)
  ~25%  Low-severity alerts (weak ciphers, DNS anomalies, minor policy)
  ~20%  Medium alerts (brute force, suspicious scripts, anomalous logins)
  ~10%  High alerts (lateral movement, C2, phishing campaigns)
  ~5%   Critical alerts (ransomware, credential theft, exfiltration)

Within the critical/high tier, correlated attack chains are injected:
  - A ransomware kill-chain (5 linked alerts from the same attacker)
  - A credential theft campaign (3 linked alerts)
  - A data exfiltration sequence (3 linked alerts)

The generator also creates duplicate/near-duplicate alerts to test the
deduplication filter, and includes known false positives.
"""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional

from src.models import Alert, AlertMetadata


#  Seed data pools 

INTERNAL_IPS = [f"10.0.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(80)]
EXTERNAL_IPS_MALICIOUS = ["203.0.113.45", "185.220.101.1", "198.51.100.23", "45.33.32.156", "104.244.72.115"]
EXTERNAL_IPS_BENIGN = ["8.8.8.8", "1.1.1.1", "142.250.80.46", "151.101.1.140", "13.107.42.14"]
HOSTNAMES_WORKSTATIONS = [f"WORKSTATION-{i:02d}" for i in range(1, 31)]
HOSTNAMES_SERVERS = ["DC-01", "DC-02", "DB-PROD", "SRV-WEB-01", "SRV-WEB-02", "SRV-APP-01",
                      "VPN-GW-01", "PROD-APP-01", "WS-PROD-03", "jump-server-01"]
USERS = ["admin_jsmith", "svc-backup", "svc-monitor", "jdoe", "mwilson", "chen.w",
         "patel.r", "garcia.m", "system", "LOCAL SERVICE", "ANONYMOUS LOGON"]
RULE_IDS = [f"SIEM-{i:04d}" for i in range(1, 51)] + [f"EDR-{i:04d}" for i in range(1, 31)]


def _rand_ip() -> str:
    return random.choice(INTERNAL_IPS)


def _rand_ext_ip(malicious: bool = False) -> str:
    return random.choice(EXTERNAL_IPS_MALICIOUS if malicious else EXTERNAL_IPS_BENIGN)


def _rand_host() -> str:
    return random.choice(HOSTNAMES_WORKSTATIONS + HOSTNAMES_SERVERS)


def _rand_user() -> str:
    return random.choice(USERS)


def _rand_time(overnight_hours: float = 12.0) -> datetime:
    """Random time in the past `overnight_hours` window."""
    now = datetime.now(timezone.utc)
    offset = random.uniform(0, overnight_hours * 3600)
    return now - timedelta(seconds=offset)


#  Alert templates by category 

ROUTINE_TEMPLATES = [
    {"title": "Port scan from internal host", "description": "SYN scan detected across subnet.", "source": "ndr", "severity": "info", "category": "discovery", "confidence_range": (0.1, 0.3)},
    {"title": "Scheduled AV scan completed", "description": "Windows Defender scan finished. No threats found.", "source": "edr", "severity": "info", "category": "unknown", "confidence_range": (0.05, 0.15)},
    {"title": "Firewall rule change", "description": "Admin modified firewall ruleset.", "source": "firewall", "severity": "info", "category": "unknown", "confidence_range": (0.1, 0.2)},
    {"title": "DNS query to CDNs", "description": "High-volume DNS to major CDN providers.", "source": "ndr", "severity": "info", "category": "unknown", "confidence_range": (0.05, 0.15)},
    {"title": "Successful SSH login", "description": "Standard SSH authentication from jump box.", "source": "siem", "severity": "info", "category": "unknown", "confidence_range": (0.1, 0.2)},
    {"title": "Group policy update applied", "description": "GPO refreshed on workstation.", "source": "siem", "severity": "info", "category": "unknown", "confidence_range": (0.05, 0.1)},
    {"title": "Service restart", "description": "Scheduled service restart completed.", "source": "siem", "severity": "info", "category": "unknown", "confidence_range": (0.05, 0.1)},
    {"title": "Disk space warning cleared", "description": "Disk usage returned to normal.", "source": "siem", "severity": "info", "category": "unknown", "confidence_range": (0.05, 0.1)},
    {"title": "Certificate renewal", "description": "TLS certificate renewed automatically.", "source": "siem", "severity": "info", "category": "unknown", "confidence_range": (0.05, 0.1)},
    {"title": "Backup completed", "description": "Nightly backup finished successfully.", "source": "siem", "severity": "info", "category": "unknown", "confidence_range": (0.05, 0.1)},
]

LOW_TEMPLATES = [
    {"title": "Weak cipher negotiated", "description": "TLS connection used deprecated cipher suite.", "source": "firewall", "severity": "low", "category": "unknown", "confidence_range": (0.2, 0.4)},
    {"title": "DNS query to rare domain", "description": "First-time domain resolution detected.", "source": "ndr", "severity": "low", "category": "unknown", "confidence_range": (0.15, 0.35)},
    {"title": "Minor policy violation", "description": "User accessed non-work-related website.", "source": "siem", "severity": "low", "category": "unknown", "confidence_range": (0.1, 0.25)},
    {"title": "Anomalous login time", "description": "Login outside normal business hours.", "source": "siem", "severity": "low", "category": "initial_access", "confidence_range": (0.2, 0.4)},
    {"title": "USB device connected", "description": "External USB storage device detected.", "source": "edr", "severity": "low", "category": "unknown", "confidence_range": (0.15, 0.3)},
    {"title": "New WiFi network joined", "description": "Device connected to unknown WiFi SSID.", "source": "siem", "severity": "low", "category": "unknown", "confidence_range": (0.1, 0.25)},
    {"title": "Scheduled task created", "description": "User-created scheduled task detected.", "source": "siem", "severity": "low", "category": "persistence", "confidence_range": (0.2, 0.35)},
    {"title": "Browser extension installed", "description": "New Chrome extension detected.", "source": "edr", "severity": "low", "category": "unknown", "confidence_range": (0.1, 0.2)},
    {"title": "Large file download", "description": "Download exceeding 500MB threshold.", "source": "firewall", "severity": "low", "category": "unknown", "confidence_range": (0.15, 0.3)},
    {"title": "Outdated software detected", "description": "Application running with known CVE.", "source": "edr", "severity": "low", "category": "unknown", "confidence_range": (0.1, 0.25)},
]

MEDIUM_TEMPLATES = [
    {"title": "Brute force login attempts", "description": "Multiple failed login attempts detected.", "source": "ids", "severity": "medium", "category": "initial_access", "confidence_range": (0.5, 0.75), "mitre": "T1110"},
    {"title": "Suspicious PowerShell execution", "description": "Encoded PowerShell command detected.", "source": "edr", "severity": "medium", "category": "execution", "confidence_range": (0.5, 0.7), "mitre": "T1059"},
    {"title": "Scheduled task persistence", "description": "New scheduled task pointing to script.", "source": "siem", "severity": "medium", "category": "persistence", "confidence_range": (0.45, 0.65), "mitre": "T1053"},
    {"title": "Phishing email delivered", "description": "Suspected phishing email reached inbox.", "source": "email", "severity": "medium", "category": "phishing", "confidence_range": (0.4, 0.6), "mitre": "T1566"},
    {"title": "SSH brute force from external", "description": "Repeated SSH login failures from external IP.", "source": "firewall", "severity": "medium", "category": "initial_access", "confidence_range": (0.55, 0.7), "mitre": "T1110"},
    {"title": "Anomalous data access pattern", "description": "User accessed unusually large number of files.", "source": "siem", "severity": "medium", "category": "collection", "confidence_range": (0.4, 0.6), "mitre": "T1005"},
    {"title": "Registry modification detected", "description": "Suspicious registry key modified.", "source": "edr", "severity": "medium", "category": "persistence", "confidence_range": (0.45, 0.6), "mitre": "T1547"},
    {"title": "WMI persistence detected", "description": "WMI event subscription created.", "source": "edr", "severity": "medium", "category": "persistence", "confidence_range": (0.5, 0.7), "mitre": "T1546"},
    {"title": "Suspicious network connection", "description": "Connection to unusual port/protocol detected.", "source": "ndr", "severity": "medium", "category": "command_and_control", "confidence_range": (0.4, 0.6), "mitre": "T1071"},
    {"title": "Privilege escalation attempt", "description": "User attempted to elevate privileges.", "source": "siem", "severity": "medium", "category": "privilege_escalation", "confidence_range": (0.45, 0.65), "mitre": "T1548"},
]

HIGH_TEMPLATES = [
    {"title": "Lateral movement via PsExec", "description": "Remote execution detected between internal hosts.", "source": "siem", "severity": "high", "category": "lateral_movement", "confidence_range": (0.7, 0.9), "mitre": "T1021"},
    {"title": "C2 beacon detected", "description": "Periodic connections to known C2 infrastructure.", "source": "ndr", "severity": "high", "category": "command_and_control", "confidence_range": (0.75, 0.9), "mitre": "T1071", "threat_intel": True},
    {"title": "Data staging detected", "description": "Large data archive created in temp directory.", "source": "edr", "severity": "high", "category": "collection", "confidence_range": (0.65, 0.85), "mitre": "T1560"},
    {"title": "Defense evasion via log clearing", "description": "Security event log cleared.", "source": "siem", "severity": "high", "category": "defense_evasion", "confidence_range": (0.7, 0.85), "mitre": "T1070"},
    {"title": "New admin account created", "description": "Privileged account created outside change window.", "source": "siem", "severity": "high", "category": "persistence", "confidence_range": (0.65, 0.8), "mitre": "T1136"},
    {"title": "Suspicious service installation", "description": "New service registered pointing to executable.", "source": "edr", "severity": "high", "category": "persistence", "confidence_range": (0.7, 0.85), "mitre": "T1543"},
    {"title": "Encrypted channel to external", "description": "Unusual encrypted traffic to non-standard destination.", "source": "ndr", "severity": "high", "category": "command_and_control", "confidence_range": (0.7, 0.88), "mitre": "T1573"},
    {"title": "Account enumeration detected", "description": "LDAP queries targeting large number of accounts.", "source": "siem", "severity": "high", "category": "discovery", "confidence_range": (0.65, 0.8), "mitre": "T1087"},
]

CRITICAL_TEMPLATES = [
    {"title": "Ransomware encryption activity", "description": "Mass file encryption detected across shares.", "source": "edr", "severity": "critical", "category": "malware", "confidence_range": (0.9, 0.99), "mitre": "T1486", "threat_intel": True, "asset_crit": (0.85, 1.0)},
    {"title": "Credential dump tool execution", "description": "Mimikatz or similar tool executed on host.", "source": "edr", "severity": "critical", "category": "credential_access", "confidence_range": (0.88, 0.97), "mitre": "T1003", "threat_intel": True, "asset_crit": (0.8, 1.0)},
    {"title": "Mass data exfiltration detected", "description": "Anomalous volume of outbound data transfer.", "source": "firewall", "severity": "critical", "category": "data_exfiltration", "confidence_range": (0.85, 0.95), "mitre": "T1048", "asset_crit": (0.75, 0.95)},
    {"title": "Domain admin compromise suspected", "description": "Suspicious activity from domain admin account.", "source": "siem", "severity": "critical", "category": "credential_access", "confidence_range": (0.88, 0.96), "mitre": "T1078", "threat_intel": True, "asset_crit": (0.9, 1.0)},
    {"title": "Zero-day exploit detected", "description": "Exploit matching known zero-day pattern.", "source": "ids", "severity": "critical", "category": "initial_access", "confidence_range": (0.8, 0.95), "mitre": "T1190", "threat_intel": True, "asset_crit": (0.8, 1.0)},
    {"title": "Active ransomware propagation", "description": "Ransomware spreading to multiple hosts.", "source": "edr", "severity": "critical", "category": "malware", "confidence_range": (0.92, 0.99), "mitre": "T1486", "threat_intel": True, "asset_crit": (0.9, 1.0)},
    {"title": "Database dump in progress", "description": "Bulk database export detected.", "source": "siem", "severity": "critical", "category": "data_exfiltration", "confidence_range": (0.85, 0.95), "mitre": "T1005", "asset_crit": (0.8, 0.95)},
    {"title": "Rootkit behavior detected", "description": "Kernel-level hooks consistent with rootkit.", "source": "edr", "severity": "critical", "category": "defense_evasion", "confidence_range": (0.88, 0.97), "mitre": "T1014", "threat_intel": True, "asset_crit": (0.85, 1.0)},
]


def generate_10k_alerts(seed: int = 42, n: int | None = None) -> list[Alert]:
    """Generate realistic alerts mimicking an overnight SOC batch.

    Args:
        seed: Random seed for reproducibility.
        n:    If set, generate exactly this many alerts (proportionally sampled).
              If None, generate 10,000.

    Returns a list of Alert objects ready for the triage pipeline.
    """
    rng = random.Random(seed)
    alerts: list[Alert] = []

    #  1. Bulk noise (7,000 alerts) 
    for _ in range(7000):
        template = rng.choice(ROUTINE_TEMPLATES + LOW_TEMPLATES)
        alerts.append(_make_alert(template, rng))

    #  2. Medium alerts (1,500) 
    for _ in range(1500):
        template = rng.choice(MEDIUM_TEMPLATES)
        alerts.append(_make_alert(template, rng))

    #  3. High alerts (1,000) 
    for _ in range(1000):
        template = rng.choice(HIGH_TEMPLATES)
        alerts.append(_make_alert(template, rng))

    #  4. Critical alerts (500) 
    for _ in range(500):
        template = rng.choice(CRITICAL_TEMPLATES)
        alerts.append(_make_alert(template, rng))

    #  5. Inject correlated attack chains 
    chain_alerts = _generate_attack_chains(rng)
    alerts.extend(chain_alerts)

    #  6. Inject duplicates (for dedup testing) 
    dup_count = int(len(alerts) * 0.03)  # ~3% duplicates
    for _ in range(dup_count):
        original = rng.choice(alerts[:len(alerts) - len(chain_alerts)])
        dup = original.model_copy(deep=True)
        dup.id = str(uuid.uuid4())
        dup.timestamp = original.timestamp + timedelta(minutes=rng.randint(1, 10))
        alerts.append(dup)

    #  7. Inject known false positives 
    for _ in range(50):
        template = rng.choice(MEDIUM_TEMPLATES + HIGH_TEMPLATES)
        alert = _make_alert(template, rng)
        alert.is_known_true_positive = False
        alert.confidence = rng.uniform(0.05, 0.15)
        alerts.append(alert)

    # Shuffle to simulate real-world disorder
    rng.shuffle(alerts)

    # Trim to target count
    if n is not None:
        return alerts[:n]
    return alerts[:10000]


def _make_alert(template: dict, rng: random.Random) -> Alert:
    """Build a single Alert from a template."""
    now = datetime.now(timezone.utc)
    hours_ago = rng.uniform(0, 12)
    timestamp = now - timedelta(hours=hours_ago)

    src_ip = _rand_ip()
    ext_ip = _rand_ext_ip(malicious=rng.random() < 0.05)
    hostname = _rand_host()
    user = _rand_user()

    conf_low, conf_high = template.get("confidence_range", (0.3, 0.7))
    confidence = round(rng.uniform(conf_low, conf_high), 2)
    asset_crit = round(rng.uniform(
        *template.get("asset_crit", (0.2, 0.7))
    ), 2)

    # Some alerts come from external IPs (phishing, brute force, C2)
    if template["category"] in ("initial_access", "phishing", "command_and_control") and rng.random() < 0.4:
        src_ip = ext_ip

    return Alert(
        title=template["title"],
        description=template["description"],
        source=template["source"],
        severity=template["severity"],
        category=template["category"],
        timestamp=timestamp,
        metadata=AlertMetadata(
            source_ip=src_ip,
            destination_ip=_rand_ip() if rng.random() < 0.5 else None,
            hostname=hostname,
            user=user,
            rule_id=rng.choice(RULE_IDS),
            mitre_technique=template.get("mitre"),
        ),
        confidence=confidence,
        asset_criticality=asset_crit,
        threat_intel_match=template.get("threat_intel", False) and rng.random() < 0.7,
    )


def _generate_attack_chains(rng: random.Random) -> list[Alert]:
    """Generate 3 correlated attack chains that a real attacker would trigger."""
    chains = []

    # Chain 1: Ransomware kill-chain (5 alerts, same attacker, escalating)
    attacker_ip = "10.0.5.32"
    victim_host = "WS-PROD-03"
    chain1_templates = [
        {"title": "Initial phishing email delivered", "description": "Targeted spearphish with macro attachment.", "source": "email", "severity": "medium", "category": "phishing", "confidence": 0.8, "asset_crit": 0.9, "mitre": "T1566", "offset_min": -360},
        {"title": "Macro execution detected", "description": "VBA macro executed PowerShell downloader.", "source": "edr", "severity": "high", "category": "execution", "confidence": 0.88, "asset_crit": 0.9, "mitre": "T1204", "offset_min": -300},
        {"title": "Credential dump on WS-PROD-03", "description": "Mimikatz executed to harvest credentials.", "source": "edr", "severity": "critical", "category": "credential_access", "confidence": 0.95, "asset_crit": 0.95, "mitre": "T1003", "threat_intel": True, "offset_min": -240},
        {"title": "Lateral movement to DC-01", "description": "PsExec used with stolen credentials.", "source": "siem", "severity": "critical", "category": "lateral_movement", "confidence": 0.92, "asset_crit": 1.0, "mitre": "T1021", "offset_min": -180},
        {"title": "Ransomware encryption active", "description": "Mass file encryption with shadow copy deletion.", "source": "edr", "severity": "critical", "category": "malware", "confidence": 0.97, "asset_crit": 1.0, "mitre": "T1486", "threat_intel": True, "offset_min": -120},
    ]
    for t in chain1_templates:
        chains.append(_make_chain_alert(t, attacker_ip, victim_host, "svc-backup", rng))

    # Chain 2: Credential theft campaign (3 alerts)
    attacker_ip2 = "10.0.4.18"
    chain2_templates = [
        {"title": "Kerberoasting detected", "description": "SPN request pattern consistent with Kerberoasting.", "source": "siem", "severity": "high", "category": "credential_access", "confidence": 0.85, "asset_crit": 0.85, "mitre": "T1558", "offset_min": -200},
        {"title": "Password spray from internal host", "description": "Multiple accounts targeted with common passwords.", "source": "siem", "severity": "high", "category": "credential_access", "confidence": 0.82, "asset_crit": 0.8, "mitre": "T1110", "offset_min": -150},
        {"title": "Golden ticket suspected", "description": "TGT with unusual lifetime and encryption.", "source": "siem", "severity": "critical", "category": "credential_access", "confidence": 0.9, "asset_crit": 0.95, "mitre": "T1558", "threat_intel": True, "offset_min": -100},
    ]
    for t in chain2_templates:
        chains.append(_make_chain_alert(t, attacker_ip2, "DC-01", "SYSTEM", rng))

    # Chain 3: Data exfiltration sequence (3 alerts)
    attacker_ip3 = "10.0.5.32"  # same attacker as chain 1
    chain3_templates = [
        {"title": "Suspicious data staging", "description": "7z archive created with database dumps.", "source": "edr", "severity": "high", "category": "collection", "confidence": 0.8, "asset_crit": 0.85, "mitre": "T1560", "offset_min": -90},
        {"title": "Large outbound transfer initiated", "description": "2.3GB transfer to non-US IP started.", "source": "firewall", "severity": "high", "category": "data_exfiltration", "confidence": 0.85, "asset_crit": 0.85, "mitre": "T1048", "offset_min": -60},
        {"title": "DNS tunneling for exfil confirmed", "description": "High-entropy DNS queries to attacker domain.", "source": "ndr", "severity": "critical", "category": "data_exfiltration", "confidence": 0.9, "asset_crit": 0.85, "mitre": "T1048", "threat_intel": True, "offset_min": -30},
    ]
    for t in chain3_templates:
        chains.append(_make_chain_alert(t, attacker_ip3, "DB-PROD", "svc-backup", rng))

    return chains


def _make_chain_alert(
    template: dict,
    src_ip: str,
    hostname: str,
    user: str,
    rng: random.Random,
) -> Alert:
    """Build an alert as part of an attack chain."""
    now = datetime.now(timezone.utc)
    timestamp = now + timedelta(minutes=template.get("offset_min", 0))

    return Alert(
        title=template["title"],
        description=template["description"],
        source=template["source"],
        severity=template["severity"],
        category=template["category"],
        timestamp=timestamp,
        metadata=AlertMetadata(
            source_ip=src_ip,
            destination_ip=_rand_ip(),
            hostname=hostname,
            user=user,
            rule_id=f"CHAIN-{rng.randint(1000,9999)}",
            mitre_technique=template.get("mitre"),
        ),
        confidence=template.get("confidence", 0.7),
        asset_criticality=template.get("asset_crit", 0.5),
        threat_intel_match=template.get("threat_intel", False),
    )
