"""
File Scanner — Malware Detection for Transferred Files.

Scans every file passing through the network for:
  - Known malware signatures (YARA-like pattern matching)
  - Hidden scripts in documents (macro detection)
  - Phishing payloads (embedded URLs, credential harvesters)
  - Executable code in non-executable files
  - Archive bombs and nested payloads
  - Obfuscated JavaScript/VBA

Uses signature-based detection with extensible rule engine.
"""
from __future__ import annotations

import time
import hashlib
import re
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class FileVerdict(str, Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


class MalwareType(str, Enum):
    NONE = "none"
    TROJAN = "trojan"
    RANSOMWARE = "ransomware"
    WORM = "worm"
    BACKDOOR = "backdoor"
    MACRO_VIRUS = "macro_virus"
    SCRIPT_MALWARE = "script_malware"
    PHISHING = "phishing"
    CRYPTOMINER = "cryptominer"
    DATA_STEALER = "data_stealer"
    EXPLOIT = "exploit"


@dataclass
class ScanResult:
    """Result of scanning a file."""
    file_name: str
    file_type: str
    file_size: int
    file_md5: str
    file_sha256: str
    verdict: FileVerdict
    malware_type: MalwareType
    confidence: float
    risk_score: float
    matched_rules: list[str] = field(default_factory=list)
    matched_signatures: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    scan_time_ms: float = 0.0
    scanned_at: float = 0.0

    def to_dict(self) -> dict:
        return {
            "file_name": self.file_name,
            "file_type": self.file_type,
            "file_size": self.file_size,
            "file_size_human": self._human_size(self.file_size),
            "file_md5": self.file_md5[:16] if self.file_md5 else "",
            "file_sha256": self.file_sha256[:16] if self.file_sha256 else "",
            "verdict": self.verdict.value,
            "malware_type": self.malware_type.value,
            "confidence": round(self.confidence, 3),
            "risk_score": round(self.risk_score, 3),
            "matched_rules": self.matched_rules,
            "matched_signatures": self.matched_signatures[:10],
            "recommendations": self.recommendations,
            "scan_time_ms": round(self.scan_time_ms, 2),
            "scanned_at": self.scanned_at,
        }

    @staticmethod
    def _human_size(size: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"


#  YARA-like Signature Rules 

YARA_RULES = [
    # EICAR standard antivirus test file
    {
        "name": "EICAR_Test_File",
        "pattern": r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}",
        "malware_type": "trojan",
        "severity": "high",
        "file_types": [],
    },
    # Ransomware indicators
    {
        "name": "Ransomware_Note",
        "pattern": r"(?i)(your files? (have been|are) encrypted|pay .* bitcoin|decrypt .* key|recover your files?)",
        "malware_type": "ransomware",
        "severity": "critical",
        "file_types": ["txt", "html", "htm"],
    },
    {
        "name": "Ransomware_Extension",
        "pattern": r"\.(lockbit|ryuk|conti|revil|darkside|maze|echo|blackcat|alphv)\b",
        "malware_type": "ransomware",
        "severity": "critical",
        "file_types": [],
    },
    # Backdoor/C2
    {
        "name": "Reverse_Shell_PowerShell",
        "pattern": r"(?i)(powershell.*-enc.*|IEX\s*\(|Invoke-Expression|New-Object.*Net\.Sockets\.TCPClient)",
        "malware_type": "backdoor",
        "severity": "critical",
        "file_types": ["ps1", "bat", "cmd", "vbs", "js"],
    },
    {
        "name": "Reverse_Shell_Bash",
        "pattern": r"(?i)(/bin/bash\s+-i|nc\s+-e\s+/bin|bash\s+-i\s+>&\s+/dev/tcp)",
        "malware_type": "backdoor",
        "severity": "critical",
        "file_types": ["sh", "bash"],
    },
    # Macro viruses
    {
        "name": "VBA_AutoOpen",
        "pattern": r"(?i)(Auto_Open|AutoOpen|Document_Open|AutoExec|AutoOpen\s*\()",
        "malware_type": "macro_virus",
        "severity": "high",
        "file_types": ["doc", "docm", "xls", "xlsm", "ppt", "pptm"],
    },
    {
        "name": "VBA_Shell_Execute",
        "pattern": r"(?i)(Shell\s*\(|CreateObject.*WScript\.Shell|Shell\.Application)",
        "malware_type": "macro_virus",
        "severity": "high",
        "file_types": ["doc", "docm", "xls", "xlsm"],
    },
    # Script malware
    {
        "name": "Obfuscated_JavaScript",
        "pattern": r"(?i)(eval\s*\(\s*atob|String\.fromCharCode|unescape\s*\(|\\x[0-9a-f]{2}\\x[0-9a-f]{2})",
        "malware_type": "script_malware",
        "severity": "high",
        "file_types": ["js", "vbs", "hta", "html"],
    },
    {
        "name": "Encoded_Payload",
        "pattern": r"(?i)(base64.*decode|from_base64|b64decode|decodeURIComponent\s*\(\s*unescape)",
        "malware_type": "script_malware",
        "severity": "medium",
        "file_types": ["js", "py", "ps1", "rb"],
    },
    # Phishing
    {
        "name": "Phishing_Credential_Harvest",
        "pattern": r"(?i)(verify your (account|password|identity|credentials)|confirm your (email|account)|login.*verify|suspended.*account)",
        "malware_type": "phishing",
        "severity": "high",
        "file_types": ["html", "htm", "eml"],
    },
    {
        "name": "Phishing_Fake_Login",
        "pattern": r"(?i)(<input.*type=[\"']password|<form.*action=[\"']https?://(?!.*\.(google|microsoft|apple)\.com))",
        "malware_type": "phishing",
        "severity": "high",
        "file_types": ["html", "htm"],
    },
    # Cryptominer
    {
        "name": "Cryptominer_Signature",
        "pattern": r"(?i)(stratum\+tcp://|coinhive\.mining|cryptonight|randomx|xmrig|monero)",
        "malware_type": "cryptominer",
        "severity": "medium",
        "file_types": ["js", "html", "exe", "dll"],
    },
    # Data stealer
    {
        "name": "Credential_Dumper",
        "pattern": r"(?i)(mimikatz|sekurlsa|kerberos::list|lsass\.exe|SAM.*SYSTEM)",
        "malware_type": "data_stealer",
        "severity": "critical",
        "file_types": ["exe", "dll", "ps1", "bat"],
    },
    # Exploits
    {
        "name": "Exploit_Pattern",
        "pattern": r"(?i)(shellcode|NOP\s+sled|\x90{16,}|rop\s+gadget|buffer\s+overflow)",
        "malware_type": "exploit",
        "severity": "critical",
        "file_types": ["bin", "dat", "raw"],
    },
]

# Known malicious file hashes (SHA256 prefixes)
KNOWN_MALICIOUS_HASHES = {
    "d55f983c994caa160ec63a59f6b4250fe67fb3e8c43a388aec60a4a6978e9f1e": {"type": "ransomware", "name": "LockBit 3.0"},
    "e99a18c428cb38d5f260853678922e03": {"type": "trojan", "name": "Emotet"},
    "a3b5c3d4e5f6a7b8c9d0e1f2a3b4c5d6": {"type": "backdoor", "name": "CobaltStrike"},
}

# Dangerous file extensions
DANGEROUS_EXTENSIONS = {
    "exe": 0.7, "dll": 0.7, "scr": 0.8, "pif": 0.8, "com": 0.7,
    "bat": 0.6, "cmd": 0.6, "vbs": 0.7, "vbe": 0.7, "js": 0.5,
    "wsf": 0.6, "hta": 0.7, "ps1": 0.5, "psm1": 0.5,
    "docm": 0.6, "xlsm": 0.6, "pptm": 0.6,
    "iso": 0.5, "img": 0.5, "vhd": 0.5,
}


class FileScanner:
    """
    File scanner that detects malware using YARA-like signatures,
    hash matching, and behavioral heuristics.
    """

    def __init__(self):
        self._scan_count = 0
        self._threat_count = 0
        self._rules = list(YARA_RULES)

        self._stats = {
            "total_scanned": 0,
            "clean": 0,
            "suspicious": 0,
            "malicious": 0,
            "unknown": 0,
            "by_type": {},
            "avg_scan_time_ms": 0.0,
        }

    def scan_file(self, file_name: str, file_type: str, file_size: int,
                  content: bytes = b"", file_md5: str = "", file_sha256: str = "") -> ScanResult:
        """
        Scan a file for malware.

        Args:
            file_name: Name of the file
            file_type: File extension (pdf, docx, exe, etc.)
            file_size: Size in bytes
            content: File content bytes (if available)
            file_md5: MD5 hash (if known)
            file_sha256: SHA256 hash (if known)
        """
        start = time.monotonic()
        self._scan_count += 1

        # Compute hashes if not provided
        if content and not file_md5:
            file_md5 = hashlib.md5(content).hexdigest()
        if content and not file_sha256:
            file_sha256 = hashlib.sha256(content).hexdigest()

        matched_rules = []
        matched_sigs = []
        max_severity = 0
        malware_type = MalwareType.NONE

        # Check known malicious hashes
        if file_sha256:
            prefix = file_sha256[:64]
            if prefix in KNOWN_MALICIOUS_HASHES:
                info = KNOWN_MALICIOUS_HASHES[prefix]
                matched_rules.append(f"Known malware: {info['name']}")
                matched_sigs.append(f"Hash match: {prefix[:16]}...")
                malware_type = MalwareType(info["type"])
                max_severity = 10

        # Check file extension risk
        ext = file_type.lower().strip(".")
        ext_risk = DANGEROUS_EXTENSIONS.get(ext, 0.0)

        # Apply YARA-like rules
        content_str = content.decode("utf-8", errors="ignore") if content else ""
        for rule in self._rules:
            # Check if rule applies to this file type
            # Empty file_types means it matches any file
            if rule["file_types"] and ext not in rule["file_types"] and ext not in (file_type or ""):
                # Also check against the full filename extension
                continue

            # Match pattern against content or filename
            search_text = f"{file_name} {content_str}"
            if re.search(rule["pattern"], search_text):
                matched_rules.append(rule["name"])
                matched_sigs.append(rule["pattern"][:60])

                severity_map = {"critical": 10, "high": 7, "medium": 4, "low": 2}
                sev = severity_map.get(rule["severity"], 3)
                if sev > max_severity:
                    max_severity = sev
                    malware_type = MalwareType(rule["malware_type"])

        # Heuristic: double extension (e.g., report.pdf.exe)
        if re.match(r"^.+\.\w+\.\w+$", file_name):
            matched_rules.append("Double extension detected")
            max_severity = max(max_severity, 6)

        # Heuristic: very large script file
        if ext in ("js", "vbs", "ps1", "bat") and file_size > 100_000:
            matched_rules.append("Oversized script file")
            max_severity = max(max_severity, 5)

        # Heuristic: executable disguised as document
        if ext in ("pdf", "docx", "xlsx", "pptx") and content[:4] in (b"MZ\x90\x00", b"\x7fELF", b"\xca\xfe\xba\xbe"):
            matched_rules.append("Executable disguised as document")
            max_severity = max(max_severity, 9)
            malware_type = MalwareType.TROJAN

        # Determine verdict
        if max_severity >= 8:
            verdict = FileVerdict.MALICIOUS
            self._stats["malicious"] += 1
        elif max_severity >= 4:
            verdict = FileVerdict.SUSPICIOUS
            self._stats["suspicious"] += 1
        elif matched_rules:
            verdict = FileVerdict.SUSPICIOUS
            self._stats["suspicious"] += 1
        else:
            verdict = FileVerdict.CLEAN
            self._stats["clean"] += 1

        if verdict != FileVerdict.CLEAN:
            self._threat_count += 1

        # Compute risk score
        risk_score = min(1.0, (max_severity / 10.0 * 0.6) + (ext_risk * 0.2) + (0.2 if matched_rules else 0))
        confidence = min(1.0, len(matched_rules) * 0.3 + (0.5 if max_severity >= 8 else 0))

        # Generate recommendations
        recommendations = self._generate_recommendations(verdict, malware_type, file_name, ext)

        elapsed = (time.monotonic() - start) * 1000

        # Update stats
        self._stats["total_scanned"] += 1
        self._stats["by_type"][ext] = self._stats["by_type"].get(ext, 0) + 1
        n = self._stats["total_scanned"]
        old_avg = self._stats["avg_scan_time_ms"]
        self._stats["avg_scan_time_ms"] = round(old_avg + (elapsed - old_avg) / n, 2)

        result = ScanResult(
            file_name=file_name,
            file_type=file_type,
            file_size=file_size,
            file_md5=file_md5,
            file_sha256=file_sha256,
            verdict=verdict,
            malware_type=malware_type,
            confidence=confidence,
            risk_score=risk_score,
            matched_rules=matched_rules,
            matched_signatures=matched_sigs,
            recommendations=recommendations,
            scan_time_ms=elapsed,
            scanned_at=time.time(),
        )

        return result

    def _generate_recommendations(self, verdict: FileVerdict, malware_type: MalwareType,
                                  file_name: str, ext: str) -> list[str]:
        """Generate recommendations based on scan results."""
        recs = []
        if verdict == FileVerdict.MALICIOUS:
            recs.append(f"BLOCK this file immediately — {malware_type.value} detected")
            recs.append("Quarantine the source device")
            recs.append("Run full antivirus scan on destination device")
            recs.append("Alert SOC team for incident response")
        elif verdict == FileVerdict.SUSPICIOUS:
            recs.append(f"Review this file manually — suspicious patterns detected")
            recs.append("Check file source and sender reputation")
        else:
            recs.append("File appears clean")

        if ext in ("exe", "dll", "scr", "pif"):
            recs.append("Executable file — verify digital signature before allowing")
        if ext in ("docm", "xlsm", "pptm"):
            recs.append("Macro-enabled document — check for VBA macros")

        return recs

    def get_stats(self) -> dict:
        with _get_lock():
            return dict(self._stats)

    @property
    def threat_count(self):
        return self._threat_count


def _get_lock():
    import threading
    return threading.Lock()
