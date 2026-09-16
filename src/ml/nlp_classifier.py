"""NLP Threat Classifier — analyzes alert text for threat indicators.

Uses keyword extraction, TF-IDF-like scoring, and pattern matching
to classify alert text into threat categories and confidence levels.

No heavy ML dependencies (no transformers/torch) — uses a lightweight
approach with weighted keyword vectors and cosine similarity to
predefined threat templates.

This complements the structured-field models by catching threats that
are only described in natural language text.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from typing import Optional


class ThreatVocabulary:
    """Predefined threat indicator vocabulary with weights."""

    HIGH_SEVERITY_TERMS = {
        "ransomware": 1.0, "mimikatz": 0.95, "cobalt strike": 0.95,
        "emotet": 0.9, "trickbot": 0.9, "credential dump": 0.9,
        "zero-day": 0.95, "apt": 0.85, "data breach": 0.9,
        "exfiltration": 0.85, "lateral movement": 0.85, "privilege escalation": 0.85,
        "rootkit": 0.9, "backdoor": 0.85, "keylogger": 0.85,
        "exploit": 0.8, "shellcode": 0.85, "payload": 0.75,
        "c2 server": 0.9, "command and control": 0.9, "beacon": 0.85,
        "credential harvesting": 0.85, "pass-the-hash": 0.9, "golden ticket": 0.95,
        "domain admin compromise": 0.95, "lsass": 0.9, "kerberoasting": 0.85,
        "data encrypted": 0.9, "shadow copy": 0.85, "vssadmin": 0.8,
    }

    MEDIUM_SEVERITY_TERMS = {
        "suspicious": 0.6, "unauthorized": 0.65, "anomaly": 0.5,
        "brute force": 0.7, "failed login": 0.5, "password spray": 0.7,
        "phishing": 0.65, "malicious": 0.7, "threat": 0.5,
        "scan": 0.4, "reconnaissance": 0.5, "enumeration": 0.55,
        "powershell encoded": 0.7, "base64": 0.55, "obfuscated": 0.65,
        "scheduled task": 0.5, "registry modification": 0.55,
        "service installation": 0.55, "wmi": 0.5, "lateral": 0.6,
        "persistence": 0.6, "evasion": 0.6, "defense evasion": 0.65,
        "process injection": 0.7, "hollowing": 0.7,
        "credential": 0.6, "token manipulation": 0.65,
    }

    LOW_SEVERITY_TERMS = {
        "informational": 0.1, "routine": 0.1, "audit": 0.1,
        "normal": 0.1, "success": 0.1, "completed": 0.1,
        "benign": 0.1, "expected": 0.1, "standard": 0.1,
        "port scan": 0.3, "dns query": 0.2, "certificate": 0.15,
        "configuration change": 0.2, "policy update": 0.2,
    }

    TECHNIQUE_PATTERNS = {
        r"powershell|cmd\.exe|wscript|cscript": "T1059",
        r"mimikatz|lsass|credential dump|hash dump": "T1003",
        r"psexec|wmic.*remote|smb.*exec": "T1021",
        r"phishing|spearphish|credential harvest": "T1566",
        r"exfil|data.*transfer|upload.*external|dns.*tunnel": "T1048",
        r"c2|command.*control|beacon|callback|reverse.*shell": "T1071",
        r"scan|nmap|recon|enumerat": "T1046",
        r"ransomware|encrypt|shadow.*copy|vssadmin": "T1486",
        r"rootkit|hook|inject|hollow": "T1014",
        r"scheduled.*task|startup|registry.*run|service.*install": "T1547",
        r"brute.*force|password.*spray|credential.*stuff": "T1110",
        r"exploit|overflow|injection|spray": "T1190",
        r"tor|anonymi|proxy|vpn.*tunnel": "T1090",
        r"sudo|privilege.*escalat|admin.*access|uac.*bypass": "T1548",
    }


class NLPThreatClassifier:
    """Classify alert text into threat categories with confidence."""

    def __init__(self):
        self.vocab = ThreatVocabulary()
        self._classification_history: list[dict] = []

    def classify(self, title: str, description: str = "") -> dict:
        """Classify alert text and return threat assessment.

        Returns:
            dict with:
              - threat_level: "critical", "high", "medium", "low", "info"
              - confidence: 0.0-1.0
              - matched_terms: list of matched threat indicators
              - detected_techniques: list of MITRE techniques found
              - text_features: extracted features for the ensemble
        """
        text = f"{title} {description}".lower().strip()
        if not text:
            return self._empty_result()

        # 1. Score against vocabulary
        high_matches = self._match_terms(text, self.vocab.HIGH_SEVERITY_TERMS)
        medium_matches = self._match_terms(text, self.vocab.MEDIUM_SEVERITY_TERMS)
        low_matches = self._match_terms(text, self.vocab.LOW_SEVERITY_TERMS)

        # 2. Detect MITRE techniques from text patterns
        detected_techniques = self._detect_techniques(text)

        # 3. Compute text-based threat score
        high_score = sum(high_matches.values()) / max(len(high_matches), 1) if high_matches else 0
        medium_score = sum(medium_matches.values()) / max(len(medium_matches), 1) if medium_matches else 0
        low_score = sum(low_matches.values()) / max(len(low_matches), 1) if low_matches else 0

        # Weighted combination
        threat_score = (
            high_score * 0.6 +
            medium_score * 0.3 +
            low_score * 0.1
        )

        # Bonus for technique detection
        if detected_techniques:
            threat_score = min(1.0, threat_score + 0.1 * len(detected_techniques))

        # 4. Classify into level
        if threat_score >= 0.7:
            level = "critical"
        elif threat_score >= 0.5:
            level = "high"
        elif threat_score >= 0.3:
            level = "medium"
        elif threat_score >= 0.1:
            level = "low"
        else:
            level = "info"

        # 5. Confidence based on match density
        total_matches = len(high_matches) + len(medium_matches) + len(low_matches)
        word_count = len(text.split())
        match_density = total_matches / max(word_count, 1)
        confidence = min(1.0, match_density * 2 + 0.3 * len(detected_techniques))

        # Combine all matched terms
        all_matches = {}
        all_matches.update(high_matches)
        all_matches.update(medium_matches)
        all_matches.update(low_matches)

        result = {
            "threat_level": level,
            "threat_score": round(threat_score, 3),
            "confidence": round(confidence, 3),
            "matched_terms": list(all_matches.keys()),
            "matched_scores": {k: round(v, 3) for k, v in all_matches.items()},
            "detected_techniques": detected_techniques,
            "text_features": {
                "high_term_count": len(high_matches),
                "medium_term_count": len(medium_matches),
                "low_term_count": len(low_matches),
                "technique_count": len(detected_techniques),
                "text_length": len(text),
                "word_count": word_count,
                "has_ip_pattern": bool(re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', text)),
                "has_url_pattern": bool(re.search(r'https?://', text)),
                "has_hash_pattern": bool(re.search(r'[a-f0-9]{32,64}', text)),
            },
        }

        self._classification_history.append({
            "title": title[:50],
            "level": level,
            "score": threat_score,
            "techniques": detected_techniques,
        })

        return result

    def classify_batch(self, alerts: list[tuple[str, str]]) -> list[dict]:
        """Classify a batch of (title, description) pairs."""
        return [self.classify(title, desc) for title, desc in alerts]

    def get_stats(self) -> dict:
        if not self._classification_history:
            return {"total_classified": 0}

        levels = Counter(h["level"] for h in self._classification_history)
        avg_score = sum(h["score"] for h in self._classification_history) / len(self._classification_history)

        return {
            "total_classified": len(self._classification_history),
            "level_distribution": dict(levels),
            "avg_threat_score": round(avg_score, 3),
        }

    #  Internal 

    def _match_terms(self, text: str, vocabulary: dict) -> dict[str, float]:
        """Match text against a term vocabulary."""
        matches = {}
        for term, weight in vocabulary.items():
            if term in text:
                matches[term] = weight
        return matches

    def _detect_techniques(self, text: str) -> list[str]:
        """Detect MITRE ATT&CK techniques from text patterns."""
        techniques = []
        for pattern, technique in self.vocab.TECHNIQUE_PATTERNS.items():
            if re.search(pattern, text, re.IGNORECASE):
                if technique not in techniques:
                    techniques.append(technique)
        return techniques

    def _empty_result(self) -> dict:
        return {
            "threat_level": "info",
            "threat_score": 0.0,
            "confidence": 0.0,
            "matched_terms": [],
            "matched_scores": {},
            "detected_techniques": [],
            "text_features": {
                "high_term_count": 0, "medium_term_count": 0, "low_term_count": 0,
                "technique_count": 0, "text_length": 0, "word_count": 0,
                "has_ip_pattern": False, "has_url_pattern": False, "has_hash_pattern": False,
            },
        }
