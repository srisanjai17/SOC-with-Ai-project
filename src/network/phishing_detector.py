"""NLP Phishing URL Detector — classifies URLs as phishing or legitimate.

Uses TF-IDF vectorization + keyword scoring + domain analysis to detect
phishing URLs without external APIs. Runs entirely offline.

Features:
  - TF-IDF on URL path/query tokens
  - Keyword scoring (suspicious words in URLs)
  - Domain analysis (TLD, length, entropy, DGA detection)
  - Structural analysis (https, subdomains, special chars)
  - Combined score with configurable threshold
"""

from __future__ import annotations

import math
import re
import time
import logging
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)


class Verdict(str, Enum):
    PHISHING = "phishing"
    LEGITIMATE = "legitimate"
    SUSPICIOUS = "suspicious"
    UNKNOWN = "unknown"


@dataclass
class URLAnalysis:
    """Result of analyzing a single URL."""
    url: str
    verdict: Verdict
    confidence: float
    risk_score: float
    features: dict = field(default_factory=dict)
    matched_keywords: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    domain: str = ""
    tld: str = ""
    analysis_time_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "verdict": self.verdict.value,
            "confidence": round(self.confidence, 3),
            "risk_score": round(self.risk_score, 3),
            "domain": self.domain,
            "tld": self.tld,
            "features": self.features,
            "matched_keywords": self.matched_keywords,
            "reasons": self.reasons,
            "analysis_time_ms": round(self.analysis_time_ms, 2),
        }


#  Phishing Keywords 

PHISHING_KEYWORDS = {
    # Credential theft
    "login": 0.4, "signin": 0.5, "verify": 0.6, "authenticate": 0.5,
    "confirm": 0.4, "account": 0.4, "password": 0.6, "credential": 0.5,
    "update": 0.3, "secure": 0.4, "banking": 0.6, "wallet": 0.5,
    # Urgency
    "urgent": 0.6, "immediate": 0.5, "suspended": 0.7, "locked": 0.6,
    "expired": 0.5, "deadline": 0.4, "warning": 0.4, "alert": 0.3,
    "notice": 0.3, "action": 0.3, "required": 0.3,
    # Financial
    "payment": 0.4, "invoice": 0.4, "refund": 0.5, "transfer": 0.3,
    "bitcoin": 0.7, "crypto": 0.5, "wallet": 0.4, "deposit": 0.4,
    # Tech/IT
    "admin": 0.3, "panel": 0.3, "console": 0.3, "dashboard": 0.2,
    "php": 0.3, "cgi": 0.4, "bin": 0.3, "exec": 0.4, "shell": 0.5,
    # Deception
    "free": 0.4, "prize": 0.6, "winner": 0.7, "congratulations": 0.6,
    "claim": 0.5, "offer": 0.3, "discount": 0.3, "bonus": 0.4,
    "click": 0.3, "here": 0.2, "now": 0.2, "today": 0.2,
}

# Known phishing domain patterns
PHISHING_DOMAIN_PATTERNS = [
    r"paypal-?secure", r"apple-?id", r"microsoft-?365", r"google-?security",
    r"amazon-?verify", r"facebook-?login", r"netflix-?account", r"bank-?of-",
    r"crypto-?wallet", r"metamask-?", r"coinbase-?verify", r"binance-?secure",
    r" dhl[.-]", r"fedex[.-]track", r"usps[.-]com", r"ups[.-]deliver",
]

# Legitimate TLDs
LEGITIMATE_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "io", "co", "dev", "app",
    "cloud", "ai", "tech", "online", "store", "site", "xyz",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "buzz", "icu", "wang", "club",
    "work", "click", "link", "download", "racing", "win",
}


#  TF-IDF Implementation 

class TFIDFVectorizer:
    """Lightweight TF-IDF vectorizer for URL tokens."""

    def __init__(self, max_features: int = 500):
        self.max_features = max_features
        self.idf: dict[str, float] = {}
        self.vocabulary: list[str] = []
        self._doc_count = 0
        self._doc_freq: Counter = Counter()
        self._fitted = False

    def _tokenize(self, text: str) -> list[str]:
        """Tokenize URL into meaningful tokens."""
        # Split on non-alphanumeric
        tokens = re.split(r'[^a-zA-Z0-9]', text.lower())
        # Remove very short tokens
        tokens = [t for t in tokens if len(t) >= 2]
        return tokens

    def fit(self, documents: list[str]):
        """Build IDF from a corpus of URLs."""
        self._doc_count = len(documents)
        for doc in documents:
            tokens = set(self._tokenize(doc))
            for token in tokens:
                self._doc_freq[token] += 1

        # Compute IDF
        for token, freq in self._doc_freq.items():
            self.idf[token] = math.log((self._doc_count + 1) / (freq + 1)) + 1

        # Keep top features by IDF
        self.vocabulary = sorted(self.idf.keys(), key=lambda t: -self.idf[t])[:self.max_features]
        self._fitted = True

    def transform(self, text: str) -> dict[str, float]:
        """Transform a single URL into TF-IDF features."""
        tokens = self._tokenize(text)
        if not tokens:
            return {}

        tf = Counter(tokens)
        total = len(tokens)
        features = {}

        for token in self.vocabulary:
            if token in tf:
                tf_val = tf[token] / total
                idf_val = self.idf.get(token, 1.0)
                features[f"tfidf_{token}"] = tf_val * idf_val

        return features


#  Phishing Detector 

class PhishingDetector:
    """NLP-based phishing URL detector using TF-IDF + keyword scoring."""

    # Thresholds
    PHISHING_THRESHOLD = 0.6
    SUSPICIOUS_THRESHOLD = 0.35

    def __init__(self):
        self._tfidf = TFIDFVectorizer(max_features=300)
        self._stats = {
            "total_analyzed": 0,
            "phishing_detected": 0,
            "suspicious_detected": 0,
            "legitimate_detected": 0,
            "avg_analysis_time_ms": 0.0,
        }
        self._trained = False
        self._train()

    def _train(self):
        """Train TF-IDF on a built-in corpus of phishing + legitimate URLs."""
        phishing_urls = [
            "http://paypal-secure-login.com/verify/account",
            "https://apple-id-verification.com/signin/confirm",
            "http://microsoft-365-security.com/admin/panel",
            "https://google-security-alert.com/warning/account",
            "http://amazon-verify-payment.com/update/card",
            "https://facebook-login-secure.com/auth/confirm",
            "http://netflix-account-suspended.com/renew/now",
            "https://bank-of-america-secure.com/login/verify",
            "http://crypto-wallet-verify.com/confirm/address",
            "https://metamask-security.com/wallet/connect",
            "http://dhl-tracking-update.com/delivery/track",
            "https://fedex-package-alert.com/confirm/delivery",
            "http://usps-delivery-notice.com/track/package",
            "https://ups-shipping-alert.com/verify/address",
            "http://microsoft-support.com/admin/console/exec",
            "https://google-docs-shared.com/view/document",
            "http://dropbox-file-shared.com/download/file",
            "https://onedrive-microsoft.com/access/credential",
            "http://linkedin-profile-view.com/signin/account",
            "https://twitter-account-locked.com/unlock/verify",
        ]

        legitimate_urls = [
            "https://www.google.com/search?q=python+tutorial",
            "https://github.com/user/repo/pull/123",
            "https://stackoverflow.com/questions/12345/how-to",
            "https://docs.python.org/3/library/re.html",
            "https://en.wikipedia.org/wiki/Machine_learning",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
            "https://news.ycombinator.com/item?id=12345",
            "https://www.reddit.com/r/programming/comments",
            "https://mail.google.com/mail/u/0/#inbox",
            "https://calendar.google.com/calendar/r/event",
            "https://drive.google.com/drive/my-drive",
            "https://www.amazon.com/dp/B08N5WRWNW",
            "https://www.netflix.com/title/80057281",
            "https://www.spotify.com/playlist/abc123",
            "https://zoom.us/j/1234567890",
            "https://teams.microsoft.com/l/channel",
            "https://www.office.com/launch/word",
            "https://portal.azure.com/#home",
            "https://console.cloud.google.com/dashboard",
            "https://app.slack.com/client/T00000000/B00000000",
        ]

        self._tfidf.fit(phishing_urls + legitimate_urls)
        self._trained = True

    def analyze_url(self, url: str) -> URLAnalysis:
        """Analyze a single URL for phishing indicators."""
        start = time.monotonic()

        if not self._trained:
            self._train()

        reasons = []
        matched_keywords = []
        features = {}

        #  Extract components 
        url_lower = url.lower()
        domain = self._extract_domain(url)
        tld = domain.split(".")[-1] if "." in domain else ""
        path = url.split("://", 1)[-1] if "://" in url else url

        features["url_length"] = len(url)
        features["domain_length"] = len(domain)
        features["path_length"] = len(path)
        features["has_https"] = 1 if url.startswith("https") else 0
        features["subdomain_count"] = max(0, domain.count(".") - 1)
        features["special_char_count"] = sum(1 for c in url if c in "@!#$%^&*()+=[]{}|;:',<>?")

        #  Keyword scoring 
        keyword_score = 0.0
        tokens = re.split(r'[^a-zA-Z0-9]', url_lower)
        for token in tokens:
            if token in PHISHING_KEYWORDS:
                kw_score = PHISHING_KEYWORDS[token]
                keyword_score += kw_score
                matched_keywords.append(token)
                reasons.append(f"Phishing keyword '{token}' (weight={kw_score})")

        keyword_score = min(1.0, keyword_score / 3.0)  # Normalize
        features["keyword_score"] = keyword_score

        #  TF-IDF scoring 
        tfidf_features = self._tfidf.transform(url)
        tfidf_score = sum(tfidf_features.values()) / max(len(tfidf_features), 1)
        features["tfidf_score"] = tfidf_score

        #  Domain analysis 
        domain_score = 0.0

        # Check domain patterns
        for pattern in PHISHING_DOMAIN_PATTERNS:
            if re.search(pattern, domain):
                domain_score += 0.5
                reasons.append(f"Domain matches phishing pattern: {pattern}")

        # Check if domain impersonates known brands
        brand_patterns = ["paypal", "apple", "microsoft", "google", "amazon",
                         "facebook", "netflix", "bank", "crypto", "dhl", "fedex"]
        for brand in brand_patterns:
            if brand in domain and brand + ".com" != domain:
                domain_score += 0.3
                reasons.append(f"Domain impersonates {brand}")

        # TLD analysis
        if tld in SUSPICIOUS_TLDS:
            domain_score += 0.2
            reasons.append(f"Suspicious TLD: .{tld}")
        elif tld not in LEGITIMATE_TLDS and tld:
            domain_score += 0.1
            reasons.append(f"Uncommon TLD: .{tld}")

        # Domain length (phishing domains tend to be longer)
        if len(domain) > 30:
            domain_score += 0.15
            reasons.append(f"Long domain name ({len(domain)} chars)")

        # Subdomain count (phishing often uses many subdomains)
        if features["subdomain_count"] > 2:
            domain_score += 0.2
            reasons.append(f"Excessive subdomains ({features['subdomain_count']})")

        # DGA-like detection (high consonant ratio)
        if len(domain) > 8:
            consonants = sum(1 for c in domain.replace(".", "") if c not in "aeiou")
            ratio = consonants / max(len(domain.replace(".", "")), 1)
            if ratio > 0.7:
                domain_score += 0.3
                reasons.append(f"DGA-like domain (consonant ratio={ratio:.2f})")

        domain_score = min(1.0, domain_score)
        features["domain_score"] = domain_score

        #  Structural analysis 
        struct_score = 0.0

        if not url.startswith("https"):
            struct_score += 0.1
            reasons.append("No HTTPS")

        if features["special_char_count"] > 3:
            struct_score += 0.15
            reasons.append(f"Many special characters ({features['special_char_count']})")

        # IP address in URL
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            struct_score += 0.4
            reasons.append("IP address in URL (common in phishing)")

        # Encoded characters
        if "%2" in url or "%0" in url:
            struct_score += 0.15
            reasons.append("URL encoding detected (obfuscation)")

        struct_score = min(1.0, struct_score)
        features["structural_score"] = struct_score

        #  Combined score 
        combined = (
            keyword_score * 0.35 +
            tfidf_score * 0.15 +
            domain_score * 0.35 +
            struct_score * 0.15
        )

        # Bonus: keyword + domain agreement boosts score
        if keyword_score > 0.3 and domain_score > 0.2:
            combined = min(1.0, combined * 1.25)

        # Verdict
        if combined >= self.PHISHING_THRESHOLD:
            verdict = Verdict.PHISHING
        elif combined >= self.SUSPICIOUS_THRESHOLD:
            verdict = Verdict.SUSPICIOUS
        else:
            verdict = Verdict.LEGITIMATE

        confidence = min(1.0, combined * 1.3)  # Boost confidence slightly

        #  Update stats 
        elapsed_ms = (time.monotonic() - start) * 1000
        self._stats["total_analyzed"] += 1
        if verdict == Verdict.PHISHING:
            self._stats["phishing_detected"] += 1
        elif verdict == Verdict.SUSPICIOUS:
            self._stats["suspicious_detected"] += 1
        else:
            self._stats["legitimate_detected"] += 1
        self._stats["avg_analysis_time_ms"] = (
            self._stats["avg_analysis_time_ms"] * 0.95 + elapsed_ms * 0.05
        )

        return URLAnalysis(
            url=url,
            verdict=verdict,
            confidence=confidence,
            risk_score=combined,
            features=features,
            matched_keywords=matched_keywords,
            reasons=reasons[:5],
            domain=domain,
            tld=tld,
            analysis_time_ms=elapsed_ms,
        )

    def _extract_domain(self, url: str) -> str:
        """Extract domain from URL."""
        try:
            without_protocol = url.split("://", 1)[-1] if "://" in url else url
            domain = without_protocol.split("/")[0].split("?")[0].split("#")[0]
            return domain.lower()
        except Exception as exc:
            logger.error(f"Error in phishing_detector: {exc}")
            return ""

    def get_stats(self) -> dict:
        """Get detector statistics."""
        return dict(self._stats)


# Module-level singleton instance
phishing_detector = PhishingDetector()
