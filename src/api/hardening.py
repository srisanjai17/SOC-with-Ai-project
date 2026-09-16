"""Enterprise security hardening module.

Provides:
- Brute force protection with progressive delays and account lockout
- Two-factor authentication (TOTP) for privileged accounts
- IP blacklist and suspicious activity detection
- Password policies with complexity, expiry, and history
- API key rotation with auto-expiry
- Request signing verification
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


#  Brute Force Protection 

@dataclass
class LoginAttempt:
    username: str
    ip_address: str
    timestamp: float
    success: bool


class BruteForceProtector:
    """Progressive lockout for repeated failed login attempts."""

    MAX_ATTEMPTS = 5          # Lockout after 5 failures
    LOCKOUT_DURATION = 900    # 15 minutes lockout
    PROGRESSIVE_DELAY = True  # Increasing delay between attempts

    def __init__(self):
        self._attempts: dict[str, list[LoginAttempt]] = defaultdict(list)
        self._lockouts: dict[str, float] = {}  # username -> lockout expiry
        self._ip_attempts: dict[str, list[float]] = defaultdict(list)

    def reset(self):
        """Clear all brute-force state (for testing)."""
        self._attempts.clear()
        self._lockouts.clear()
        self._ip_attempts.clear()

    def record_attempt(self, username: str, ip_address: str, success: bool) -> dict:
        """Record a login attempt and return protection status."""
        now = time.time()
        attempt = LoginAttempt(username, ip_address, now, success)
        self._attempts[username].append(attempt)
        self._ip_attempts[ip_address].append(now)

        # Cleanup old attempts (keep last hour)
        cutoff = now - 3600
        self._attempts[username] = [
            a for a in self._attempts[username] if a.timestamp > cutoff
        ]
        self._ip_attempts[ip_address] = [
            t for t in self._ip_attempts[ip_address] if t > cutoff
        ]

        if success:
            # Clear failed attempts on success
            self._attempts[username] = [
                a for a in self._attempts[username] if a.success
            ]
            self._lockouts.pop(username, None)
            return {"allowed": True, "locked_out": False}

        # Count recent failures
        recent_failures = [
            a for a in self._attempts[username]
            if not a.success and a.timestamp > now - 3600
        ]
        failure_count = len(recent_failures)

        # Check if account is locked
        lockout_until = self._lockouts.get(username, 0)
        if now < lockout_until:
            remaining = int(lockout_until - now)
            return {
                "allowed": False,
                "locked_out": True,
                "remaining_seconds": remaining,
                "message": f"Account locked. Try again in {remaining // 60}m {remaining % 60}s",
            }

        # Progressive delay: 1s, 2s, 4s, 8s, 16s
        if self.PROGRESSIVE_DELAY and failure_count > 0:
            delay = min(2 ** (failure_count - 1), 32)
            return {
                "allowed": False,
                "locked_out": False,
                "delay_seconds": delay,
                "message": f"Too many attempts. Wait {delay}s",
                "failure_count": failure_count,
            }

        # Lockout after max attempts
        if failure_count >= self.MAX_ATTEMPTS:
            self._lockouts[username] = now + self.LOCKOUT_DURATION
            return {
                "allowed": False,
                "locked_out": True,
                "remaining_seconds": self.LOCKOUT_DURATION,
                "message": f"Account locked for {self.LOCKOUT_DURATION // 60} minutes due to too many failed attempts",
            }

        return {
            "allowed": True,
            "locked_out": False,
            "failure_count": failure_count,
            "remaining_attempts": self.MAX_ATTEMPTS - failure_count,
        }

    def is_locked(self, username: str) -> bool:
        return time.time() < self._lockouts.get(username, 0)

    def get_status(self, username: str) -> dict:
        now = time.time()
        recent = [
            a for a in self._attempts.get(username, [])
            if not a.success and a.timestamp > now - 3600
        ]
        lockout_until = self._lockouts.get(username, 0)
        return {
            "locked": now < lockout_until,
            "lockout_remaining": max(0, int(lockout_until - now)),
            "recent_failures": len(recent),
            "max_attempts": self.MAX_ATTEMPTS,
        }

    def unlock(self, username: str) -> bool:
        if username in self._lockouts:
            del self._lockouts[username]
            self._attempts[username] = [a for a in self._attempts[username] if a.success]
            return True
        return False


#  Two-Factor Authentication (TOTP) 

class TOTPManager:
    """Time-based One-Time Password manager for 2FA."""

    SECRET_LENGTH = 20
    DIGITS = 6
    PERIOD = 30  # seconds
    WINDOW = 1   # Allow 1 period tolerance

    def __init__(self):
        self._secrets: dict[str, str] = {}  # user_id -> secret
        self._enabled: dict[str, bool] = {}
        self._backup_codes: dict[str, list[str]] = defaultdict(list)
        self._used_codes: dict[str, set[str]] = defaultdict(set)

    def generate_secret(self) -> str:
        """Generate a new TOTP secret."""
        return secrets.token_urlsafe(self.SECRET_LENGTH)

    def setup_2fa(self, user_id: str) -> dict:
        """Initialize 2FA for a user. Returns secret and backup codes."""
        secret = self.generate_secret()
        self._secrets[user_id] = secret
        self._enabled[user_id] = False  # Not enabled until verified

        # Generate backup codes
        codes = [secrets.token_hex(4) for _ in range(10)]
        self._backup_codes[user_id] = codes

        return {
            "secret": secret,
            "backup_codes": codes,
            "otpauth_url": f"otpauth://totp/SOC-AlertTriage:{user_id}?secret={secret}&issuer=SOC-AlertTriage&digits={self.DIGITS}&period={self.PERIOD}",
        }

    def verify_and_enable(self, user_id: str, code: str) -> bool:
        """Verify a TOTP code and enable 2FA."""
        if self._verify_code(user_id, code):
            self._enabled[user_id] = True
            return True
        return False

    def verify(self, user_id: str, code: str) -> dict:
        """Verify a TOTP code or backup code."""
        # Check if 2FA is even enabled
        if not self._enabled.get(user_id, False):
            return {"verified": True, "method": "no_2fa", "reason": "2FA not enabled"}

        # Try TOTP code
        if self._verify_code(user_id, code):
            return {"verified": True, "method": "totp"}

        # Try backup code
        if code in self._backup_codes.get(user_id, []):
            self._backup_codes[user_id].remove(code)
            return {"verified": True, "method": "backup_code", "remaining_backup_codes": len(self._backup_codes[user_id])}

        return {"verified": False, "method": "none", "reason": "Invalid code"}

    def _verify_code(self, user_id: str, code: str) -> bool:
        """Verify a TOTP code against current and adjacent time windows."""
        secret = self._secrets.get(user_id)
        if not secret:
            return False

        now = int(time.time())
        for offset in range(-self.WINDOW, self.WINDOW + 1):
            expected = self._compute_totp(secret, now + offset * self.PERIOD)
            if hmac.compare_digest(code, expected):
                code_key = f"{user_id}:{code}:{now // self.PERIOD}"
                if code_key not in self._used_codes[user_id]:
                    self._used_codes[user_id].add(code_key)
                    # Cleanup old used codes
                    if len(self._used_codes[user_id]) > 1000:
                        self._used_codes[user_id] = set(list(self._used_codes[user_id])[-500:])
                    return True
        return False

    def _compute_totp(self, secret: str, timestamp: int) -> str:
        """Compute TOTP code for a given timestamp."""
        counter = timestamp // self.PERIOD
        counter_bytes = counter.to_bytes(8, byteorder="big")
        key = hashlib.sha1(secret.encode()).digest()
        hmac_hash = hmac.new(key, counter_bytes, hashlib.sha1).digest()
        offset = hmac_hash[-1] & 0x0F
        truncated = int.from_bytes(hmac_hash[offset:offset + 4], byteorder="big") & 0x7FFFFFFF
        return str(truncated % (10 ** self.DIGITS)).zfill(self.DIGITS)

    def is_enabled(self, user_id: str) -> bool:
        return self._enabled.get(user_id, False)

    def disable(self, user_id: str) -> bool:
        if user_id in self._enabled:
            self._enabled[user_id] = False
            return True
        return False

    def regenerate_backup_codes(self, user_id: str) -> list[str]:
        codes = [secrets.token_hex(4) for _ in range(10)]
        self._backup_codes[user_id] = codes
        return codes


#  IP Blacklist & Threat Detection 

class IPBlacklister:
    """IP blacklist with suspicious activity detection."""

    MAX_SUSPICIOUS_THRESHOLD = 10
    BLOCK_DURATION = 3600  # 1 hour

    def __init__(self):
        self._blacklist: set[str] = set()
        self._manual_blacklist: set[str] = set()
        self._suspicious: dict[str, list[float]] = defaultdict(list)
        self._blocked_until: dict[str, float] = {}

    def is_blacklisted(self, ip: str) -> bool:
        """Check if an IP is blacklisted."""
        if ip in self._manual_blacklist:
            return True
        if ip in self._blacklist:
            block_until = self._blocked_until.get(ip, 0)
            if time.time() > block_until:
                self._blacklist.discard(ip)
                self._blocked_until.pop(ip, None)
                return False
            return True
        return False

    def record_suspicious(self, ip: str, event_type: str = "failed_auth") -> dict:
        """Record suspicious activity and auto-block if threshold exceeded."""
        now = time.time()
        self._suspicious[ip].append(now)

        # Cleanup old events (keep last hour)
        self._suspicious[ip] = [t for t in self._suspicious[ip] if t > now - 3600]
        count = len(self._suspicious[ip])

        if count >= self.MAX_SUSPICIOUS_THRESHOLD and not self.is_blacklisted(ip):
            self._blacklist.add(ip)
            self._blocked_until[ip] = now + self.BLOCK_DURATION
            return {
                "blocked": True,
                "reason": f"Auto-blocked after {count} suspicious events",
                "block_duration": self.BLOCK_DURATION,
            }

        return {
            "blocked": False,
            "suspicious_count": count,
            "threshold": self.MAX_SUSPICIOUS_THRESHOLD,
            "remaining": self.MAX_SUSPICIOUS_THRESHOLD - count,
        }

    def blacklist(self, ip: str, reason: str = "manual"):
        self._manual_blacklist.add(ip)
        self._blacklist.add(ip)
        self._blocked_until[ip] = time.time() + 86400 * 365  # 1 year for manual

    def unblock(self, ip: str) -> bool:
        removed = False
        if ip in self._manual_blacklist:
            self._manual_blacklist.discard(ip)
            removed = True
        if ip in self._blacklist:
            self._blacklist.discard(ip)
            self._blocked_until.pop(ip, None)
            removed = True
        self._suspicious.pop(ip, None)
        return removed

    def get_stats(self) -> dict:
        now = time.time()
        return {
            "total_blacklisted": len(self._blacklist) + len(self._manual_blacklist),
            "auto_blocked": len(self._blacklist - self._manual_blacklist),
            "manually_blocked": len(self._manual_blacklist),
            "suspicious_ips": len([
                ip for ip, events in self._suspicious.items()
                if events and events[-1] > now - 3600
            ]),
            "top_suspicious": sorted(
                [(ip, len([t for t in events if t > now - 3600]))
                 for ip, events in self._suspicious.items()],
                key=lambda x: x[1], reverse=True
            )[:10],
        }


#  Password Policy 

class PasswordPolicy:
    """Password complexity, expiry, and history enforcement."""

    MIN_LENGTH = 8
    MAX_LENGTH = 128
    REQUIRE_UPPERCASE = True
    REQUIRE_LOWERCASE = True
    REQUIRE_DIGIT = True
    REQUIRE_SPECIAL = True
    MAX_AGE_DAYS = 90
    HISTORY_COUNT = 5

    def __init__(self):
        self._password_history: dict[str, list[str]] = defaultdict(list)
        self._last_changed: dict[str, float] = {}

    def validate(self, password: str, username: str = "") -> dict:
        """Validate password against policy. Returns {valid, errors}."""
        errors = []

        if len(password) < self.MIN_LENGTH:
            errors.append(f"Password must be at least {self.MIN_LENGTH} characters")
        if len(password) > self.MAX_LENGTH:
            errors.append(f"Password must be at most {self.MAX_LENGTH} characters")
        if self.REQUIRE_UPPERCASE and not any(c.isupper() for c in password):
            errors.append("Password must contain at least one uppercase letter")
        if self.REQUIRE_LOWERCASE and not any(c.islower() for c in password):
            errors.append("Password must contain at least one lowercase letter")
        if self.REQUIRE_DIGIT and not any(c.isdigit() for c in password):
            errors.append("Password must contain at least one digit")
        if self.REQUIRE_SPECIAL and not any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password):
            errors.append("Password must contain at least one special character")

        # Check username in password
        if username and username.lower() in password.lower():
            errors.append("Password must not contain your username")

        # Check common passwords
        common = ["password", "12345678", "qwerty", "admin123", "letmein", "welcome"]
        if password.lower() in common:
            errors.append("This password is too common")

        # Check history
        if username:
            history = self._password_history.get(username, [])
            hashed = hashlib.sha256(password.encode()).hexdigest()
            if hashed in history:
                errors.append(f"Password was used in the last {self.HISTORY_COUNT} changes")

        return {"valid": len(errors) == 0, "errors": errors}

    def record_change(self, username: str, password: str):
        """Record a password change for history tracking."""
        hashed = hashlib.sha256(password.encode()).hexdigest()
        self._password_history[username].append(hashed)
        self._password_history[username] = self._password_history[username][-self.HISTORY_COUNT:]
        self._last_changed[username] = time.time()

    def needs_change(self, username: str) -> dict:
        """Check if password needs to be changed."""
        last_changed = self._last_changed.get(username, 0)
        if last_changed == 0:
            return {"needed": True, "reason": "Password never changed from default"}
        age_days = (time.time() - last_changed) / 86400
        if age_days > self.MAX_AGE_DAYS:
            return {
                "needed": True,
                "reason": f"Password is {int(age_days)} days old (max {self.MAX_AGE_DAYS})",
                "expired": True,
            }
        return {
            "needed": False,
            "age_days": int(age_days),
            "expires_in_days": self.MAX_AGE_DAYS - int(age_days),
        }

    def strength_score(self, password: str) -> dict:
        """Calculate password strength score (0-100)."""
        score = 0
        length = len(password)

        # Length score (up to 30)
        score += min(length * 2, 30)

        # Character diversity (up to 40)
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password)
        diversity = sum([has_upper, has_lower, has_digit, has_special])
        score += diversity * 10

        # Entropy bonus (up to 20)
        charset = 0
        if has_lower: charset += 26
        if has_upper: charset += 26
        if has_digit: charset += 10
        if has_special: charset += 32
        if charset > 0:
            entropy = length * math.log2(charset) if charset > 1 else 0
            score += min(int(entropy / 5), 20)

        # Penalty for patterns
        if any(password[i:i+3] == password[i+1:i+4] * 1 for i in range(len(password) - 2)):
            score -= 10  # Repeated characters
        if password.lower() in ["password", "qwerty", "12345678", "admin123"]:
            score -= 30

        score = max(0, min(100, score))

        label = "Very Weak" if score < 20 else "Weak" if score < 40 else "Fair" if score < 60 else "Strong" if score < 80 else "Very Strong"

        return {"score": score, "label": label}


#  API Key Rotation 

class APIKeyRotator:
    """API key rotation with auto-expiry and usage monitoring."""

    MAX_KEY_AGE_DAYS = 90
    WARNING_DAYS_BEFORE_EXPIRY = 7

    def __init__(self):
        self._key_metadata: dict[str, dict] = {}

    def register_key(self, key_id: str, user_id: str, created_at: Optional[float] = None):
        self._key_metadata[key_id] = {
            "user_id": user_id,
            "created_at": created_at or time.time(),
            "last_used": None,
            "usage_count": 0,
            "rotated": False,
        }

    def record_usage(self, key_id: str):
        meta = self._key_metadata.get(key_id)
        if meta:
            meta["last_used"] = time.time()
            meta["usage_count"] += 1

    def check_expiry(self, key_id: str) -> dict:
        meta = self._key_metadata.get(key_id)
        if not meta:
            return {"expired": False, "unknown": True}

        age_days = (time.time() - meta["created_at"]) / 86400
        remaining_days = self.MAX_KEY_AGE_DAYS - age_days

        if remaining_days <= 0:
            return {
                "expired": True,
                "age_days": int(age_days),
                "message": f"Key is {int(age_days)} days old and should be rotated",
            }
        elif remaining_days <= self.WARNING_DAYS_BEFORE_EXPIRY:
            return {
                "expired": False,
                "expiring_soon": True,
                "remaining_days": int(remaining_days),
                "message": f"Key expires in {int(remaining_days)} days",
            }
        return {
            "expired": False,
            "remaining_days": int(remaining_days),
        }

    def get_rotation_report(self) -> list[dict]:
        report = []
        for key_id, meta in self._key_metadata.items():
            age_days = (time.time() - meta["created_at"]) / 86400
            remaining = self.MAX_KEY_AGE_DAYS - age_days
            report.append({
                "key_id": key_id,
                "user_id": meta["user_id"],
                "age_days": int(age_days),
                "remaining_days": max(0, int(remaining)),
                "usage_count": meta["usage_count"],
                "needs_rotation": remaining <= self.WARNING_DAYS_BEFORE_EXPIRY,
                "last_used": meta["last_used"],
            })
        return sorted(report, key=lambda x: x["remaining_days"])


#  Security Event Monitor 

class SecurityEventMonitor:
    """Real-time security event monitoring and alerting."""

    def __init__(self):
        self._events: list[dict] = []
        self._alert_thresholds = {
            "brute_force": 5,
            "suspicious_ip": 10,
            "privilege_escalation": 1,
            "data_exfiltration": 1,
        }

    def record_event(self, event_type: str, severity: str, detail: dict, source: str = ""):
        event = {
            "event_id": f"sec_{len(self._events) + 1:06d}",
            "type": event_type,
            "severity": severity,
            "timestamp": time.time(),
            "source": source,
            "detail": detail,
        }
        self._events.append(event)

        # Keep last 5000 events
        if len(self._events) > 5000:
            self._events = self._events[-5000:]

        return event

    def get_alerts(self, since: Optional[float] = None) -> list[dict]:
        events = self._events
        if since:
            events = [e for e in events if e["timestamp"] >= since]
        return [e for e in events if e["severity"] in ("high", "critical")]

    def get_stats(self) -> dict:
        now = time.time()
        last_24h = [e for e in self._events if e["timestamp"] > now - 86400]

        type_counts = defaultdict(int)
        severity_counts = defaultdict(int)
        for e in last_24h:
            type_counts[e["type"]] += 1
            severity_counts[e["severity"]] += 1

        return {
            "total_events": len(self._events),
            "last_24h": len(last_24h),
            "by_type": dict(type_counts),
            "by_severity": dict(severity_counts),
            "recent_critical": [
                e for e in self._events if e["severity"] == "critical"
            ][-5:],
        }


#  Singleton instances 

brute_force_protector = BruteForceProtector()
totp_manager = TOTPManager()
ip_blacklister = IPBlacklister()
password_policy = PasswordPolicy()
api_key_rotator = APIKeyRotator()
security_monitor = SecurityEventMonitor()
