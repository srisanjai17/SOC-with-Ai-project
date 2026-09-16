"""Lightweight authentication module for the SOC dashboard.

Supports:
- API key authentication for programmatic access
- Session-based login for the web dashboard
- Role-based access control (admin, analyst, viewer)
- CSRF-safe token generation
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from fastapi import Request, HTTPException, Response
from fastapi.responses import JSONResponse, HTMLResponse


class Role(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


# Permission matrix: role -> set of allowed actions
PERMISSIONS: dict[Role, set[str]] = {
    Role.ADMIN: {
        "read", "write", "feedback", "configure",
        "manage_users", "manage_webhooks", "manage_incidents",
        "view_audit", "view_metrics",
    },
    Role.ANALYST: {
        "read", "write", "feedback",
        "manage_incidents", "view_audit", "view_metrics",
    },
    Role.VIEWER: {
        "read", "view_metrics",
    },
}


@dataclass
class User:
    user_id: str
    username: str
    display_name: str
    role: Role
    password_hash: str
    salt: str
    created_at: float = field(default_factory=time.time)
    last_login: Optional[float] = None
    is_active: bool = True


@dataclass
class APIKey:
    key_id: str
    key_hash: str
    prefix: str  # First 8 chars for display: "soc_a3b1f..."
    user_id: str
    role: Role
    label: str
    created_at: float = field(default_factory=time.time)
    last_used: Optional[float] = None
    is_active: bool = True


@dataclass
class Session:
    session_id: str
    user_id: str
    role: Role
    created_at: float = field(default_factory=time.time)
    expires_at: float = 0
    ip_address: str = ""


def _hash_password(password: str, salt: str) -> str:
    """Hash a password with salt using PBKDF2-HMAC-SHA256 (100k iterations)."""
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), iterations=100_000
    ).hex()


def _generate_key() -> str:
    """Generate a secure API key."""
    return f"sk_live_{secrets.token_hex(24)}"


def _hash_key(key: str) -> str:
    """Hash an API key for storage."""
    return hashlib.sha256(key.encode()).hexdigest()


class AuthManager:
    """Manages users, API keys, and sessions in-memory.

    In production, replace with a database backend.
    """

    SESSION_TTL = 3600 * 8  # 8 hours
    MAX_SESSIONS = 50

    def __init__(self):
        self._users: dict[str, User] = {}
        self._api_keys: dict[str, APIKey] = {}  # key_id -> APIKey
        self._sessions: dict[str, Session] = {}  # session_id -> Session
        self._username_index: dict[str, str] = {}  # username -> user_id

        # Bootstrap default admin account
        self._bootstrap_defaults()

    def _bootstrap_defaults(self):
        """Create default admin user and API key."""
        admin_salt = secrets.token_hex(16)
        from src.api.secrets import read_secret
        admin_password = read_secret("soc_admin_password", "SOC_ADMIN_PASSWORD", "admin123")
        admin = User(
            user_id=secrets.token_hex(8),
            username=read_secret("soc_admin_username", "SOC_ADMIN_USERNAME", "admin"),
            display_name="SOC Administrator",
            role=Role.ADMIN,
            password_hash=_hash_password(admin_password, admin_salt),
            salt=admin_salt,
        )
        self._users[admin.user_id] = admin
        self._username_index["admin"] = admin.user_id

        # Default API key for testing
        key_str = _generate_key()
        key_id = secrets.token_hex(8)
        api_key = APIKey(
            key_id=key_id,
            key_hash=_hash_key(key_str),
            prefix=key_str[:16] + "...",
            user_id=admin.user_id,
            role=Role.ADMIN,
            label="Default admin key",
        )
        self._api_keys[key_id] = api_key
        # Store the raw key for the bootstrap message
        self._bootstrap_key = key_str

    #  User Management 

    def create_user(
        self,
        username: str,
        password: str,
        display_name: str = "",
        role: Role = Role.ANALYST,
    ) -> tuple[Optional[User], Optional[str]]:
        """Create a new user. Returns (user, error_message)."""
        if username in self._username_index:
            return None, f"Username '{username}' already exists"
        if len(username) < 3:
            return None, "Username must be at least 3 characters"
        if len(password) < 6:
            return None, "Password must be at least 6 characters"

        salt = secrets.token_hex(16)
        user = User(
            user_id=secrets.token_hex(8),
            username=username,
            display_name=display_name or username,
            role=role,
            password_hash=_hash_password(password, salt),
            salt=salt,
        )
        self._users[user.user_id] = user
        self._username_index[username] = user.user_id
        return user, None

    def authenticate_user(self, username: str, password: str) -> Optional[User]:
        """Authenticate with username/password. Returns User or None.

        Uses constant-time comparison to prevent timing attacks.
        """
        user_id = self._username_index.get(username)
        if not user_id:
            # Constant-time dummy hash to prevent user enumeration via timing
            hashlib.pbkdf2_hmac("sha256", b"dummy", b"dummy", iterations=100_000)
            return None
        user = self._users.get(user_id)
        if not user or not user.is_active:
            return None
        computed = _hash_password(password, user.salt)
        if not hmac.compare_digest(computed, user.password_hash):
            return None
        user.last_login = time.time()
        return user

    def get_user(self, user_id: str) -> Optional[User]:
        return self._users.get(user_id)

    def list_users(self) -> list[dict]:
        return [
            {
                "user_id": u.user_id,
                "username": u.username,
                "display_name": u.display_name,
                "role": u.role.value,
                "is_active": u.is_active,
                "created_at": u.created_at,
                "last_login": u.last_login,
            }
            for u in self._users.values()
        ]

    def deactivate_user(self, user_id: str) -> bool:
        user = self._users.get(user_id)
        if user:
            user.is_active = False
            return True
        return False

    #  API Key Management 

    def create_api_key(
        self,
        user_id: str,
        label: str = "",
        role: Optional[Role] = None,
    ) -> tuple[Optional[str], Optional[APIKey], Optional[str]]:
        """Create an API key. Returns (raw_key, api_key_obj, error)."""
        user = self._users.get(user_id)
        if not user:
            return None, None, "User not found"

        key_str = _generate_key()
        key_id = secrets.token_hex(8)
        api_key = APIKey(
            key_id=key_id,
            key_hash=_hash_key(key_str),
            prefix=key_str[:16] + "...",
            user_id=user_id,
            role=role or user.role,
            label=label or f"Key for {user.username}",
        )
        self._api_keys[key_id] = api_key
        return key_str, api_key, None

    def validate_api_key(self, key_str: str) -> Optional[APIKey]:
        """Validate an API key using constant-time comparison."""
        if not key_str or not key_str.startswith("sk_live_"):
            return None
        key_hash = _hash_key(key_str)
        for api_key in self._api_keys.values():
            if not api_key.is_active:
                continue
            # Constant-time comparison to prevent timing attacks
            if hmac.compare_digest(api_key.key_hash, key_hash):
                api_key.last_used = time.time()
                return api_key
        return None

    def revoke_api_key(self, key_id: str) -> bool:
        key = self._api_keys.get(key_id)
        if key:
            key.is_active = False
            return True
        return False

    def list_api_keys(self, user_id: Optional[str] = None) -> list[dict]:
        keys = self._api_keys.values()
        if user_id:
            keys = [k for k in keys if k.user_id == user_id]
        return [
            {
                "key_id": k.key_id,
                "prefix": k.prefix,
                "label": k.label,
                "role": k.role.value,
                "user_id": k.user_id,
                "created_at": k.created_at,
                "last_used": k.last_used,
                "is_active": k.is_active,
            }
            for k in keys
        ]

    #  Session Management 

    def create_session(self, user: User, ip_address: str = "") -> Session:
        """Create a new session for a user.

        Enforces max sessions per user (3) and global limit.
        Session IDs are cryptographically random (128 bits).
        """
        # Enforce max sessions globally
        if len(self._sessions) >= self.MAX_SESSIONS:
            self._evict_expired_sessions()

        # Limit sessions per user to 3
        user_sessions = [
            s for s in self._sessions.values() if s.user_id == user.user_id
        ]
        if len(user_sessions) >= 3:
            # Evict oldest session for this user
            oldest = min(user_sessions, key=lambda s: s.created_at)
            self._sessions.pop(oldest.session_id, None)

        session = Session(
            session_id=secrets.token_hex(16),
            user_id=user.user_id,
            role=user.role,
            created_at=time.time(),
            expires_at=time.time() + self.SESSION_TTL,
            ip_address=ip_address,
        )
        self._sessions[session.session_id] = session
        return session

    def validate_session(self, session_id: str) -> Optional[Session]:
        """Validate a session and return it if valid."""
        session = self._sessions.get(session_id)
        if not session:
            return None
        if time.time() > session.expires_at:
            del self._sessions[session_id]
            return None
        return session

    def destroy_session(self, session_id: str) -> bool:
        if session_id in self._sessions:
            del self._sessions[session_id]
            return True
        return False

    def _evict_expired_sessions(self):
        now = time.time()
        expired = [sid for sid, s in self._sessions.items() if now > s.expires_at]
        for sid in expired:
            del self._sessions[sid]

    #  Authentication Helpers 

    def authenticate_request(self, request: Request) -> Optional[dict]:
        """Authenticate an incoming request via API key or session.

        Returns auth context dict or None if unauthenticated.
        API keys must start with 'sk_live_' to prevent accidental header misuse.
        """
        # 1. Check Authorization header (API key or session token)
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            if token.startswith("sk_live_"):
                api_key = self.validate_api_key(token)
                if api_key:
                    user = self._users.get(api_key.user_id)
                    return {
                        "method": "api_key",
                        "user_id": api_key.user_id,
                        "username": user.username if user else "unknown",
                        "role": api_key.role,
                        "key_id": api_key.key_id,
                    }
            elif len(token) == 32:
                # Session token passed via Authorization header
                session = self.validate_session(token)
                if session:
                    user = self._users.get(session.user_id)
                    return {
                        "method": "session",
                        "user_id": session.user_id,
                        "username": user.username if user else "unknown",
                        "role": session.role,
                        "session_id": session.session_id,
                    }

        # 2. Check session cookie
        session_id = request.cookies.get("soc_session")
        if session_id and len(session_id) == 32:  # Validate format
            session = self.validate_session(session_id)
            if session:
                # Validate IP binding (prevent session theft)
                client_ip = request.client.host if request.client else ""
                if session.ip_address and session.ip_address != client_ip:
                    # IP mismatch — possible session hijack, destroy session
                    self.destroy_session(session_id)
                    return None
                user = self._users.get(session.user_id)
                return {
                    "method": "session",
                    "user_id": session.user_id,
                    "username": user.username if user else "unknown",
                    "role": session.role,
                    "session_id": session.session_id,
                }

        return None

    def has_permission(self, auth_ctx: dict, permission: str) -> bool:
        """Check if an authenticated context has a specific permission."""
        if not auth_ctx:
            return False
        role = auth_ctx.get("role")
        if isinstance(role, str):
            role = Role(role)
        return permission in PERMISSIONS.get(role, set())

    def get_bootstrap_key(self) -> str:
        """Get the initial API key (for first-time setup)."""
        return self._bootstrap_key


# Singleton instance
auth_manager = AuthManager()
