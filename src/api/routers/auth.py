"""Authentication, user and API-key endpoints.

Login/logout, session introspection, user administration, API keys,
two-factor setup and the password policy/strength checks.
"""
from __future__ import annotations

from fastapi import APIRouter

auth_router = APIRouter(tags=['auth'])

from src.api.shared import *
from src.api.schemas import ChangePasswordRequest, CreateKeyRequest, CreateUserRequest, LoginRequest, TwoFAVerifyRequest
from src.api.csrf import csrf_manager
import logging

logger = logging.getLogger(__name__)

#  Authentication Endpoints 

# LoginRequest, CreateUserRequest, CreateKeyRequest imported from schemas


@auth_router.post("/api/auth/login", summary="Authenticate and create session")
async def auth_login(body: LoginRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"

    # 1. Check IP blacklist
    if ip_blacklister.is_blacklisted(client_ip):
        security_monitor.record_event("blocked_login", "high", {"ip": client_ip, "username": body.username}, client_ip)
        return JSONResponse({"error": "Access denied. Your IP has been blocked."}, status_code=403)

    # 2. Check brute force lockout
    bf_status = brute_force_protector.get_status(body.username)
    if bf_status["locked"]:
        return JSONResponse({
            "error": f"Account locked. Try again in {bf_status['lockout_remaining'] // 60}m",
            "locked_out": True,
            "remaining_seconds": bf_status["lockout_remaining"],
        }, status_code=429)

    # 3. Check progressive delay
    if bf_status["recent_failures"] > 0 and bf_status["recent_failures"] < brute_force_protector.MAX_ATTEMPTS:
        delay = min(2 ** (bf_status["recent_failures"] - 1), 32)
        # For API, we just note the delay but don't block (browser handles UX)

    # 4. Authenticate
    user = auth_manager.authenticate_user(body.username, body.password)

    if not user:
        # Record failed attempt
        bf_status = brute_force_protector.record_attempt(body.username, client_ip, False)

        # Track suspicious activity
        susp = ip_blacklister.record_suspicious(client_ip, "failed_auth")

        # Security monitoring
        security_monitor.record_event("failed_login", "warning", {
            "username": body.username, "reason": "invalid_credentials",
            "failure_count": bf_status.get("failure_count", 0),
        }, client_ip)

        audit_logger.log(
            AuditAction.LOGIN_FAILED,
            username=body.username,
            ip_address=client_ip,
            detail={"reason": "invalid_credentials", "bf_status": bf_status},
        )

        error_msg = "Invalid username or password"
        if bf_status.get("locked_out"):
            error_msg = bf_status.get("message", error_msg)
        elif bf_status.get("remaining_attempts", 5) <= 2:
            error_msg = f"Invalid credentials. {bf_status.get('remaining_attempts', 0)} attempts remaining before lockout"

        return JSONResponse({"error": error_msg, **bf_status}, status_code=401)

    # 5. Success - clear failed attempts
    brute_force_protector.record_attempt(body.username, client_ip, True)

    session = auth_manager.create_session(user, ip_address=client_ip)
    audit_logger.log(
        AuditAction.LOGIN,
        user_id=user.user_id,
        username=user.username,
        ip_address=client_ip,
    )

    # 6. Check if password needs changing
    pw_status = password_policy.needs_change(user.username)

    response = JSONResponse({
        "status": "ok",
        "user": {
            "user_id": user.user_id,
            "username": user.username,
            "display_name": user.display_name,
            "role": user.role.value,
        },
        "password_expired": pw_status.get("expired", False),
        "password_expires_in_days": pw_status.get("expires_in_days"),
        "2fa_enabled": totp_manager.is_enabled(user.user_id),
    })
    is_https = os.environ.get("SOC_HTTPS", "").lower() in ("1", "true", "yes")
    response.set_cookie(
        key="soc_session",
        value=session.session_id,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=auth_manager.SESSION_TTL,
    )
    # Set CSRF token cookie (readable by JavaScript)
    csrf_token = csrf_manager.generate_token(session.session_id)
    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        samesite="strict",
        secure=is_https,
        max_age=auth_manager.SESSION_TTL,
    )
    return response


@auth_router.post("/api/auth/logout", summary="Destroy session and clear cookie")
async def auth_logout(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    session_id = request.cookies.get("soc_session")
    if session_id:
        auth_manager.destroy_session(session_id)
    if auth_ctx:
        audit_logger.log(
            AuditAction.LOGOUT,
            user_id=auth_ctx["user_id"],
            username=auth_ctx["username"],
            ip_address=request.client.host if request.client else "",
        )
    # Invalidate CSRF token
    from src.api.csrf import csrf_manager
    if auth_ctx:
        csrf_manager.invalidate_token(auth_ctx.get("session_id", ""))
    response = JSONResponse({"status": "ok"})
    response.delete_cookie("soc_session")
    response.delete_cookie("csrf_token")
    return response


@auth_router.get("/api/auth/me", summary="Get current authenticated user")
async def auth_me(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    user = auth_manager.get_user(auth_ctx["user_id"])
    return {
        "user_id": auth_ctx["user_id"],
        "username": auth_ctx["username"],
        "role": auth_ctx["role"].value if hasattr(auth_ctx["role"], "value") else auth_ctx["role"],
        "permissions": list(PERMISSIONS.get(auth_ctx["role"], set())),
        "display_name": user.display_name if user else auth_ctx["username"],
    }


@auth_router.post("/api/auth/users", summary="Create a new user (admin only)")
async def auth_create_user(body: CreateUserRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "manage_users"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)

    role = Role(body.role) if body.role in [r.value for r in Role] else Role.ANALYST
    user, err = auth_manager.create_user(body.username, body.password, body.display_name, role)
    if err:
        return JSONResponse({"error": err}, status_code=400)
    return {"status": "ok", "user_id": user.user_id, "username": user.username, "role": user.role.value}


@auth_router.get("/api/auth/users", summary="List all users (admin only)")
async def auth_list_users(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx or not auth_manager.has_permission(auth_ctx, "manage_users"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return {"users": auth_manager.list_users()}


@auth_router.post("/api/auth/keys", summary="Create an API key")
async def auth_create_key(body: CreateKeyRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    role = Role(body.role) if body.role and body.role in [r.value for r in Role] else None
    raw_key, key_obj, err = auth_manager.create_api_key(auth_ctx["user_id"], body.label, role)
    if err:
        return JSONResponse({"error": err}, status_code=400)
    return {
        "status": "ok",
        "key": raw_key,
        "key_id": key_obj.key_id,
        "prefix": key_obj.prefix,
        "label": key_obj.label,
        "role": key_obj.role.value,
        "warning": "Store this key securely - it will not be shown again.",
    }


@auth_router.get("/api/auth/keys", summary="List API keys for current user")
async def auth_list_keys(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    # Admins see all keys, others see only their own
    user_id = auth_ctx["user_id"] if not auth_manager.has_permission(auth_ctx, "manage_users") else None
    return {"keys": auth_manager.list_api_keys(user_id)}


@auth_router.delete("/api/auth/keys/{key_id}", summary="Revoke an API key")
async def auth_revoke_key(key_id: str, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.revoke_api_key(key_id):
        return JSONResponse({"error": "Key not found"}, status_code=404)
    return {"status": "ok", "message": "Key revoked"}


@auth_router.get("/api/auth/permissions", summary="List all role permissions")
async def auth_permissions():
    return {role.value: sorted(perms) for role, perms in PERMISSIONS.items()}



#  Two-Factor Authentication Endpoints 

class TOTPVerifyRequest(BaseModel):
    code: str


@auth_router.post("/api/auth/2fa/setup", summary="Initialize 2FA for current user")
async def setup_2fa(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    setup = totp_manager.setup_2fa(auth_ctx["user_id"])
    audit_logger.log(AuditAction.LOGIN, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "2fa_setup_initiated"})
    return setup


@auth_router.post("/api/auth/2fa/verify", summary="Verify 2FA code and enable")
async def verify_2fa(body: TwoFAVerifyRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if totp_manager.verify_and_enable(auth_ctx["user_id"], body.code):
        audit_logger.log(AuditAction.LOGIN, auth_ctx["user_id"], auth_ctx["username"],
                         detail={"action": "2fa_enabled"})
        return {"status": "ok", "message": "2FA enabled successfully"}
    return JSONResponse({"error": "Invalid code. Please try again."}, status_code=400)


@auth_router.post("/api/auth/2fa/disable", summary="Disable 2FA")
async def disable_2fa(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    if not auth_manager.has_permission(auth_ctx, "configure"):
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    totp_manager.disable(auth_ctx["user_id"])
    audit_logger.log(AuditAction.LOGIN, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "2fa_disabled"})
    return {"status": "ok"}


@auth_router.post("/api/auth/2fa/backup-codes", summary="Regenerate backup codes")
async def regenerate_backup_codes(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    codes = totp_manager.regenerate_backup_codes(auth_ctx["user_id"])
    return {"backup_codes": codes, "warning": "Save these codes securely. They will not be shown again."}


@auth_router.get("/api/auth/2fa/status", summary="Check 2FA status")
async def get_2fa_status(request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    return {"enabled": totp_manager.is_enabled(auth_ctx["user_id"])}



#  Password Management Endpoints 

class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=8, max_length=256)


@auth_router.post("/api/auth/password", summary="Change password with policy enforcement")
async def change_password(body: ChangePasswordRequest, request: Request):
    auth_ctx = auth_manager.authenticate_request(request)
    if not auth_ctx:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)

    # Validate new password against policy
    validation = password_policy.validate(body.new_password, auth_ctx["username"])
    if not validation["valid"]:
        return JSONResponse({"error": "Password does not meet policy", "errors": validation["errors"]}, status_code=400)

    # Verify current password
    user = auth_manager.get_user(auth_ctx["user_id"])
    if not user or auth_manager.authenticate_user(user.username, body.current_password) is None:
        return JSONResponse({"error": "Current password is incorrect"}, status_code=401)

    # Update password
    from src.api.auth import _hash_password
    import secrets as _secrets
    salt = _secrets.token_hex(16)
    user.salt = salt
    user.password_hash = _hash_password(body.new_password, salt)
    password_policy.record_change(user.username, body.new_password)

    audit_logger.log(AuditAction.LOGIN, auth_ctx["user_id"], auth_ctx["username"],
                     detail={"action": "password_changed"})
    return {"status": "ok", "message": "Password changed successfully"}


@auth_router.get("/api/auth/password/strength", summary="Check password strength")
async def check_password_strength(password: str):
    return password_policy.strength_score(password)


