# Auth, Users & Sessions

> Login/logout, users, roles, API keys and 2FA.

**16 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/2fa/backup-codes` | Regenerate backup codes |
| POST | `/api/auth/2fa/disable` | Disable 2FA |
| POST | `/api/auth/2fa/setup` | Initialize 2FA for current user |
| GET | `/api/auth/2fa/status` | Check 2FA status |
| POST | `/api/auth/2fa/verify` | Verify 2FA code and enable |
| GET | `/api/auth/keys` | List API keys for current user |
| POST | `/api/auth/keys` | Create an API key |
| DELETE | `/api/auth/keys/{key_id}` | Revoke an API key |
| POST | `/api/auth/login` | Authenticate and create session |
| POST | `/api/auth/logout` | Destroy session and clear cookie |
| GET | `/api/auth/me` | Get current authenticated user |
| POST | `/api/auth/password` | Change password with policy enforcement |
| GET | `/api/auth/password/strength` | Check password strength |
| GET | `/api/auth/permissions` | List all role permissions |
| GET | `/api/auth/users` | List all users (admin only) |
| POST | `/api/auth/users` | Create a new user (admin only) |
