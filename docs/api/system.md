# System & Notifications

> Health, metrics, theme, notifications and command palette.

**12 endpoints** | Source: OpenAPI schema | Generator: `scripts/generate_readme.py`

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/notifications` | Get notifications |
| POST | `/api/notifications/clear` | Clear all notifications |
| POST | `/api/notifications/read` | Mark notifications as read |
| GET | `/api/sessions` | Get active sessions |
| GET | `/api/sessions/me` | Get current session info |
| GET | `/api/system/commands` | Get available commands for command palette |
| GET | `/api/system/health` | Detailed system health check |
| GET | `/api/system/info` | Get system information |
| GET | `/api/system/metrics` | Real-time system metrics (CPU, memory, disk, network) |
| GET | `/api/system/shortcuts` | Get keyboard shortcuts |
| GET | `/api/system/theme` | Get user theme preference |
| POST | `/api/system/theme` | Set user theme preference |
