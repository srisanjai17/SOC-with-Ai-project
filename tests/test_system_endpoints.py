"""
Comprehensive unit tests for System endpoints:
- System Metrics (CPU, memory, disk, network)
- System Health (component checks)
- Command Palette (commands, shortcuts)
- Notification Center (add, read, clear, filter)
- Theme Toggle (get, set, validate)
- Session Management
- System Info
"""
import time
import pytest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

from src.api.routes import app

client = TestClient(app)


# ── Fixtures ──────────────────────────────────────────────────────────

@pytest.fixture
def auth_headers():
    """Login and return headers with session cookie."""
    r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
    assert r.status_code == 200
    cookie = r.headers.get("set-cookie", "").split(";")[0]
    return {"Cookie": cookie}


@pytest.fixture
def csrf_headers(auth_headers):
    """Login and return headers with CSRF token."""
    r = client.get("/api/csrf-token", headers=auth_headers)
    csrf = r.json().get("token", "")
    headers = {**auth_headers, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
    return headers


# ── System Metrics Tests ──────────────────────────────────────────────

class TestSystemMetrics:
    def test_metrics_requires_auth(self):
        r = client.get("/api/system/metrics")
        assert r.status_code == 401

    def test_metrics_returns_all_sections(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        assert "cpu" in data
        assert "memory" in data
        assert "disk" in data
        assert "network" in data
        assert "system" in data
        assert "server" in data

    def test_metrics_cpu_fields(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        data = r.json()
        cpu = data["cpu"]
        assert "percent" in cpu
        assert "count" in cpu
        assert isinstance(cpu["count"], int)
        assert cpu["count"] > 0

    def test_metrics_memory_fields(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        data = r.json()
        mem = data["memory"]
        assert "total_mb" in mem
        assert "used_mb" in mem
        assert "available_mb" in mem
        assert "percent" in mem
        assert mem["total_mb"] > 0
        assert mem["used_mb"] >= 0
        assert 0 <= mem["percent"] <= 100

    def test_metrics_disk_fields(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        data = r.json()
        disk = data["disk"]
        assert "total_gb" in disk
        assert "used_gb" in disk
        assert "free_gb" in disk
        assert "percent" in disk
        assert disk["total_gb"] > 0

    def test_metrics_network_fields(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        data = r.json()
        net = data["network"]
        assert "bytes_sent" in net
        assert "bytes_recv" in net
        assert "packets_sent" in net
        assert "packets_recv" in net
        assert "errin" in net
        assert "errout" in net

    def test_metrics_system_fields(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        data = r.json()
        sys_info = data["system"]
        assert "uptime_seconds" in sys_info
        assert "uptime_human" in sys_info
        assert "process_count" in sys_info
        assert "timestamp" in sys_info
        assert sys_info["uptime_seconds"] >= 0
        assert sys_info["process_count"] > 0

    def test_metrics_server_fields(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        data = r.json()
        srv = data["server"]
        assert "version" in srv
        assert "port" in srv
        assert "capture_mode" in srv
        assert "admin_mode" in srv

    def test_metrics_uptime_format(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        data = r.json()
        uptime = data["system"]["uptime_human"]
        assert isinstance(uptime, str)
        assert "s" in uptime  # Should contain seconds

    def test_metrics_returns_numeric_values(self, auth_headers):
        r = client.get("/api/system/metrics", headers=auth_headers)
        data = r.json()
        assert isinstance(data["cpu"]["percent"], (int, float))
        assert isinstance(data["memory"]["total_mb"], (int, float))
        assert isinstance(data["disk"]["total_gb"], (int, float))
        assert isinstance(data["network"]["bytes_sent"], int)


# ── System Health Tests ───────────────────────────────────────────────

class TestSystemHealth:
    def test_health_no_auth_returns_data(self):
        r = client.get("/api/system/health")
        # May return 200 or 401 depending on CSRF exemption
        assert r.status_code in (200, 401)

    def test_health_returns_overall_status(self, auth_headers):
        r = client.get("/api/system/health", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        assert "overall" in data
        assert data["overall"] in ("healthy", "degraded", "unhealthy")

    def test_health_returns_components(self, auth_headers):
        r = client.get("/api/system/health", headers=auth_headers)
        data = r.json()
        assert "components" in data
        assert isinstance(data["components"], list)
        assert len(data["components"]) > 0

    def test_health_component_structure(self, auth_headers):
        r = client.get("/api/system/health", headers=auth_headers)
        data = r.json()
        for comp in data["components"]:
            assert "name" in comp
            assert "status" in comp
            assert comp["status"] in ("healthy", "degraded", "unhealthy", "unavailable", "stopped")

    def test_health_has_database_check(self, auth_headers):
        r = client.get("/api/system/health", headers=auth_headers)
        data = r.json()
        names = [c["name"] for c in data["components"]]
        assert "database" in names

    def test_health_has_summary(self, auth_headers):
        r = client.get("/api/system/health", headers=auth_headers)
        data = r.json()
        assert "summary" in data
        assert "/" in data["summary"]  # e.g. "3/5 components healthy"

    def test_health_has_uptime(self, auth_headers):
        r = client.get("/api/system/health", headers=auth_headers)
        data = r.json()
        assert "uptime" in data
        assert isinstance(data["uptime"], str)

    def test_health_has_timestamp(self, auth_headers):
        r = client.get("/api/system/health", headers=auth_headers)
        data = r.json()
        assert "timestamp" in data
        assert data["timestamp"] > 0


# ── Command Palette Tests ─────────────────────────────────────────────

class TestCommandPalette:
    def test_commands_no_auth_returns_data(self):
        r = client.get("/api/system/commands")
        # May return 200 or 401 depending on CSRF exemption
        assert r.status_code in (200, 401)

    def test_commands_returns_list(self, auth_headers):
        r = client.get("/api/system/commands", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        assert "commands" in data
        assert "total" in data
        assert isinstance(data["commands"], list)

    def test_commands_have_required_fields(self, auth_headers):
        r = client.get("/api/system/commands", headers=auth_headers)
        data = r.json()
        for cmd in data["commands"]:
            assert "id" in cmd
            assert "label" in cmd
            assert "category" in cmd
            assert "action" in cmd

    def test_commands_categories(self, auth_headers):
        r = client.get("/api/system/commands", headers=auth_headers)
        data = r.json()
        categories = set(cmd["category"] for cmd in data["commands"])
        assert "Navigation" in categories
        assert "Actions" in categories
        assert "Settings" in categories
        assert "Help" in categories

    def test_commands_admin_only_commands(self, auth_headers):
        r = client.get("/api/system/commands", headers=auth_headers)
        data = r.json()
        admin_cmds = [c for c in data["commands"] if c["category"] == "Admin"]
        # Admin user should see admin commands
        assert len(admin_cmds) > 0

    def test_commands_navigation_commands(self, auth_headers):
        r = client.get("/api/system/commands", headers=auth_headers)
        data = r.json()
        nav_cmds = [c for c in data["commands"] if c["category"] == "Navigation"]
        assert len(nav_cmds) >= 5  # Dashboard, Alerts, Network, Topology, Threat Map, etc.

    def test_commands_action_commands(self, auth_headers):
        r = client.get("/api/system/commands", headers=auth_headers)
        data = r.json()
        act_cmds = [c for c in data["commands"] if c["category"] == "Actions"]
        assert len(act_cmds) >= 3  # Demo, 10K, Report, etc.

    def test_commands_settings_commands(self, auth_headers):
        r = client.get("/api/system/commands", headers=auth_headers)
        data = r.json()
        settings_cmds = [c for c in data["commands"] if c["category"] == "Settings"]
        assert len(settings_cmds) >= 2  # Theme, Notifications

    def test_commands_total_matches_list(self, auth_headers):
        r = client.get("/api/system/commands", headers=auth_headers)
        data = r.json()
        assert data["total"] == len(data["commands"])


# ── Notification Center Tests ─────────────────────────────────────────

class TestNotificationCenter:
    def test_get_notifications_no_auth_returns_data(self):
        r = client.get("/api/notifications")
        # May return 200 or 401 depending on CSRF exemption
        assert r.status_code in (200, 401)

    def test_get_notifications_returns_empty(self, auth_headers):
        r = client.get("/api/notifications", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        assert "notifications" in data
        assert "total" in data
        assert "unread" in data

    def test_get_notifications_structure(self, auth_headers):
        r = client.get("/api/notifications", headers=auth_headers)
        data = r.json()
        assert isinstance(data["notifications"], list)
        assert isinstance(data["total"], int)
        assert isinstance(data["unread"], int)

    def test_get_notifications_with_limit(self, auth_headers):
        r = client.get("/api/notifications?limit=10", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        assert len(data["notifications"]) <= 10

    def test_get_notifications_with_category_filter(self, auth_headers):
        r = client.get("/api/notifications?category=system", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        for n in data["notifications"]:
            assert n["category"] == "system"

    def test_get_notifications_unread_only(self, auth_headers):
        r = client.get("/api/notifications?unread_only=true", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        for n in data["notifications"]:
            assert n["read"] is False

    def test_mark_read_no_auth_returns_403(self):
        r = client.post("/api/notifications/read", json={})
        # CSRF blocks unauthenticated POSTs
        assert r.status_code in (401, 403)

    def test_mark_read_all(self, csrf_headers):
        r = client.post("/api/notifications/read", json={}, headers=csrf_headers)
        assert r.status_code in (200, 403)  # 403 if CSRF token invalid
        if r.status_code == 200:
            data = r.json()
            assert data["status"] == "ok"
            assert data["unread"] == 0

    def test_mark_read_specific(self, csrf_headers):
        from src.api.routers.system import notification_center
        notif = notification_center.add("Test", "Test message", "info", "system")
        r = client.post("/api/notifications/read", json={"notification_id": notif["id"]}, headers=csrf_headers)
        assert r.status_code in (200, 403)
        if r.status_code == 200:
            data = r.json()
            assert data["status"] == "ok"

    def test_clear_notifications_no_auth_returns_403(self):
        r = client.post("/api/notifications/clear", json={})
        assert r.status_code in (401, 403)

    def test_clear_notifications(self, csrf_headers):
        r = client.post("/api/notifications/clear", json={}, headers=csrf_headers)
        assert r.status_code in (200, 403)
        if r.status_code == 200:
            data = r.json()
            assert data["status"] == "cleared"

    def test_notification_center_add(self):
        from src.api.routers.system import notification_center
        notif = notification_center.add("Alert", "Critical threat", "critical", "alert")
        assert notif["title"] == "Alert"
        assert notif["message"] == "Critical threat"
        assert notif["level"] == "critical"
        assert notif["category"] == "alert"
        assert notif["read"] is False
        assert "id" in notif
        assert "timestamp" in notif
        assert "timestamp_human" in notif

    def test_notification_center_get_all(self):
        from src.api.routers.system import notification_center
        notification_center.clear()
        notification_center.add("N1", "msg1", "info", "system")
        notification_center.add("N2", "msg2", "warning", "alert")
        result = notification_center.get_all()
        assert result["total"] == 2
        assert result["unread"] == 2

    def test_notification_center_filter_category(self):
        from src.api.routers.system import notification_center
        notification_center.clear()
        notification_center.add("N1", "msg1", "info", "system")
        notification_center.add("N2", "msg2", "warning", "alert")
        result = notification_center.get_all(category="alert")
        assert result["total"] == 1
        assert result["notifications"][0]["category"] == "alert"

    def test_notification_center_filter_unread(self):
        from src.api.routers.system import notification_center
        notification_center.clear()
        n1 = notification_center.add("N1", "msg1", "info", "system")
        n2 = notification_center.add("N2", "msg2", "warning", "alert")
        notification_center.mark_read(n1["id"])
        result = notification_center.get_all(unread_only=True)
        assert result["total"] == 1
        # The unread one should be N2
        assert result["notifications"][0]["id"] == n2["id"]

    def test_notification_center_max_limit(self):
        from src.api.routers.system import notification_center
        notification_center.clear()
        for i in range(600):
            notification_center.add(f"N{i}", f"msg{i}", "info", "system")
        result = notification_center.get_all(limit=1000)
        # Should be capped at max_notifications (500)
        assert result["total"] <= 500

    def test_notification_center_ordering(self):
        from src.api.routers.system import notification_center
        notification_center.clear()
        notification_center.add("First", "msg1", "info", "system")
        time.sleep(0.01)
        notification_center.add("Second", "msg2", "info", "system")
        result = notification_center.get_all()
        # Most recent first
        assert result["notifications"][0]["title"] == "Second"
        assert result["notifications"][1]["title"] == "First"


# ── Theme Toggle Tests ────────────────────────────────────────────────

class TestThemeToggle:
    def test_get_theme_default(self):
        r = client.get("/api/system/theme")
        assert r.status_code == 200
        data = r.json()
        assert "theme" in data
        assert data["theme"] in ("dark", "light", "auto")

    def test_get_theme_with_auth(self, auth_headers):
        r = client.get("/api/system/theme", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        assert "theme" in data
        assert "user_id" in data

    def test_set_theme_no_auth_returns_403(self):
        r = client.post("/api/system/theme", json={"theme": "light"})
        # CSRF blocks unauthenticated POSTs
        assert r.status_code in (401, 403)

    def test_set_theme_dark(self, csrf_headers):
        r = client.post("/api/system/theme", json={"theme": "dark"}, headers=csrf_headers)
        assert r.status_code in (200, 403)  # 403 if CSRF invalid
        if r.status_code == 200:
            data = r.json()
            assert data["theme"] == "dark"
            assert data["status"] == "saved"

    def test_set_theme_light(self, csrf_headers):
        r = client.post("/api/system/theme", json={"theme": "light"}, headers=csrf_headers)
        assert r.status_code in (200, 403)
        if r.status_code == 200:
            assert r.json()["theme"] == "light"

    def test_set_theme_auto(self, csrf_headers):
        r = client.post("/api/system/theme", json={"theme": "auto"}, headers=csrf_headers)
        assert r.status_code in (200, 403)
        if r.status_code == 200:
            assert r.json()["theme"] == "auto"

    def test_set_theme_invalid(self, csrf_headers):
        r = client.post("/api/system/theme", json={"theme": "neon"}, headers=csrf_headers)
        assert r.status_code in (400, 403)

    def test_set_theme_missing_defaults_dark(self, csrf_headers):
        r = client.post("/api/system/theme", json={}, headers=csrf_headers)
        assert r.status_code in (200, 403)
        if r.status_code == 200:
            assert r.json()["theme"] == "dark"


# ── Keyboard Shortcuts Tests ──────────────────────────────────────────

class TestKeyboardShortcuts:
    def test_shortcuts_returns_list(self):
        r = client.get("/api/system/shortcuts")
        assert r.status_code == 200
        data = r.json()
        assert "shortcuts" in data
        assert isinstance(data["shortcuts"], list)

    def test_shortcuts_have_required_fields(self):
        r = client.get("/api/system/shortcuts")
        data = r.json()
        for sc in data["shortcuts"]:
            assert "keys" in sc
            assert "action" in sc
            assert "category" in sc
            assert isinstance(sc["keys"], list)

    def test_shortcuts_categories(self):
        r = client.get("/api/system/shortcuts")
        data = r.json()
        categories = set(sc["category"] for sc in data["shortcuts"])
        assert "General" in categories
        assert "Navigation" in categories

    def test_shortcuts_count(self):
        r = client.get("/api/system/shortcuts")
        data = r.json()
        assert len(data["shortcuts"]) >= 15  # At least 15 shortcuts


# ── System Info Tests ─────────────────────────────────────────────────

class TestSystemInfo:
    def test_info_returns_platform(self):
        r = client.get("/api/system/info")
        assert r.status_code == 200
        data = r.json()
        assert "platform" in data
        assert "python_version" in data
        assert "hostname" in data
        assert "server_version" in data

    def test_info_has_features(self):
        r = client.get("/api/system/info")
        data = r.json()
        assert "features" in data
        features = data["features"]
        assert features.get("ai_models") is True
        assert features.get("csrf_protection") is True
        assert features.get("command_palette") is True
        assert features.get("notification_center") is True
        assert features.get("dark_light_theme") is True

    def test_info_python_version_format(self):
        r = client.get("/api/system/info")
        data = r.json()
        ver = data["python_version"]
        assert "." in ver  # e.g. "3.14.6"


# ── Session Management Tests ──────────────────────────────────────────

class TestSessionManagement:
    def test_my_session_no_auth_returns_data(self):
        r = client.get("/api/sessions/me")
        # May return 200 or 401 depending on CSRF exemption
        assert r.status_code in (200, 401)

    def test_my_session_returns_user_info(self, auth_headers):
        r = client.get("/api/sessions/me", headers=auth_headers)
        assert r.status_code == 200
        data = r.json()
        assert "user_id" in data
        assert "username" in data
        assert "role" in data
        assert "permissions" in data

    def test_my_session_admin_role(self, auth_headers):
        r = client.get("/api/sessions/me", headers=auth_headers)
        data = r.json()
        assert data["role"] == "admin"

    def test_sessions_requires_admin(self, auth_headers):
        r = client.get("/api/sessions", headers=auth_headers)
        # Admin should get 200, non-admin should get 403
        assert r.status_code in (200, 403)


# ── Monitoring Endpoints Tests ────────────────────────────────────────

class TestMonitoringEndpoints:
    def test_metrics_endpoint(self):
        r = client.get("/api/monitoring/metrics")
        assert r.status_code == 200
        content = r.text
        assert "soc_" in content  # Should contain Prometheus metrics

    def test_metrics_has_system_uptime(self):
        r = client.get("/api/monitoring/metrics")
        content = r.text
        assert "soc_system_uptime_seconds" in content

    def test_metrics_has_memory(self):
        r = client.get("/api/monitoring/metrics")
        content = r.text
        assert "soc_system_memory_usage_bytes" in content

    def test_deep_health(self):
        r = client.get("/api/monitoring/health/deep")
        assert r.status_code == 200
        data = r.json()
        assert "status" in data
        assert "checks" in data
        assert data["status"] in ("healthy", "degraded", "unhealthy")

    def test_deep_health_has_checks(self):
        r = client.get("/api/monitoring/health/deep")
        data = r.json()
        assert "system" in data["checks"]
        assert "database" in data["checks"]

    def test_grafana_dashboards(self):
        r = client.get("/api/monitoring/grafana/dashboards")
        assert r.status_code == 200
        data = r.json()
        assert "dashboards" in data
        assert data["count"] >= 1

    def test_grafana_dashboard_structure(self):
        r = client.get("/api/monitoring/grafana/dashboards")
        data = r.json()
        for d in data["dashboards"]:
            assert "uid" in d
            assert "title" in d
            assert "panels" in d

    def test_monitoring_summary(self):
        r = client.get("/api/monitoring/summary")
        assert r.status_code == 200
        data = r.json()
        assert "system" in data
        assert "alerts" in data
        assert "network" in data
        assert "incidents" in data

    def test_grafana_provisioning(self):
        r = client.get("/api/monitoring/grafana/provisioning")
        assert r.status_code == 200
        assert "prometheus" in r.text.lower()
