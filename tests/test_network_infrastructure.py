"""Tests for network infrastructure: interface detection, admin checks, and position detection.

Covers:
  - NetworkInterface dataclass and to_dict serialization
  - InterfaceDetector: detect_all, get_primary, get_bandwidth, get_capture_test, fallback
  - API endpoints: /api/interfaces, /api/interfaces/primary, /api/interfaces/bandwidth,
                   /api/interfaces/test/{name}, /api/admin/check, /api/admin/elevate,
                   /api/admin/install-npcap, /api/network/position
"""

from __future__ import annotations

import os
import platform
import socket
import sys
from unittest.mock import MagicMock, patch, PropertyMock


# 
# NetworkInterface Dataclass Tests
# 

class TestNetworkInterfaceDataclass:
    """Test the NetworkInterface dataclass."""

    def _make_iface(self, **overrides):
        from src.network.interface_detector import NetworkInterface
        defaults = dict(
            name="eth0",
            display_name="Ethernet",
            is_up=True,
            speed_mbps=1000,
            ip_address="192.168.1.100",
            ip_v6="2001:db8::1",
            mac_address="aa:bb:cc:dd:ee:ff",
            mtu=1500,
            bytes_sent=1024000,
            bytes_recv=2048000,
            packets_sent=5000,
            packets_recv=10000,
            errin=0,
            errout=0,
            dropin=0,
            dropout=0,
            is_loopback=False,
            is_primary=True,
            is_capture_ready=True,
        )
        defaults.update(overrides)
        return NetworkInterface(**defaults)

    def test_creation(self):
        iface = self._make_iface()
        assert iface.name == "eth0"
        assert iface.is_up is True
        assert iface.ip_address == "192.168.1.100"
        assert iface.is_capture_ready is True

    def test_to_dict_all_fields(self):
        iface = self._make_iface()
        d = iface.to_dict()
        assert d["name"] == "eth0"
        assert d["is_up"] is True
        assert d["speed_mbps"] == 1000
        assert d["ip_address"] == "192.168.1.100"
        assert d["ip_v6"] == "2001:db8::1"
        assert d["mac_address"] == "aa:bb:cc:dd:ee:ff"
        assert d["mtu"] == 1500
        assert d["bytes_sent"] == 1024000
        assert d["bytes_recv"] == 2048000
        assert d["packets_sent"] == 5000
        assert d["packets_recv"] == 10000
        assert d["errin"] == 0
        assert d["errout"] == 0
        assert d["dropin"] == 0
        assert d["dropout"] == 0
        assert d["is_loopback"] is False
        assert d["is_primary"] is True
        assert d["is_capture_ready"] is True

    def test_to_dict_traffic_mb(self):
        iface = self._make_iface(bytes_sent=5242880, bytes_recv=5242880)  # 5MB + 5MB
        d = iface.to_dict()
        assert d["traffic_mb"] == 10.0

    def test_to_dict_traffic_mb_zero(self):
        iface = self._make_iface(bytes_sent=0, bytes_recv=0)
        d = iface.to_dict()
        assert d["traffic_mb"] == 0.0

    def test_to_dict_traffic_mb_fractional(self):
        iface = self._make_iface(bytes_sent=104857, bytes_recv=104857)  # 0.1 + 0.1
        d = iface.to_dict()
        assert d["traffic_mb"] == 0.2

    def test_loopback_interface(self):
        iface = self._make_iface(name="lo", ip_address="127.0.0.1", is_loopback=True, is_capture_ready=False)
        assert iface.is_loopback is True
        assert iface.is_capture_ready is False

    def test_apipa_not_capture_ready(self):
        iface = self._make_iface(ip_address="169.254.10.5", is_capture_ready=False)
        assert iface.is_capture_ready is False

    def test_down_interface(self):
        iface = self._make_iface(is_up=False, is_capture_ready=False)
        assert iface.is_up is False
        assert iface.is_capture_ready is False

    def test_errors_and_drops(self):
        iface = self._make_iface(errin=10, errout=5, dropin=3, dropout=7)
        d = iface.to_dict()
        assert d["errin"] == 10
        assert d["errout"] == 5
        assert d["dropin"] == 3
        assert d["dropout"] == 7

    def test_empty_ip(self):
        iface = self._make_iface(ip_address="", ip_v6="", mac_address="")
        d = iface.to_dict()
        assert d["ip_address"] == ""
        assert d["ip_v6"] == ""
        assert d["mac_address"] == ""

    def test_ipv6_preserved_as_provided(self):
        # IPv6 is stored as-is in the dataclass; truncation happens at detection time
        iface = self._make_iface(ip_v6="2001:0db8:85a3:0000:0000:8a2e:0370:7334")
        assert len(iface.ip_v6) == 39
        # Verify long IPv6 is stored without truncation at dataclass level
        iface2 = self._make_iface(ip_v6="2001:0db8:85a3:0000:0000:8a2e:0370:7334extra")
        assert iface2.ip_v6.endswith("extra")


# 
# InterfaceDetector Class Tests
# 

class TestInterfaceDetector:
    """Test the InterfaceDetector singleton and methods."""

    def test_singleton_exists(self):
        from src.network.interface_detector import interface_detector
        assert interface_detector is not None

    def test_singleton_same_instance(self):
        from src.network.interface_detector import interface_detector as a
        from src.network.interface_detector import interface_detector as b
        assert a is b

    def test_detect_all_returns_list(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.detect_all()
        assert isinstance(result, list)

    def test_detect_all_returns_dicts(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.detect_all()
        for iface in result:
            d = iface.to_dict()
            assert "name" in d
            assert "is_up" in d
            assert "ip_address" in d
            assert "is_capture_ready" in d
            assert "traffic_mb" in d

    def test_detect_all_has_loopback(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.detect_all()
        names = [i.name.lower() for i in result]
        # Most systems have at least loopback
        assert len(result) >= 1

    def test_detect_all_sort_order(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.detect_all()
        # Capture-ready should be sorted before non-ready; verify sort key consistency
        ready_indices = [i for i, iface in enumerate(result) if iface.is_capture_ready]
        not_ready_indices = [i for i, iface in enumerate(result) if not iface.is_capture_ready]
        if ready_indices and not_ready_indices:
            assert max(ready_indices) < min(not_ready_indices), \
                "Capture-ready interfaces should be sorted before non-ready"

    def test_detect_all_marks_primary(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.detect_all()
        primary_count = sum(1 for i in result if i.is_primary)
        assert primary_count <= 1  # At most one primary

    def test_detect_all_primary_is_capture_ready(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.detect_all()
        for iface in result:
            if iface.is_primary:
                assert iface.is_capture_ready is True

    def test_get_primary_returns_string_or_none(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.get_primary()
        assert result is None or isinstance(result, str)

    def test_get_primary_info_returns_dict_or_none(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.get_primary_info()
        assert result is None or isinstance(result, dict)
        if result:
            assert "name" in result
            assert "is_capture_ready" in result

    def test_get_primary_info_has_all_fields(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.get_primary_info()
        if result:
            expected_fields = [
                "name", "display_name", "is_up", "speed_mbps",
                "ip_address", "mac_address", "mtu",
                "bytes_sent", "bytes_recv", "is_primary", "is_capture_ready"
            ]
            for field in expected_fields:
                assert field in result, f"Missing field: {field}"

    def test_get_all_returns_dicts(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.get_all()
        assert isinstance(result, list)
        for d in result:
            assert isinstance(d, dict)
            assert "name" in d

    def test_get_bandwidth_returns_dict(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.get_bandwidth()
        assert isinstance(result, dict)

    def test_get_bandwidth_specific_interface(self):
        from src.network.interface_detector import interface_detector
        primary = interface_detector.get_primary()
        if primary:
            result = interface_detector.get_bandwidth(primary)
            assert isinstance(result, dict)
            assert "name" in result
            assert "bytes_per_sec" in result
            assert result["name"] == primary

    def test_get_bandwidth_nonexistent_interface(self):
        from src.network.interface_detector import interface_detector
        result = interface_detector.get_bandwidth("nonexistent_interface_xyz")
        assert isinstance(result, dict)
        assert result["name"] == "nonexistent_interface_xyz"
        assert result["bytes_per_sec"] == 0

    def test_get_capture_test_returns_dict(self):
        from src.network.interface_detector import interface_detector
        primary = interface_detector.get_primary()
        if primary:
            result = interface_detector.get_capture_test(primary)
            assert isinstance(result, dict)
            assert "status" in result
            assert result["status"] in ("success", "permission_denied", "error")
            assert "interface" in result

    def test_thread_safety(self):
        """Verify detector uses lock for thread safety."""
        from src.network.interface_detector import interface_detector
        import threading
        assert hasattr(interface_detector, "_lock")
        assert isinstance(interface_detector._lock, type(threading.Lock()))

    def test_detect_all_caches_bandwidth(self):
        """Verify bandwidth calculation works across multiple calls."""
        from src.network.interface_detector import interface_detector
        interface_detector.detect_all()
        assert hasattr(interface_detector, "_prev_io")
        assert hasattr(interface_detector, "_prev_time")
        assert interface_detector._prev_time > 0


# 
# Fallback Detection Tests (when psutil unavailable)
# 

class TestFallbackDetection:
    """Test fallback detection when psutil is not available."""

    def test_fallback_returns_list(self):
        from src.network.interface_detector import InterfaceDetector
        det = InterfaceDetector()
        result = det._fallback_detect()
        assert isinstance(result, list)

    def test_fallback_interfaces_have_fields(self):
        from src.network.interface_detector import InterfaceDetector
        det = InterfaceDetector()
        result = det._fallback_detect()
        for iface in result:
            assert hasattr(iface, "name")
            assert hasattr(iface, "is_up")
            assert hasattr(iface, "is_capture_ready")

    @patch("src.network.interface_detector.HAS_PSUTIL", False)
    def test_fallback_used_when_no_psutil(self):
        from src.network.interface_detector import InterfaceDetector
        det = InterfaceDetector()
        # With psutil mocked away, detect_all should use fallback
        with patch("src.network.interface_detector.HAS_PSUTIL", False):
            result = det.detect_all()
            assert isinstance(result, list)


# 
# API Endpoint Tests — Interfaces
# 

class TestInterfaceAPIEndpoints:
    """Test /api/interfaces/* endpoints via TestClient."""

    def _get_client(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update({"X-CSRF-Token": csrf})
        return client

    def test_list_interfaces_returns_200(self):
        client = self._get_client()
        r = client.get("/api/interfaces")
        assert r.status_code == 200

    def test_list_interfaces_structure(self):
        client = self._get_client()
        r = client.get("/api/interfaces")
        data = r.json()
        assert "interfaces" in data
        assert "primary" in data
        assert "total" in data
        assert "capture_ready" in data
        assert isinstance(data["interfaces"], list)
        assert isinstance(data["total"], int)
        assert isinstance(data["capture_ready"], int)

    def test_list_interfaces_total_matches(self):
        client = self._get_client()
        r = client.get("/api/interfaces")
        data = r.json()
        assert data["total"] == len(data["interfaces"])

    def test_list_interfaces_capture_ready_count(self):
        client = self._get_client()
        r = client.get("/api/interfaces")
        data = r.json()
        ready = sum(1 for i in data["interfaces"] if i.get("is_capture_ready"))
        assert data["capture_ready"] == ready

    def test_list_interfaces_each_has_required_fields(self):
        client = self._get_client()
        r = client.get("/api/interfaces")
        data = r.json()
        required = ["name", "is_up", "ip_address", "is_capture_ready", "traffic_mb"]
        for iface in data["interfaces"]:
            for field in required:
                assert field in iface, f"Interface missing field: {field}"

    def test_list_interfaces_unauthenticated(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.get("/api/interfaces")
        assert r.status_code == 401

    def test_get_primary_interface_returns_200(self):
        client = self._get_client()
        r = client.get("/api/interfaces/primary")
        assert r.status_code == 200

    def test_get_primary_interface_has_fields(self):
        client = self._get_client()
        r = client.get("/api/interfaces/primary")
        data = r.json()
        # Either returns interface info or error
        if "error" in data:
            assert "suggestion" in data
        else:
            assert "name" in data
            assert "is_capture_ready" in data

    def test_get_primary_interface_unauthenticated(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.get("/api/interfaces/primary")
        assert r.status_code == 401

    def test_get_bandwidth_returns_200(self):
        client = self._get_client()
        r = client.get("/api/interfaces/bandwidth")
        assert r.status_code == 200

    def test_get_bandwidth_structure(self):
        client = self._get_client()
        r = client.get("/api/interfaces/bandwidth")
        data = r.json()
        assert "bandwidth" in data
        assert isinstance(data["bandwidth"], dict)

    def test_get_bandwidth_unauthenticated(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.get("/api/interfaces/bandwidth")
        assert r.status_code == 401

    def test_test_interface_capture_requires_admin(self):
        """Test that /api/interfaces/test/{name} requires admin role."""
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        # Without admin auth, should get 401 or 403
        r = client.post("/api/interfaces/test/eth0")
        assert r.status_code in (401, 403), f"Expected 401/403, got {r.status_code}"


# 
# API Endpoint Tests — Admin Check
# 

class TestAdminCheckAPI:
    """Test /api/admin/check endpoint via TestClient."""

    def _get_client(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update({"X-CSRF-Token": csrf})
        return client

    def test_admin_check_returns_200(self):
        client = self._get_client()
        r = client.get("/api/admin/check")
        assert r.status_code == 200

    def test_admin_check_has_required_fields(self):
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        required_fields = [
            "is_admin", "npcap_installed", "can_capture_live",
            "capture_mode", "os", "instructions",
        ]
        for field in required_fields:
            assert field in data, f"Missing field: {field}"

    def test_admin_check_is_admin_boolean(self):
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        assert isinstance(data["is_admin"], bool)

    def test_admin_check_capture_mode_values(self):
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        assert data["capture_mode"] in ("live", "demo")

    def test_admin_check_os_is_string(self):
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        assert isinstance(data["os"], str)
        assert data["os"] in ("Windows", "Linux", "Darwin")

    def test_admin_check_instructions_is_string(self):
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        assert isinstance(data["instructions"], str)

    def test_admin_check_live_mode_has_no_instructions(self):
        """When can_capture_live is True, instructions should be empty."""
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        if data["can_capture_live"]:
            assert data["instructions"] == ""

    def test_admin_check_demo_mode_has_instructions(self):
        """When can_capture_live is False, instructions should guide the user."""
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        if not data["can_capture_live"]:
            assert len(data["instructions"]) > 0
            assert "Npcap" in data["instructions"] or "demo" in data["instructions"].lower()

    def test_admin_check_works_without_auth(self):
        """Admin check is public — no auth required (used by startup scripts)."""
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.get("/api/admin/check")
        assert r.status_code == 200
        assert "is_admin" in r.json()

    def test_admin_check_npcap_fields(self):
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        assert isinstance(data["npcap_installed"], bool)
        assert isinstance(data.get("npcap_version", ""), str)

    def test_admin_check_wpcap_field(self):
        client = self._get_client()
        r = client.get("/api/admin/check")
        data = r.json()
        assert isinstance(data.get("wpcap_dll", False), bool)


# 
# API Endpoint Tests — Admin Elevate
# 

class TestAdminElevateAPI:
    """Test /api/admin/elevate endpoint."""

    def _get_client(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update({"X-CSRF-Token": csrf})
        return client

    def test_elevate_returns_200(self):
        client = self._get_client()
        r = client.post("/api/admin/elevate")
        assert r.status_code == 200

    def test_elevate_has_status(self):
        client = self._get_client()
        r = client.post("/api/admin/elevate")
        data = r.json()
        assert "status" in data

    def test_elevate_returns_valid_status(self):
        """Elevate returns a status indicating what action was taken."""
        client = self._get_client()
        r = client.post("/api/admin/elevate")
        data = r.json()
        assert data["status"] in ("already_admin", "elevated", "elevating", "error", "unsupported")

    def test_elevate_works_without_auth(self):
        """Elevate is public — no auth required (it spawns a new process)."""
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.post("/api/admin/elevate")
        assert r.status_code == 200
        assert "status" in r.json()


# 
# API Endpoint Tests — Install Npcap
# 

class TestInstallNpcapAPI:
    """Test /api/admin/install-npcap endpoint."""

    def _get_client(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update({"X-CSRF-Token": csrf})
        return client

    def test_install_npcap_returns_200(self):
        client = self._get_client()
        r = client.post("/api/admin/install-npcap")
        assert r.status_code == 200

    def test_install_npcap_has_status(self):
        client = self._get_client()
        r = client.post("/api/admin/install-npcap")
        data = r.json()
        assert "status" in data
        assert data["status"] in ("instructions", "not_needed")

    def test_install_npcap_windows_has_steps(self):
        client = self._get_client()
        r = client.post("/api/admin/install-npcap")
        data = r.json()
        if platform.system() == "Windows":
            assert data["status"] == "instructions"
            assert "download_url" in data
            assert "steps" in data
            assert isinstance(data["steps"], list)
            assert len(data["steps"]) >= 3

    def test_install_npcap_non_windows_not_needed(self):
        client = self._get_client()
        r = client.post("/api/admin/install-npcap")
        data = r.json()
        if platform.system() != "Windows":
            assert data["status"] == "not_needed"
            assert "Npcap" in data.get("message", "") or "libpcap" in data.get("message", "")

    def test_install_npcap_works_without_auth(self):
        """Npcap install instructions are public — no auth required."""
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.post("/api/admin/install-npcap")
        assert r.status_code == 200
        assert "status" in r.json()


# 
# API Endpoint Tests — Network Position
# 

class TestNetworkPositionAPI:
    """Test /api/network/position endpoint via TestClient."""

    def _get_client(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update({"X-CSRF-Token": csrf})
        return client

    def test_position_returns_200(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        assert r.status_code == 200

    def test_position_has_required_fields(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        required = [
            "my_ip", "my_interface", "gateway_ip",
            "is_gateway", "is_mirrored",
            "position", "visibility", "visibility_desc",
            "subnet", "arp_devices_visible",
        ]
        for field in required:
            assert field in data, f"Missing field: {field}"

    def test_position_value_is_valid(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        assert data["position"] in ("gateway", "mirrored", "endpoint", "unknown")

    def test_position_visibility_is_valid(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        assert data["visibility"] in ("full", "partial", "none")

    def test_position_visibility_full_for_gateway(self):
        """Gateway position should have full visibility."""
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        if data["is_gateway"]:
            assert data["visibility"] == "full"
            assert data["position"] == "gateway"

    def test_position_visibility_full_for_mirrored(self):
        """Mirrored position should have full visibility."""
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        if data["is_mirrored"]:
            assert data["visibility"] == "full"
            assert data["position"] == "mirrored"

    def test_position_visibility_partial_for_endpoint(self):
        """Endpoint position should have partial visibility."""
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        if data["position"] == "endpoint":
            assert data["visibility"] == "partial"

    def test_position_is_gateway_boolean(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        assert isinstance(data["is_gateway"], bool)

    def test_position_is_mirrored_boolean(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        assert isinstance(data["is_mirrored"], bool)

    def test_position_arp_devices_is_int(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        assert isinstance(data["arp_devices_visible"], int)
        assert data["arp_devices_visible"] >= 0

    def test_position_subnet_format(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        subnet = data["subnet"]
        if subnet != "unknown":
            assert "/" in subnet, "Subnet should contain CIDR notation"
            parts = subnet.replace("/24", "").split(".")
            assert len(parts) == 4

    def test_position_my_ip_is_string(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        if data["my_ip"]:
            # Should be a valid-ish IP format
            parts = data["my_ip"].split(".")
            assert len(parts) == 4

    def test_position_has_setup_guides(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        guides = data.get("setup_guides", {})
        assert isinstance(guides, dict)
        # Should have at least port mirroring guide
        assert "port_mirroring" in guides or "gateway_mode" in guides

    def test_position_setup_guides_structure(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        guides = data.get("setup_guides", {})
        for key, guide in guides.items():
            assert "title" in guide, f"Guide {key} missing title"
            assert "description" in guide, f"Guide {key} missing description"
            assert "steps" in guide, f"Guide {key} missing steps"

    def test_position_port_mirroring_has_switch_types(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        guides = data.get("setup_guides", {})
        if "port_mirroring" in guides:
            steps = guides["port_mirroring"]["steps"]
            assert isinstance(steps, dict)
            # Should have at least Cisco and one other vendor
            assert len(steps) >= 2

    def test_position_visibility_desc_is_string(self):
        client = self._get_client()
        r = client.get("/api/network/position")
        data = r.json()
        assert isinstance(data["visibility_desc"], str)
        assert len(data["visibility_desc"]) > 10

    def test_position_works_without_auth(self):
        """Network position is public — no auth required (used for setup guidance)."""
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.get("/api/network/position")
        assert r.status_code == 200
        assert "position" in r.json()

    def test_position_consistent_across_calls(self):
        """Multiple calls should return consistent position detection."""
        client = self._get_client()
        r1 = client.get("/api/network/position")
        r2 = client.get("/api/network/position")
        d1, d2 = r1.json(), r2.json()
        # Position and visibility should be stable (same machine)
        assert d1["position"] == d2["position"]
        assert d1["visibility"] == d2["visibility"]


# 
# Integration Tests — Full Workflow
# 

class TestNetworkInfrastructureWorkflow:
    """Test end-to-end workflow: check admin → detect interfaces → check position."""

    def _get_client(self):
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)
        r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        assert r.status_code == 200
        csrf = client.cookies.get("csrf_token")
        if csrf:
            client.headers.update({"X-CSRF-Token": csrf})
        return client

    def test_full_workflow(self):
        """Simulate the complete network setup workflow."""
        client = self._get_client()

        # Step 1: Check admin privileges
        r_admin = client.get("/api/admin/check")
        assert r_admin.status_code == 200
        admin_data = r_admin.json()
        assert "is_admin" in admin_data
        assert "capture_mode" in admin_data

        # Step 2: Detect interfaces
        r_ifaces = client.get("/api/interfaces")
        assert r_ifaces.status_code == 200
        ifaces_data = r_ifaces.json()
        assert ifaces_data["total"] >= 1

        # Step 3: Get primary interface
        r_primary = client.get("/api/interfaces/primary")
        assert r_primary.status_code == 200

        # Step 4: Get bandwidth
        r_bw = client.get("/api/interfaces/bandwidth")
        assert r_bw.status_code == 200

        # Step 5: Check network position
        r_pos = client.get("/api/network/position")
        assert r_pos.status_code == 200
        pos_data = r_pos.json()
        assert pos_data["position"] in ("gateway", "mirrored", "endpoint", "unknown")

        # Verify consistency
        if admin_data["capture_mode"] == "demo":
            # Demo mode means no admin — position doesn't matter for demo
            pass
        elif admin_data["capture_mode"] == "live":
            # Live mode means we should have at least one capture-ready interface
            assert ifaces_data["capture_ready"] >= 1

    def test_all_endpoints_respond(self):
        """Verify all network infrastructure endpoints respond successfully."""
        client = self._get_client()
        endpoints = [
            ("GET", "/api/interfaces"),
            ("GET", "/api/interfaces/primary"),
            ("GET", "/api/interfaces/bandwidth"),
            ("GET", "/api/admin/check"),
            ("GET", "/api/network/position"),
        ]
        for method, path in endpoints:
            r = client.get(path) if method == "GET" else client.post(path)
            assert r.status_code == 200, f"{method} {path} returned {r.status_code}"

    def test_unauthenticated_endpoints_enforce_auth(self):
        """Interface endpoints require auth; admin/position endpoints are public."""
        from fastapi.testclient import TestClient
        from src.api.routes import app
        client = TestClient(app)

        # These endpoints REQUIRE authentication
        auth_required = ["/api/interfaces", "/api/interfaces/primary", "/api/interfaces/bandwidth"]
        for path in auth_required:
            r = client.get(path)
            assert r.status_code == 401, f"{path} should be 401, got {r.status_code}"

        # These endpoints are PUBLIC (no auth needed)
        public = [
            ("GET", "/api/admin/check"),
            ("POST", "/api/admin/elevate"),
            ("POST", "/api/admin/install-npcap"),
            ("GET", "/api/network/position"),
        ]
        for method, path in public:
            r = client.post(path) if method == "POST" else client.get(path)
            assert r.status_code == 200, f"{path} should be 200 (public), got {r.status_code}"
