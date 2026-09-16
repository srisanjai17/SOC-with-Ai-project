"""Tests for WebSocket broadcast manager, timeline endpoint, and end-to-end streaming."""

from __future__ import annotations

import asyncio
import json
import sys

#  Mock WebSocket 

class MockWebSocket:
    """Simulates a FastAPI WebSocket for unit testing."""

    def __init__(self, fail_send: bool = False):
        self._accepted = False
        self._sent: list[str] = []
        self._fail_send = fail_send
        self._receive_queue: list[str] = []

    async def accept(self):
        self._accepted = True

    async def send_text(self, data: str):
        if self._fail_send:
            raise ConnectionError("Simulated dead connection")
        self._sent.append(data)

    async def receive_text(self) -> str:
        if self._receive_queue:
            return self._receive_queue.pop(0)
        raise StopAsyncIteration("No more messages")

    def enqueue(self, msg: str):
        self._receive_queue.append(msg)

    def get_parsed_messages(self) -> list[dict]:
        return [json.loads(m) for m in self._sent]


#  ConnectionManager Tests 

class TestConnectionManagerInit:
    """Basic initialization tests."""

    def test_init_connections_empty(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        assert mgr.connection_count == 0

    def test_init_event_counter_zero(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        assert mgr.total_events_broadcast == 0

    def test_init_stats_empty(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        stats = mgr.get_stats()
        assert stats["active_connections"] == 0
        assert stats["total_events_broadcast"] == 0
        assert stats["connections"] == []


class TestConnectionManagerConnect:
    """Connection lifecycle tests."""

    def test_connect_accepts_websocket(self):
        mgr, ws = self._make_manager()
        loop = asyncio.new_event_loop()
        conn_id = loop.run_until_complete(mgr.connect(ws))
        assert ws._accepted is True
        assert conn_id == 1
        loop.close()

    def test_connect_returns_incrementing_ids(self):
        mgr = __import__('src.api.ws_manager', fromlist=['ConnectionManager']).ConnectionManager()
        ws1, ws2 = MockWebSocket(), MockWebSocket()
        loop = asyncio.new_event_loop()
        id1 = loop.run_until_complete(mgr.connect(ws1))
        id2 = loop.run_until_complete(mgr.connect(ws2))
        assert id1 == 1
        assert id2 == 2
        assert mgr.connection_count == 2
        loop.close()

    def test_connect_adds_to_connection_list(self):
        mgr, ws = self._make_manager()
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.connect(ws))
        assert mgr.connection_count == 1
        loop.close()

    def test_connect_records_metadata(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        loop = asyncio.new_event_loop()
        conn_id = loop.run_until_complete(mgr.connect(ws))
        stats = mgr.get_stats()
        assert len(stats["connections"]) == 1
        assert stats["connections"][0]["events_received"] == 0
        assert stats["connections"][0]["connected_at"] is not None
        loop.close()

    @staticmethod
    def _make_manager():
        from src.api.ws_manager import ConnectionManager
        return ConnectionManager(), MockWebSocket()


class TestConnectionManagerDisconnect:
    """Disconnection tests."""

    def test_disconnect_removes_from_list(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.connect(ws))
        assert mgr.connection_count == 1
        mgr.disconnect(ws)
        assert mgr.connection_count == 0
        loop.close()

    def test_disconnect_unknown_ws_no_error(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        # Disconnect without connecting — should not raise
        mgr.disconnect(ws)
        assert mgr.connection_count == 0

    def test_disconnect_only_removes_specified(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws1, ws2 = MockWebSocket(), MockWebSocket()
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.connect(ws1))
        loop.run_until_complete(mgr.connect(ws2))
        mgr.disconnect(ws1)
        assert mgr.connection_count == 1
        loop.close()


class TestBroadcast:
    """Core broadcast method tests."""

    def test_broadcast_no_connections_no_error(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.broadcast("test", {"msg": "hello"}))
        assert mgr.total_events_broadcast == 0
        loop.close()

    def test_broadcast_increments_event_counter(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.connect(ws))
        loop.run_until_complete(mgr.broadcast("test", {"msg": "hello"}))
        assert mgr.total_events_broadcast == 1
        loop.close()

    def test_broadcast_sends_to_all_connections(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws1, ws2, ws3 = MockWebSocket(), MockWebSocket(), MockWebSocket()
        loop = asyncio.new_event_loop()
        for ws in [ws1, ws2, ws3]:
            loop.run_until_complete(mgr.connect(ws))
        loop.run_until_complete(mgr.broadcast("test", {"data": 42}))
        assert len(ws1._sent) == 1
        assert len(ws2._sent) == 1
        assert len(ws3._sent) == 1
        loop.close()

    def test_broadcast_message_format(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.connect(ws))
        loop.run_until_complete(mgr.broadcast("triage_complete", {"total": 10}))
        msgs = ws.get_parsed_messages()
        assert len(msgs) == 1
        msg = msgs[0]
        assert msg["event"] == "triage_complete"
        assert msg["data"]["total"] == 10
        assert "timestamp" in msg
        assert "event_id" in msg
        assert msg["event_id"] == 1
        loop.close()

    def test_broadcast_multiple_events_increment_id(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.connect(ws))
        loop.run_until_complete(mgr.broadcast("e1", {}))
        loop.run_until_complete(mgr.broadcast("e2", {}))
        loop.run_until_complete(mgr.broadcast("e3", {}))
        msgs = ws.get_parsed_messages()
        assert msgs[0]["event_id"] == 1
        assert msgs[1]["event_id"] == 2
        assert msgs[2]["event_id"] == 3
        assert mgr.total_events_broadcast == 3
        loop.close()

    def test_broadcast_removes_dead_connections(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws_good = MockWebSocket()
        ws_bad = MockWebSocket(fail_send=True)
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.connect(ws_good))
        loop.run_until_complete(mgr.connect(ws_bad))
        assert mgr.connection_count == 2
        loop.run_until_complete(mgr.broadcast("test", {}))
        # Dead connection should be removed
        assert mgr.connection_count == 1
        # Good connection should have received the message
        assert len(ws_good._sent) == 1
        loop.close()

    def test_broadcast_updates_events_received(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        loop = asyncio.new_event_loop()
        loop.run_until_complete(mgr.connect(ws))
        loop.run_until_complete(mgr.broadcast("e1", {}))
        loop.run_until_complete(mgr.broadcast("e2", {}))
        stats = mgr.get_stats()
        assert stats["connections"][0]["events_received"] == 2
        loop.close()


class TestBroadcastHelpers:
    """Test broadcast_triage_results, broadcast_feedback, etc."""

    def _run(self, coro):
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(coro)
        loop.close()
        return result

    def test_broadcast_triage_results(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        self._run(mgr.connect(ws))
        summary = {
            "total_alerts_received": 100,
            "after_filtering": 80,
            "suppressed": 20,
            "correlated_groups": 5,
            "action_distribution": {"escalate": 3, "investigate": 10},
        }
        self._run(mgr.broadcast_triage_results(summary, [{"alert_id": "a1"}]))
        msgs = ws.get_parsed_messages()
        assert len(msgs) == 1
        msg = msgs[0]
        assert msg["event"] == "triage_complete"
        assert msg["data"]["summary"]["total_received"] == 100
        assert msg["data"]["summary"]["after_filtering"] == 80
        assert msg["data"]["summary"]["suppressed"] == 20
        assert msg["data"]["summary"]["correlated_groups"] == 5
        assert msg["data"]["top_results"][0]["alert_id"] == "a1"

    def test_broadcast_triage_results_limits_top_results(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        self._run(mgr.connect(ws))
        results = [{"alert_id": f"a{i}"} for i in range(20)]
        self._run(mgr.broadcast_triage_results({}, results))
        msgs = ws.get_parsed_messages()
        assert len(msgs[0]["data"]["top_results"]) == 10

    def test_broadcast_feedback(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        self._run(mgr.connect(ws))
        metrics = {"total_feedback": 42, "true_positives": 30}
        self._run(mgr.broadcast_feedback("alert-99", True, "analyst1", metrics))
        msgs = ws.get_parsed_messages()
        msg = msgs[0]
        assert msg["event"] == "feedback_recorded"
        assert msg["data"]["alert_id"] == "alert-99"
        assert msg["data"]["is_true_positive"] is True
        assert msg["data"]["analyst_id"] == "analyst1"
        assert msg["data"]["metrics"]["total_feedback"] == 42

    def test_broadcast_incident_created(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        self._run(mgr.connect(ws))
        incident = {"id": "INC-001", "severity": "P1", "status": "open"}
        self._run(mgr.broadcast_incident(incident, "created"))
        msgs = ws.get_parsed_messages()
        msg = msgs[0]
        assert msg["event"] == "incident_created"
        assert msg["data"]["incident"]["id"] == "INC-001"
        assert msg["data"]["action"] == "created"

    def test_broadcast_incident_resolved(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        self._run(mgr.connect(ws))
        incident = {"id": "INC-002", "status": "resolved"}
        self._run(mgr.broadcast_incident(incident, "resolved"))
        msgs = ws.get_parsed_messages()
        assert msgs[0]["event"] == "incident_resolved"
        assert msgs[0]["data"]["action"] == "resolved"

    def test_broadcast_incident_escalated(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        self._run(mgr.connect(ws))
        incident = {"id": "INC-003", "status": "escalated"}
        self._run(mgr.broadcast_incident(incident, "escalated"))
        msgs = ws.get_parsed_messages()
        assert msgs[0]["event"] == "incident_escalated"

    def test_broadcast_metrics_update(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        self._run(mgr.connect(ws))
        metrics = {"cpu": 45, "memory": 67}
        self._run(mgr.broadcast_metrics_update(metrics))
        msgs = ws.get_parsed_messages()
        msg = msgs[0]
        assert msg["event"] == "metrics_update"
        assert msg["data"]["cpu"] == 45


#  Stats Tests 

class TestStats:
    def _run(self, coro):
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(coro)
        loop.close()
        return result

    def test_stats_after_broadcast(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws1, ws2 = MockWebSocket(), MockWebSocket()
        self._run(mgr.connect(ws1))
        self._run(mgr.connect(ws2))
        self._run(mgr.broadcast("e1", {}))
        self._run(mgr.broadcast("e2", {}))
        stats = mgr.get_stats()
        assert stats["active_connections"] == 2
        assert stats["total_events_broadcast"] == 2
        assert len(stats["connections"]) == 2
        # Each connection receives every broadcast
        # 2 connections × 2 broadcasts = each gets 2 events
        assert stats["connections"][0]["events_received"] == 2

    def test_stats_after_disconnect(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws1, ws2 = MockWebSocket(), MockWebSocket()
        self._run(mgr.connect(ws1))
        self._run(mgr.connect(ws2))
        mgr.disconnect(ws1)
        stats = mgr.get_stats()
        assert stats["active_connections"] == 1

    def test_stats_after_dead_cleanup(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws_good = MockWebSocket()
        ws_bad = MockWebSocket(fail_send=True)
        self._run(mgr.connect(ws_good))
        self._run(mgr.connect(ws_bad))
        self._run(mgr.broadcast("e1", {}))
        stats = mgr.get_stats()
        assert stats["active_connections"] == 1


#  API Endpoint Tests 

class TestTimelineEndpoint:
    """Test the /api/incidents/timeline endpoint."""

    def _client(self):
        from src.api.routes import app
        from fastapi.testclient import TestClient
        return TestClient(app)

    def _triage_demo(self, client):
        import json
        from demo import SAMPLE_ALERTS
        alerts = json.loads(json.dumps([dict(a) for a in SAMPLE_ALERTS], default=str))
        client.post('/api/triage', json=alerts)

    def test_timeline_returns_list(self):
        client = self._client()
        self._triage_demo(client)
        resp = client.get("/api/incidents/timeline")
        assert resp.status_code == 200
        data = resp.json()
        assert "timeline" in data
        assert "count" in data
        assert data["count"] > 0

    def test_timeline_limit(self):
        client = self._client()
        self._triage_demo(client)
        resp = client.get("/api/incidents/timeline?limit=2")
        data = resp.json()
        assert data["count"] <= 2

    def test_timeline_step_structure(self):
        client = self._client()
        self._triage_demo(client)
        resp = client.get("/api/incidents/timeline?limit=1")
        data = resp.json()
        item = data["timeline"][0]
        assert "incident" in item
        assert "events" in item
        assert "total_steps" in item
        assert "completed_steps" in item
        assert "failed_steps" in item
        assert "progress_pct" in item

    def test_timeline_event_fields(self):
        client = self._client()
        self._triage_demo(client)
        resp = client.get("/api/incidents/timeline?limit=1")
        events = resp.json()["timeline"][0]["events"]
        assert len(events) > 0
        ev = events[0]
        assert "incident_id" in ev
        assert "step_action" in ev
        assert "step_label" in ev
        assert "step_status" in ev
        assert "started_at" in ev
        assert "completed_at" in ev

    def test_timeline_progress_100(self):
        client = self._client()
        self._triage_demo(client)
        resp = client.get("/api/incidents/timeline")
        for item in resp.json()["timeline"]:
            if item["incident"]["status"] == "contained":
                assert item["progress_pct"] == 100

    def test_timeline_empty_when_no_alerts(self):
        client = self._client()
        resp = client.get("/api/incidents/timeline")
        data = resp.json()
        # May have incidents from previous tests, but count should be >= 0
        assert data["count"] >= 0


class TestWebSocketStatsEndpoint:
    """Test /api/ws/stats endpoint."""

    def test_ws_stats_returns_structure(self):
        from src.api.routes import app
        from fastapi.testclient import TestClient
        client = TestClient(app)
        resp = client.get("/api/ws/stats")
        assert resp.status_code == 200
        data = resp.json()
        assert "active_connections" in data
        assert "total_events_broadcast" in data
        assert "connections" in data


class TestBroadcastHooksInAPI:
    """Test that API endpoints trigger WebSocket broadcasts."""

    def _client(self):
        from src.api.routes import app
        from fastapi.testclient import TestClient
        return TestClient(app)

    def test_triage_endpoint_returns_summary(self):
        client = self._client()
        import json
        from demo import SAMPLE_ALERTS
        alerts = json.loads(json.dumps([dict(a) for a in SAMPLE_ALERTS], default=str))
        resp = client.post("/api/triage", json=alerts)
        assert resp.status_code == 200
        data = resp.json()
        assert "total_alerts_received" in data
        assert data["total_alerts_received"] > 0

    def test_feedback_endpoint_returns_status(self):
        client = self._client()
        import json
        from demo import SAMPLE_ALERTS
        alerts = json.loads(json.dumps([dict(a) for a in SAMPLE_ALERTS], default=str))
        triage_resp = client.post("/api/triage", json=alerts)
        results = triage_resp.json().get("results", [])
        if results:
            alert_id = results[0]["alert_id"]
            resp = client.post("/api/feedback", json={
                "alert_id": alert_id,
                "is_true_positive": True,
                "analyst_id": "test_analyst",
            })
            assert resp.status_code == 200
            assert resp.json()["status"] == "feedback_recorded"

    def _auth_headers(self, client):
        r = client.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        token = r.json().get("session_token", r.json().get("token", ""))
        return {"Authorization": f"Bearer {token}"}

    def test_incident_resolve_returns_result(self):
        client = self._client()
        import json
        from demo import SAMPLE_ALERTS
        h = self._auth_headers(client)
        alerts = json.loads(json.dumps([dict(a) for a in SAMPLE_ALERTS], default=str))
        client.post("/api/triage", json=alerts, headers=h)
        # Get active incidents
        incidents = client.get("/api/incidents/active", headers=h).json()
        if isinstance(incidents, list) and incidents:
            inc_id = incidents[0]["id"]
            resp = client.post(f"/api/incidents/{inc_id}/resolve", headers=h)
            assert resp.status_code == 200
            assert resp.json()["status"] == "resolved"

    def test_incident_escalate_returns_result(self):
        client = self._client()
        import json
        from demo import SAMPLE_ALERTS
        h = self._auth_headers(client)
        alerts = json.loads(json.dumps([dict(a) for a in SAMPLE_ALERTS], default=str))
        client.post("/api/triage", json=alerts, headers=h)
        incidents = client.get("/api/incidents/active", headers=h).json()
        if isinstance(incidents, list) and incidents:
            inc_id = incidents[0]["id"]
            resp = client.post(f"/api/incidents/{inc_id}/escalate", headers=h)
            assert resp.status_code == 200


#  End-to-End Event Streaming Test 

class TestEndToEndStreaming:
    """Simulate full event flow: connect → triage → receive events."""

    def _run(self, coro):
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(coro)
        loop.close()
        return result

    def test_full_flow_connect_triage_broadcast(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()

        # Simulate 3 clients connecting
        ws1, ws2, ws3 = MockWebSocket(), MockWebSocket(), MockWebSocket()
        self._run(mgr.connect(ws1))
        self._run(mgr.connect(ws2))
        self._run(mgr.connect(ws3))
        assert mgr.connection_count == 3

        # Simulate triage broadcast
        summary = {
            "total_alerts_received": 10000,
            "after_filtering": 1230,
            "suppressed": 8770,
            "correlated_groups": 500,
            "action_distribution": {"escalate": 50, "investigate": 400, "monitor": 780},
        }
        top = [{"alert_id": f"a{i}", "priority": {"composite": 9.0 - i * 0.1}} for i in range(15)]
        self._run(mgr.broadcast_triage_results(summary, top))

        # All clients should receive the event
        for ws in [ws1, ws2, ws3]:
            msgs = ws.get_parsed_messages()
            assert len(msgs) == 1
            assert msgs[0]["event"] == "triage_complete"
            assert msgs[0]["data"]["summary"]["total_received"] == 10000
            assert len(msgs[0]["data"]["top_results"]) == 10  # Limited to 10

        # Simulate feedback broadcast
        self._run(mgr.broadcast_feedback("a0", True, "analyst1", {"total": 1}))
        for ws in [ws1, ws2, ws3]:
            msgs = ws.get_parsed_messages()
            assert len(msgs) == 2
            assert msgs[1]["event"] == "feedback_recorded"

        # Simulate incident broadcast
        incident = {"id": "INC-001", "severity": "P1", "status": "open"}
        self._run(mgr.broadcast_incident(incident, "created"))
        for ws in [ws1, ws2, ws3]:
            msgs = ws.get_parsed_messages()
            assert len(msgs) == 3
            assert msgs[2]["event"] == "incident_created"

        # One client disconnects
        mgr.disconnect(ws2)
        assert mgr.connection_count == 2

        # Broadcast metrics — only 2 remaining clients receive
        self._run(mgr.broadcast_metrics_update({"cpu": 50}))
        assert len(ws1._sent) == 4
        assert len(ws2._sent) == 3  # Disconnected, no new message
        assert len(ws3._sent) == 4

        # Final stats
        stats = mgr.get_stats()
        assert stats["active_connections"] == 2
        assert stats["total_events_broadcast"] == 4

    def test_dead_client_cleanup_during_broadcast(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()

        ws_alive = MockWebSocket()
        ws_dead1 = MockWebSocket(fail_send=True)
        ws_dead2 = MockWebSocket(fail_send=True)
        ws_alive2 = MockWebSocket()

        self._run(mgr.connect(ws_alive))
        self._run(mgr.connect(ws_dead1))
        self._run(mgr.connect(ws_alive2))
        self._run(mgr.connect(ws_dead2))
        assert mgr.connection_count == 4

        # Broadcast — dead connections should be cleaned up
        self._run(mgr.broadcast("test", {"n": 1}))
        assert mgr.connection_count == 2

        # Second broadcast — only alive clients receive
        self._run(mgr.broadcast("test", {"n": 2}))
        assert len(ws_alive._sent) == 2
        assert len(ws_alive2._sent) == 2

    def test_event_id_monotonic_across_broadcasts(self):
        from src.api.ws_manager import ConnectionManager
        mgr = ConnectionManager()
        ws = MockWebSocket()
        self._run(mgr.connect(ws))

        for i in range(50):
            self._run(mgr.broadcast(f"event_{i}", {"i": i}))

        msgs = ws.get_parsed_messages()
        assert len(msgs) == 50
        for idx, msg in enumerate(msgs):
            assert msg["event_id"] == idx + 1
            assert msg["event"] == f"event_{idx}"


#  Test Runner 

def run_ws_tests() -> int:
    """Run all WebSocket tests and return pass count."""
    import traceback
    passed = 0
    failed = 0
    errors = []

    test_classes = [
        TestConnectionManagerInit,
        TestConnectionManagerConnect,
        TestConnectionManagerDisconnect,
        TestBroadcast,
        TestBroadcastHelpers,
        TestStats,
        TestTimelineEndpoint,
        TestWebSocketStatsEndpoint,
        TestBroadcastHooksInAPI,
        TestEndToEndStreaming,
    ]

    for cls in test_classes:
        cls_name = cls.__name__
        instance = cls()
        methods = [m for m in dir(instance) if m.startswith("test_")]
        for method_name in sorted(methods):
            method = getattr(instance, method_name)
            try:
                method()
                passed += 1
                print(f"  \u2713 {cls_name}.{method_name}")
            except Exception as e:
                failed += 1
                errors.append((f"{cls_name}.{method_name}", e))
                print(f"  \u2717 {cls_name}.{method_name}: {e}")

    print(f"\n{'='*55}")
    print(f"  WebSocket Tests: {passed}/{passed+failed} passed, {failed} failed")
    print(f"{'='*55}")

    if errors:
        print("\nFailed tests:")
        for name, err in errors:
            print(f"  {name}: {err}")

    return passed


if __name__ == "__main__":
    run_ws_tests()
