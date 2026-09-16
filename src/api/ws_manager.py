"""WebSocket Broadcast Manager — real-time event streaming to connected dashboard clients.

When new alerts are triaged, feedback is submitted, or incidents are created/escalated,
the manager broadcasts structured events to all connected WebSocket clients.

Event types:
  - triage_complete: new batch of alerts triaged
  - alert_update: individual alert feedback or score change
  - incident_created: new incident from playbook engine
  - incident_updated: incident status change (resolved, escalated, closed)
  - feedback_recorded: analyst submitted feedback
  - metrics_update: periodic metrics refresh
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger(__name__)


# Maximum incoming WebSocket message size (64 KB)
MAX_WS_MESSAGE_SIZE = 65_536


class ConnectionManager:
    """Manages active WebSocket connections and broadcasts events.

    Thread-safe: all mutations to _connections go through a lock.
    Broadcast snapshots the connection list before iterating to avoid
    RuntimeError from concurrent modification.

    Heartbeat: periodically pings all clients and cleans up stale
    connections that haven't responded within the timeout window.
    """

    MAX_CONNECTIONS = 100  # Global connection limit
    PING_INTERVAL = 30     # Seconds between pings
    PONG_TIMEOUT = 10      # Seconds to wait for pong before marking stale
    STALE_THRESHOLD = 3    # Missed pongs before disconnect

    def __init__(self):
        self._connections: list = []
        self._connection_meta: dict[int, dict] = {}  # id -> metadata
        self._ws_to_id: dict[int, int] = {}  # id(websocket) -> conn_id
        self._event_counter = 0
        self._conn_counter = 0
        self._lock = threading.Lock()
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._ping_counter = 0

    async def connect(self, websocket) -> int:
        """Accept a new WebSocket connection. Returns connection ID."""
        with self._lock:
            if len(self._connections) >= self.MAX_CONNECTIONS:
                raise RuntimeError("Server connection limit reached")
            await websocket.accept()
            self._conn_counter += 1
            conn_id = self._conn_counter
            self._connections.append(websocket)
            self._ws_to_id[id(websocket)] = conn_id
            self._connection_meta[conn_id] = {
                "connected_at": datetime.now(timezone.utc).isoformat(),
                "events_received": 0,
                "last_pong": time.time(),
                "missed_pongs": 0,
                "ping_count": 0,
                "_ws": websocket,
            }
        # Start heartbeat task if not running
        if self._heartbeat_task is None or self._heartbeat_task.done():
            try:
                loop = asyncio.get_event_loop()
                if loop.is_running():
                    self._heartbeat_task = asyncio.ensure_future(self._heartbeat_loop())
            except RuntimeError as exc:
                logger.error("Unexpected error: %s" % exc)
        return conn_id

    def disconnect(self, websocket):
        """Remove a disconnected client (thread-safe)."""
        with self._lock:
            conn_id = self._ws_to_id.pop(id(websocket), None)
            if websocket in self._connections:
                self._connections.remove(websocket)
            if conn_id is not None:
                meta = self._connection_meta.pop(conn_id, None)
                if meta:
                    logger.debug(f"WebSocket disconnected: conn_id={conn_id}, missed_pongs={meta.get('missed_pongs', 0)}")

    async def broadcast(self, event_type: str, data: dict):
        """Broadcast a structured event to all connected clients.

        Snapshots the connection list under lock, then iterates the
        snapshot so a disconnect during broadcast never mutates the
        list being iterated.
        """
        with self._lock:
            if not self._connections:
                return
            snapshot = list(self._connections)
            self._event_counter += 1
            event_id = self._event_counter

        message = {
            "event": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_id": event_id,
            "data": data,
        }

        try:
            payload = json.dumps(message, default=str)
        except (TypeError, ValueError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return  # Don't broadcast unserializable data

        dead = []
        for ws in snapshot:
            try:
                await ws.send_text(payload)
                # Increment events_received for this connection
                conn_id = self._ws_to_id.get(id(ws))
                if conn_id is not None:
                    meta = self._connection_meta.get(conn_id)
                    if meta:
                        meta["events_received"] = meta.get("events_received", 0) + 1
            except Exception as exc:
                logger.error(f"Error in ws_manager: {exc}")
                dead.append(ws)

        # Remove dead connections outside the iteration
        for ws in dead:
            self.disconnect(ws)

    async def send_personal(self, websocket, event_type: str, data: dict):
        """Send a message to a single client."""
        message = {
            "event": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        try:
            await websocket.send_text(json.dumps(message, default=str))
        except Exception as exc:
            logger.error(f"Error in ws_manager: {exc}")
            self.disconnect(websocket)

    async def broadcast_triage_results(self, summary: dict, top_results: list):
        """Broadcast triage completion with summary and top results."""
        await self.broadcast("triage_complete", {
            "summary": {
                "total_received": summary.get("total_alerts_received", 0),
                "after_filtering": summary.get("after_filtering", 0),
                "suppressed": summary.get("suppressed", 0),
                "correlated_groups": summary.get("correlated_groups", 0),
                "action_distribution": summary.get("action_distribution", {}),
            },
            "top_results": top_results[:10],  # Send top 10 for live display
        })

    async def broadcast_feedback(self, alert_id: str, is_true_positive: bool, analyst_id: str, metrics: dict):
        """Broadcast analyst feedback event."""
        await self.broadcast("feedback_recorded", {
            "alert_id": alert_id,
            "is_true_positive": is_true_positive,
            "analyst_id": analyst_id,
            "metrics": metrics,
        })

    async def broadcast_incident(self, incident: dict, action: str = "created"):
        """Broadcast incident lifecycle event."""
        event_type = f"incident_{action}"
        await self.broadcast(event_type, {
            "incident": incident,
            "action": action,
        })

    async def broadcast_metrics_update(self, metrics: dict):
        """Broadcast periodic metrics refresh."""
        await self.broadcast("metrics_update", metrics)

    async def handle_pong(self, websocket):
        """Handle a pong response from a client, resetting missed pongs."""
        with self._lock:
            conn_id = self._ws_to_id.get(id(websocket))
            if conn_id and conn_id in self._connection_meta:
                self._connection_meta[conn_id]["last_pong"] = time.time()
                self._connection_meta[conn_id]["missed_pongs"] = 0

    async def _heartbeat_loop(self):
        """Periodically ping all clients and clean up stale connections."""
        while True:
            try:
                await asyncio.sleep(self.PING_INTERVAL)
                await self._ping_all()
            except asyncio.CancelledError as exc:
                break
            except Exception as e:
                logger.error(f"Heartbeat loop error: {e}")
                await asyncio.sleep(5)

    async def _ping_all(self):
        """Ping all connected clients and disconnect stale ones."""
        with self._lock:
            snapshot = list(self._connections)
            self._ping_counter += 1
            ping_id = self._ping_counter

        now = time.time()
        stale = []

        for ws in snapshot:
            conn_id = self._ws_to_id.get(id(ws))
            if conn_id is None:
                stale.append(ws)
                continue

            meta = self._connection_meta.get(conn_id)
            if meta is None:
                stale.append(ws)
                continue

            # Check if client has been silent too long
            time_since_pong = now - meta.get("last_pong", now)
            missed = meta.get("missed_pongs", 0)

            if time_since_pong > (self.PING_INTERVAL + self.PONG_TIMEOUT):
                meta["missed_pongs"] = missed + 1
                if meta["missed_pongs"] >= self.STALE_THRESHOLD:
                    logger.info(f"Stale connection: conn_id={conn_id}, missed={missed+1}, silent={time_since_pong:.0f}s")
                    stale.append(ws)
                    continue

            # Send ping
            try:
                ping_msg = json.dumps({
                    "event": "ping",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "ping_id": ping_id,
                })
                await ws.send_text(ping_msg)
                meta["ping_count"] = meta.get("ping_count", 0) + 1
            except Exception as exc:
                logger.debug(f"WebSocket ping failed (marking stale): {exc}")
                stale.append(ws)

        # Clean up stale connections
        for ws in stale:
            self.disconnect(ws)

        if stale:
            logger.info(f"Heartbeat cleanup: removed {len(stale)} stale connections")

    @property
    def connection_count(self) -> int:
        return len(self._connections)

    @property
    def total_events_broadcast(self) -> int:
        return self._event_counter

    def get_stats(self) -> dict:
        return {
            "active_connections": self.connection_count,
            "total_events_broadcast": self._event_counter,
            "heartbeat_active": self._heartbeat_task is not None and not (self._heartbeat_task.done() if self._heartbeat_task else True),
            "ping_interval_seconds": self.PING_INTERVAL,
            "pong_timeout_seconds": self.PONG_TIMEOUT,
            "stale_threshold": self.STALE_THRESHOLD,
            "total_pings_sent": self._ping_counter,
            "connections": [
                {
                    "connected_at": meta.get("connected_at"),
                    "events_received": meta.get("events_received", 0),
                    "last_pong_age_seconds": round(now - meta.get("last_pong", now), 1) if (now := time.time()) else 0,
                    "missed_pongs": meta.get("missed_pongs", 0),
                    "pings_sent": meta.get("ping_count", 0),
                }
                for meta in self._connection_meta.values()
            ],
        }


# Singleton instance
ws_manager = ConnectionManager()
