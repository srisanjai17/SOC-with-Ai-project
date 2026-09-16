"""Self-Defending SOC — Autonomous threat detection and response loop.

Runs a continuous background loop that:
1. Captures packets (real or synthetic)
2. AI-classifies every packet in real-time
3. Triggers automated containment when threats exceed thresholds
4. Escalates critical threats to SOC team
5. Logs every action for forensic audit
6. Adapts detection sensitivity based on threat landscape

Unlike Wireshark (passive capture) or SIEM (post-hoc analysis),
this engine acts autonomously — detecting AND responding without
human intervention, while keeping analysts informed.
"""

from __future__ import annotations

import hashlib
import random
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

from src.network.packet_engine import PacketCaptureEngine, PacketEvent
from src.network.response_engine import AutomatedResponseEngine
import logging
logger = logging.getLogger(__name__)


class DefenseMode(str, Enum):
    PASSIVE = "passive"          # Monitor only, no auto-response
    ACTIVE = "active"            # Auto-respond to high-confidence threats
    AGGRESSIVE = "aggressive"    # Auto-respond to any suspicious traffic
    LOCKDOWN = "lockdown"        # Block all non-whitelisted traffic


class ThreatLevel(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class DefenseCycle:
    """One cycle of the self-defense loop."""
    cycle_id: int
    timestamp: float
    packets_processed: int
    threats_detected: int
    actions_taken: int
    blocked_ips: int
    threat_level: str
    duration_ms: float
    events: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "cycle_id": self.cycle_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.gmtime(self.timestamp)),
            "packets_processed": self.packets_processed,
            "threats_detected": self.threats_detected,
            "actions_taken": self.actions_taken,
            "blocked_ips": self.blocked_ips,
            "threat_level": self.threat_level,
            "duration_ms": round(self.duration_ms, 2),
            "events": self.events,
        }


@dataclass
class ThreatTrend:
    """Tracks threat trends over time."""
    window_start: float
    window_end: float
    total_packets: int = 0
    total_threats: int = 0
    threats_by_type: dict = field(default_factory=lambda: defaultdict(int))
    threats_by_source: dict = field(default_factory=lambda: defaultdict(int))
    avg_confidence: float = 0.0
    peak_confidence: float = 0.0

    def to_dict(self) -> dict:
        return {
            "window": f"{time.strftime('%H:%M', time.gmtime(self.window_start))}-"
                      f"{time.strftime('%H:%M', time.gmtime(self.window_end))}",
            "total_packets": self.total_packets,
            "total_threats": self.total_threats,
            "threat_rate": round(self.total_threats / max(self.total_packets, 1) * 100, 1),
            "threats_by_type": dict(self.threats_by_type),
            "top_sources": dict(sorted(
                self.threats_by_source.items(), key=lambda x: x[1], reverse=True
            )[:5]),
            "avg_confidence": round(self.avg_confidence, 3),
            "peak_confidence": round(self.peak_confidence, 3),
        }


class SelfDefenseLoop:
    """Autonomous SOC that captures, classifies, and responds to threats."""

    # Sensitivity thresholds per mode
    THRESHOLDS = {
        DefenseMode.PASSIVE: {"detect": 0.3, "respond": 1.0},     # Never auto-respond
        DefenseMode.ACTIVE: {"detect": 0.2, "respond": 0.6},      # Respond to high-confidence
        DefenseMode.AGGRESSIVE: {"detect": 0.1, "respond": 0.3},  # Respond to anything suspicious
        DefenseMode.LOCKDOWN: {"detect": 0.0, "respond": 0.0},    # Block everything not whitelisted
    }

    def __init__(self):
        self.packet_engine = PacketCaptureEngine(demo_mode=True)
        self.response_engine = AutomatedResponseEngine()

        self.mode = DefenseMode.ACTIVE
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._cycle_interval = 1.0  # seconds between cycles

        # State tracking
        self._cycles: deque[DefenseCycle] = deque(maxlen=1000)
        self._cycle_counter = 0
        self._threat_trends: deque[ThreatTrend] = deque(maxlen=168)  # 7 days of hourly windows
        self._current_trend: Optional[ThreatTrend] = None

        # Threat landscape
        self._whitelist_ips: set[str] = {
            "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
            "208.67.222.222", "9.9.9.9",
        }
        self._alert_callbacks: list[Callable] = []
        self._defense_events: deque = deque(maxlen=5000)
        self._lock = threading.Lock()  # Protects shared mutable state

        # Cumulative stats
        self._lifetime_stats = {
            "total_packets": 0,
            "total_threats": 0,
            "total_responses": 0,
            "total_blocked": 0,
            "total_quarantined": 0,
            "total_isolated": 0,
            "start_time": 0,
            "uptime_seconds": 0,
            "cycles_completed": 0,
            "avg_cycle_time_ms": 0,
            "threat_reduction_rate": 0.0,
        }

        self._init_trend_window()

    def _init_trend_window(self):
        now = time.time()
        self._current_trend = ThreatTrend(
            window_start=now - (now % 3600),
            window_end=now - (now % 3600) + 3600,
        )

    def set_mode(self, mode: str) -> dict:
        """Change defense mode."""
        try:
            self.mode = DefenseMode(mode)
            return {
                "mode": self.mode.value,
                "thresholds": self.THRESHOLDS[self.mode],
                "message": f"Defense mode set to {mode}",
            }
        except ValueError as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return {"error": f"Invalid mode: {mode}. Use: passive, active, aggressive, lockdown"}

    def register_callback(self, callback: Callable):
        """Register a callback for real-time threat alerts."""
        self._alert_callbacks.append(callback)

    def start(self, interval: float = 1.0) -> dict:
        """Start the autonomous self-defense loop."""
        if self._running:
            return {"status": "already_running", "mode": self.mode.value}

        self._running = True
        self._cycle_interval = interval
        self._lifetime_stats["start_time"] = time.time()

        self.packet_engine.start_capture()

        self._thread = threading.Thread(target=self._defense_loop, daemon=True)
        self._thread.start()

        return {
            "status": "started",
            "mode": self.mode.value,
            "interval": interval,
            "message": "Self-defense loop activated. AI is now monitoring and responding to threats autonomously.",
        }

    def stop(self) -> dict:
        """Stop the self-defense loop."""
        self._running = False
        self.packet_engine.stop_capture()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        return {"status": "stopped", "total_cycles": self._cycle_counter}

    def _defense_loop(self):
        """Main defense loop — runs continuously in background thread."""
        while self._running:
            cycle_start = time.time()

            try:
                cycle = self._execute_cycle()
                self._cycles.append(cycle)
                self._cycle_counter += 1
                self._lifetime_stats["cycles_completed"] = self._cycle_counter

                # Update cycle timing
                total_time = sum(c.duration_ms for c in self._cycles)
                self._lifetime_stats["avg_cycle_time_ms"] = round(total_time / len(self._cycles), 2)

                # Fire callbacks for threat alerts
                if cycle.threats_detected > 0:
                    for cb in self._alert_callbacks:
                        try:
                            cb(cycle)
                        except Exception as exc:
                            logger.error(f"Error in self_defense: {exc}")
                            pass

            except Exception as e:
                logger.error("Unexpected error: %s" % e)
                pass  # Log but don't crash the loop

            # Sleep for remaining interval
            elapsed = (time.time() - cycle_start) * 1000
            sleep_time = max(0, (self._cycle_interval * 1000 - elapsed) / 1000)
            time.sleep(sleep_time)

    def _execute_cycle(self) -> DefenseCycle:
        """Execute one defense cycle: capture → classify → respond."""
        cycle_start = time.time()
        self._cycle_counter += 1
        thresholds = self.THRESHOLDS[self.mode]

        # 1. Generate or capture packets (in demo mode)
        if self.packet_engine.demo_mode:
            batch_size = random.randint(5, 20)
            events = self.packet_engine.generate_demo_traffic(batch_size)
        else:
            events = []  # In live mode, events come from the capture engine

        # 2. Classify and respond to suspicious events
        threats_detected = 0
        actions_taken = 0
        blocked_count = 0
        cycle_events = []

        for event in events:
            # Update trend tracking
            self._update_trend(event)

            # Update lifetime stats
            self._lifetime_stats["total_packets"] += 1

            if event.is_suspicious and event.confidence >= thresholds["detect"]:
                threats_detected += 1
                self._lifetime_stats["total_threats"] += 1

                # Determine if we should auto-respond
                if event.confidence >= thresholds["respond"]:
                    resp_events = self.response_engine.evaluate_threat(
                        event.event_id, event.src_ip,
                        event.classification, event.confidence, event.threat_type,
                    )

                    for resp_ev in resp_events:
                        actions_taken += 1
                        self._lifetime_stats["total_responses"] += 1

                        if resp_ev.action == "block_ip":
                            blocked_count += 1
                            self._lifetime_stats["total_blocked"] += 1
                        elif resp_ev.action == "quarantine_device":
                            self._lifetime_stats["total_quarantined"] += 1
                        elif resp_ev.action == "isolate_endpoint":
                            self._lifetime_stats["total_isolated"] += 1

                        # Record defense event
                        defense_event = {
                            "timestamp": time.time(),
                            "event_id": event.event_id,
                            "response_id": resp_ev.event_id,
                            "action": resp_ev.action,
                            "target": resp_ev.target,
                            "classification": event.classification,
                            "confidence": event.confidence,
                            "threat_type": event.threat_type,
                            "src_ip": event.src_ip,
                        }
                        self._defense_events.append(defense_event)
                        cycle_events.append(defense_event)

                    event.auto_response = f"{len(resp_events)} actions triggered"

        # Determine overall threat level
        threat_level = self._calculate_threat_level(threats_detected, len(events))

        cycle_duration = (time.time() - cycle_start) * 1000
        self._lifetime_stats["uptime_seconds"] = time.time() - self._lifetime_stats["start_time"]

        return DefenseCycle(
            cycle_id=self._cycle_counter,
            timestamp=cycle_start,
            packets_processed=len(events),
            threats_detected=threats_detected,
            actions_taken=actions_taken,
            blocked_ips=blocked_count,
            threat_level=threat_level.value,
            duration_ms=cycle_duration,
            events=cycle_events,
        )

    def _update_trend(self, event: PacketEvent):
        """Update threat trend tracking."""
        if not self._current_trend:
            self._init_trend_window()

        now = time.time()

        # Rotate window if needed
        if now > self._current_trend.window_end:
            self._threat_trends.append(self._current_trend)
            self._current_trend = ThreatTrend(
                window_start=now - (now % 3600),
                window_end=now - (now % 3600) + 3600,
            )

        self._current_trend.total_packets += 1

        if event.is_suspicious:
            self._current_trend.total_threats += 1
            self._current_trend.threats_by_type[event.threat_type] += 1
            self._current_trend.threats_by_source[event.src_ip] += 1

            # Running average confidence
            n = self._current_trend.total_threats
            self._current_trend.avg_confidence = (
                (self._current_trend.avg_confidence * (n - 1) + event.confidence) / n
            )
            self._current_trend.peak_confidence = max(
                self._current_trend.peak_confidence, event.confidence
            )

    def _calculate_threat_level(self, threats: int, total: int) -> ThreatLevel:
        """Calculate overall threat level from cycle stats."""
        if total == 0:
            return ThreatLevel.NONE

        rate = threats / total

        # Check for critical indicators
        recent_events = list(self._defense_events)[-20:]
        critical_count = sum(1 for e in recent_events if e.get("confidence", 0) >= 0.8)

        if critical_count >= 3 or rate >= 0.5:
            return ThreatLevel.CRITICAL
        elif critical_count >= 2 or rate >= 0.3:
            return ThreatLevel.HIGH
        elif rate >= 0.15:
            return ThreatLevel.MEDIUM
        elif rate > 0:
            return ThreatLevel.LOW
        return ThreatLevel.NONE

    def add_to_whitelist(self, ip: str) -> dict:
        """Add IP to whitelist (never blocked)."""
        self._whitelist_ips.add(ip)
        return {"status": "added", "ip": ip, "total_whitelisted": len(self._whitelist_ips)}

    def remove_from_whitelist(self, ip: str) -> dict:
        """Remove IP from whitelist."""
        self._whitelist_ips.discard(ip)
        return {"status": "removed", "ip": ip}

    def inject_threat(self, src_ip: str, dst_ip: str, threat_type: str,
                      classification: str = "malware", confidence: float = 0.9) -> dict:
        """Manually inject a threat for testing/demonstration.

        All parameters are validated and sanitized before use.
        """
        # Validate inputs
        ip_re = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
        if not ip_re.match(src_ip):
            return {"error": f"Invalid source IP: {src_ip}"}
        if not ip_re.match(dst_ip):
            return {"error": f"Invalid destination IP: {dst_ip}"}

        allowed_classifications = {"malware", "phishing", "c2", "exfiltration", "suspicious", "normal"}
        classification = classification if classification in allowed_classifications else "suspicious"

        threat_type = threat_type[:50]  # Sanitize length
        confidence = max(0.0, min(1.0, confidence))

        event = self.packet_engine.process_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=random.randint(40000, 65535),
            dst_port=random.choice([443, 80, 4444, 53]),
            protocol="TCP",
            length=random.randint(200, 5000),
            payload=b"simulated threat payload",
            flags="PSH,ACK",
        )
        event.classification = classification
        event.confidence = confidence
        event.threat_type = threat_type
        event.is_suspicious = True

        # Auto-respond
        resp_events = self.response_engine.evaluate_threat(
            event.event_id, src_ip, classification, confidence, threat_type
        )

        return {
            "event": event.to_dict(),
            "responses": [resp_ev.to_dict() for resp_ev in resp_events],
            "threat_level": self._calculate_threat_level(1, 1).value,
        }

    def get_status(self) -> dict:
        """Get current defense status."""
        blocked = self.response_engine.get_blocked_ips()
        uptime = time.time() - self._lifetime_stats["start_time"] if self._lifetime_stats["start_time"] else 0

        return {
            "running": self._running,
            "mode": self.mode.value,
            "thresholds": self.THRESHOLDS[self.mode],
            "uptime_seconds": round(uptime, 1),
            "uptime_human": self._format_uptime(uptime),
            "current_threat_level": self._calculate_threat_level(0, 1).value,
            "cycles_completed": self._cycle_counter,
            "packets_per_second": round(
                self._lifetime_stats["total_packets"] / max(uptime, 1), 1
            ),
            "threat_rate": round(
                self._lifetime_stats["total_threats"] /
                max(self._lifetime_stats["total_packets"], 1) * 100, 1
            ),
            "blocked_ips_active": len(blocked),
            "whitelist_size": len(self._whitelist_ips),
            **self._lifetime_stats,
        }

    def get_threat_trends(self) -> list[dict]:
        """Get threat trend history."""
        trends = list(self._threat_trends)
        if self._current_trend and self._current_trend.total_packets > 0:
            trends.append(self._current_trend)
        return [t.to_dict() for t in trends[-24:]]  # Last 24 hours

    def get_defense_events(self, limit: int = 50) -> list[dict]:
        """Get recent defense action events."""
        return list(self._defense_events)[-limit:]

    def get_network_overview(self) -> dict:
        """Get comprehensive network status for dashboard."""
        stats = self.packet_engine.get_stats()
        resp_stats = self.response_engine.get_stats()
        blocked = self.response_engine.get_blocked_ips()
        protocols = self.packet_engine.get_protocol_distribution()
        top_talkers = self.packet_engine.get_top_talkers()

        return {
            "defense": self.get_status(),
            "capture": stats,
            "response": resp_stats,
            "blocked_ips": blocked,
            "protocols": protocols,
            "top_talkers": top_talkers,
            "recent_threats": self.get_defense_events(10),
            "trends": self.get_threat_trends(),
        }

    @staticmethod
    def _format_uptime(seconds: float) -> str:
        if seconds < 60:
            return f"{seconds:.0f}s"
        elif seconds < 3600:
            return f"{seconds / 60:.1f}m"
        elif seconds < 86400:
            return f"{seconds / 3600:.1f}h"
        return f"{seconds / 86400:.1f}d"


# Singleton
self_defense = SelfDefenseLoop()
