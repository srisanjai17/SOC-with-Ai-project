"""
Inline Network Sensor — TAP/SPAN deployment mode.

Unlike promiscuous capture, this sensor sits in the traffic path and can:
  - Forward packets at line rate while classifying them
  - Drop malicious packets in real-time (IPS mode)
  - Mirror traffic to an IDS analysis port
  - Bridge two network segments with inspection
"""
from __future__ import annotations

import hashlib
import time
import threading
import queue
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

logger = logging.getLogger(__name__)


class SensorMode(str, Enum):
    TAP = "tap"              # Passive: copy traffic, never modify
    INLINE = "inline"        # Active: drop/block in-line
    BRIDGE = "bridge"        # Bridge two segments with inspection
    SPAN = "span"            # SPAN port mirroring
    DRY_RUN = "dry_run"      # Would block, but let through (testing)


class PacketAction(str, Enum):
    PASS = "pass"            # Forward packet unchanged
    DROP = "drop"            # Drop packet silently
    REDIRECT = "redirect"    # Redirect to analysis port
    QUARANTINE = "quarantine"  # Forward to quarantine VLAN
    MIRROR = "mirror"        # Mirror to secondary port
    LOG_ONLY = "log_only"    # Record but don't modify


@dataclass
class SensorConfig:
    """Configuration for the inline sensor."""
    mode: SensorMode = SensorMode.TAP
    interface_in: str = "eth0"
    interface_out: str = "eth1"
    mirror_port: str = "eth2"
    quarantine_vlan: int = 999
    max_bandwidth_mbps: int = 1000
    drop_threshold_score: float = 0.85   # Auto-drop above this score
    quarantine_threshold: float = 0.60    # Quarantine above this score
    alert_threshold: float = 0.30         # Alert above this score
    bpf_filter: str = ""                  # Berkeley Packet Filter
    enable_jumbo_frames: bool = False
    promiscuous: bool = True
    buffer_size: int = 10000
    flush_interval_sec: float = 5.0

    def to_dict(self) -> dict:
        return {
            "mode": self.mode.value,
            "interface_in": self.interface_in,
            "interface_out": self.interface_out,
            "mirror_port": self.mirror_port,
            "quarantine_vlan": self.quarantine_vlan,
            "max_bandwidth_mbps": self.max_bandwidth_mbps,
            "drop_threshold": self.drop_threshold_score,
            "quarantine_threshold": self.quarantine_threshold,
            "alert_threshold": self.alert_threshold,
            "bpf_filter": self.bpf_filter,
        }


@dataclass
class SensorPacket:
    """A packet processed by the inline sensor."""
    packet_id: int
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    action: PacketAction
    threat_score: float
    threat_category: str
    classification_reasons: list[str] = field(default_factory=list)
    response_time_us: float = 0.0
    raw_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "packet_id": self.packet_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "action": self.action.value,
            "threat_score": round(self.threat_score, 3),
            "threat_category": self.threat_category,
            "classification_reasons": self.classification_reasons[:5],
            "response_time_us": round(self.response_time_us, 1),
            "raw_hash": self.raw_hash[:16] if self.raw_hash else "",
        }


class InlineSensor:
    """
    Production inline network sensor.

    Sits in the traffic path and classifies every packet in real-time.
    In TAP mode, it copies and forwards without modification.
    In INLINE mode, it can drop malicious packets at wire speed.
    """

    def __init__(self, config: Optional[SensorConfig] = None):
        self.config = config or SensorConfig()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._packet_counter = 0
        self._lock = threading.Lock()

        # Ring buffer of recent packets
        self._packets: list[SensorPacket] = []
        self._max_buffer = self.config.buffer_size

        # Stats
        self._stats = {
            "mode": self.config.mode.value,
            "status": "stopped",
            "packets_processed": 0,
            "packets_passed": 0,
            "packets_dropped": 0,
            "packets_quarantined": 0,
            "packets_alerted": 0,
            "threats_detected": 0,
            "avg_response_time_us": 0.0,
            "max_response_time_us": 0.0,
            "bandwidth_mbps": 0.0,
            "start_time": 0.0,
            "uptime_seconds": 0.0,
            "classification_rate": 0.0,
            "total_bytes_forwarded": 0,
            "total_bytes_dropped": 0,
        }

        # Classification callback (injected by the pipeline)
        self._classifier: Optional[Callable] = None
        # Event callback for real-time notifications
        self._on_event: Optional[Callable] = None

        # Alert queue for high-severity packets
        self._alert_queue: queue.Queue = queue.Queue(maxsize=1000)

    def set_classifier(self, fn: Callable):
        """Set the AI classification function."""
        self._classifier = fn

    def set_event_callback(self, fn: Callable):
        """Set callback for real-time threat events."""
        self._on_event = fn

    def start(self) -> dict:
        """Start the inline sensor."""
        if self._running:
            return {"status": "already_running"}

        self._running = True
        self._stats["status"] = "running"
        self._stats["start_time"] = time.time()

        self._thread = threading.Thread(
            target=self._sensor_loop, daemon=True, name="inline-sensor"
        )
        self._thread.start()

        return {
            "status": "started",
            "mode": self.config.mode.value,
            "interface_in": self.config.interface_in,
            "interface_out": self.config.interface_out,
        }

    def stop(self) -> dict:
        """Stop the inline sensor."""
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)

        self._stats["status"] = "stopped"
        self._stats["uptime_seconds"] = round(time.time() - self._stats["start_time"], 1)
        return {
            "status": "stopped",
            "packets_processed": self._stats["packets_processed"],
            "threats_detected": self._stats["threats_detected"],
        }

    def process_packet(self, packet_data: dict) -> dict:
        """
        Process a single packet through the inline sensor.

        This is the core hot path — must be as fast as possible.
        Target: <100 microseconds per packet classification.
        """
        start = time.monotonic()
        self._packet_counter += 1

        src_ip = packet_data.get("src_ip", "")
        dst_ip = packet_data.get("dst_ip", "")
        src_port = packet_data.get("src_port", 0)
        dst_port = packet_data.get("dst_port", 0)
        protocol = packet_data.get("protocol", "TCP")
        length = packet_data.get("length", packet_data.get("bytes", 64))
        payload = packet_data.get("payload", b"")

        # Create a hash for dedup and forensics
        raw_str = f"{src_ip}:{dst_ip}:{src_port}:{dst_port}:{protocol}"
        raw_hash = hashlib.sha256(raw_str.encode()).hexdigest()

        # Classify through AI pipeline
        threat_score = 0.0
        threat_category = "normal"
        reasons = []

        if self._classifier:
            try:
                result = self._classifier(
                    src_ip=src_ip, dst_ip=dst_ip,
                    src_port=src_port, dst_port=dst_port,
                    protocol=protocol, length=length,
                    payload=payload,
                )
                if result is not None:
                    threat_score = getattr(result, "threat_score", 0.0)
                    threat_category = getattr(result, "threat_category", "normal")
                    reasons = getattr(result, "classification_reasons", [])
            except Exception as e:
                logger.warning(f"Classification error: {e}")

        # Determine action based on score and mode
        action = self._decide_action(threat_score, threat_category)

        elapsed = (time.monotonic() - start) * 1_000_000  # microseconds

        # Store packet
        sp = SensorPacket(
            packet_id=self._packet_counter,
            timestamp=time.time(),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            length=length,
            action=action,
            threat_score=threat_score,
            threat_category=threat_category,
            classification_reasons=reasons,
            response_time_us=elapsed,
            raw_hash=raw_hash,
        )

        with self._lock:
            if len(self._packets) >= self._max_buffer:
                self._packets.pop(0)
            self._packets.append(sp)

            # Update stats
            self._stats["packets_processed"] += 1
            self._stats["total_bytes_forwarded"] += length
            if action == PacketAction.PASS or action == PacketAction.MIRROR or action == PacketAction.LOG_ONLY:
                self._stats["packets_passed"] += 1
            elif action == PacketAction.DROP:
                self._stats["packets_dropped"] += 1
                self._stats["total_bytes_dropped"] += length
            elif action == PacketAction.QUARANTINE:
                self._stats["packets_quarantined"] += 1

            if threat_category != "normal":
                self._stats["threats_detected"] += 1
                self._stats["packets_alerted"] += 1

            # Rolling average response time
            n = self._stats["packets_processed"]
            old_avg = self._stats["avg_response_time_us"]
            self._stats["avg_response_time_us"] = round(old_avg + (elapsed - old_avg) / n, 2)
            self._stats["max_response_time_us"] = max(self._stats["max_response_time_us"], elapsed)

            # Classification rate
            uptime = max(time.time() - self._stats["start_time"], 0.001)
            self._stats["classification_rate"] = round(n / uptime, 1)
            self._stats["bandwidth_mbps"] = round(
                self._stats["total_bytes_forwarded"] * 8 / (uptime * 1_000_000), 2
            )

        # Fire event callback
        if self._on_event and threat_category != "normal":
            try:
                self._on_event(sp.to_dict())
            except Exception as exc:
                logger.error(f"Error in inline_sensor: {exc}")
                pass

        # Enqueue for alert processing
        if threat_score >= self.config.alert_threshold and threat_category != "normal":
            try:
                self._alert_queue.put_nowait(sp.to_dict())
            except queue.Full as exc:
                logger.debug("Alert queue full, dropping event: %s" % exc)

        return {
            "packet_id": sp.packet_id,
            "action": action.value,
            "threat_score": round(threat_score, 3),
            "threat_category": threat_category,
            "response_time_us": round(elapsed, 1),
        }

    def _decide_action(self, score: float, category: str) -> PacketAction:
        """Decide what to do with the packet based on its threat score."""
        if self.config.mode == SensorMode.DRY_RUN:
            # In dry run, nothing is dropped — we just log
            if score >= self.config.drop_threshold_score:
                return PacketAction.LOG_ONLY
            elif score >= self.config.quarantine_threshold:
                return PacketAction.LOG_ONLY
            elif score >= self.config.alert_threshold:
                return PacketAction.LOG_ONLY
            return PacketAction.PASS

        if self.config.mode == SensorMode.TAP or self.config.mode == SensorMode.SPAN:
            # Passive modes: never drop, just classify and mirror
            if score >= self.config.quarantine_threshold:
                return PacketAction.MIRROR
            return PacketAction.PASS

        if self.config.mode == SensorMode.BRIDGE:
            # Bridge mode: forward but quarantine threats
            if score >= self.config.drop_threshold_score:
                return PacketAction.DROP
            elif score >= self.config.quarantine_threshold:
                return PacketAction.QUARANTINE
            return PacketAction.PASS

        if self.config.mode == SensorMode.INLINE:
            # Full inline: drop malicious, quarantine suspicious
            if score >= self.config.drop_threshold_score:
                return PacketAction.DROP
            elif score >= self.config.quarantine_threshold:
                return PacketAction.QUARANTINE
            elif score >= self.config.alert_threshold:
                return PacketAction.MIRROR
            return PacketAction.PASS

        return PacketAction.PASS

    def get_recent_packets(self, limit: int = 50, threats_only: bool = False) -> list[dict]:
        """Get recent packets from the buffer."""
        with self._lock:
            packets = list(self._packets)

        if threats_only:
            packets = [p for p in packets if p.threat_category != "normal"]

        return [p.to_dict() for p in packets[-limit:]]

    def get_stats(self) -> dict:
        """Get current sensor statistics."""
        with self._lock:
            stats = dict(self._stats)
        if self._running:
            stats["uptime_seconds"] = round(time.time() - self._stats["start_time"], 1)
        stats["alert_queue_size"] = self._alert_queue.qsize()
        stats["buffer_used"] = len(self._packets)
        return stats

    def get_config(self) -> dict:
        """Get current sensor configuration."""
        return self.config.to_dict()

    def update_config(self, **kwargs) -> dict:
        """Update sensor configuration (only when stopped)."""
        if self._running:
            return {"error": "Cannot update config while sensor is running"}

        for key, value in kwargs.items():
            if hasattr(self.config, key):
                setattr(self.config, key, value)

        return {"status": "updated", "config": self.config.to_dict()}

    def _sensor_loop(self):
        """Background loop for periodic tasks (flush, stats)."""
        while self._running:
            try:
                time.sleep(self.config.flush_interval_sec)
                if not self._running:
                    break
                # Periodic stats update
                if self._stats["start_time"] > 0:
                    uptime = time.time() - self._stats["start_time"]
                    self._stats["uptime_seconds"] = round(uptime, 1)
            except Exception as e:
                logger.error(f"Sensor loop error: {e}")
