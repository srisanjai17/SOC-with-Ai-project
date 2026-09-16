"""Live Log File Watcher — monitors Suricata/Zeek log files in real-time.

Watches log files (Suricata eve.json, Zeek conn.log, etc.) and ingests
new entries as they appear, feeding them through the AI pipeline for
instant threat detection.

This bridges the gap between existing IDS/NSM infrastructure and the
AI detection layer — no need to replace Suricata or Zeek, just watch
their output files and classify every event in real-time.

Supported watch targets:
  - Suricata: eve.json (JSON per line)
  - Zeek: conn.log, dns.log, http.log, ssl.log, notice.log (TSV)
  - Generic: any structured log file (CSV, JSON, syslog)
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
import logging

logger = logging.getLogger(__name__)


class WatchTarget(str, Enum):
    SURICATA = "suricata"
    ZEEK_CONN = "zeek_conn"
    ZEEK_DNS = "zeek_dns"
    ZEEK_HTTP = "zeek_http"
    ZEEK_SSL = "zeek_ssl"
    ZEEK_NOTICE = "zeek_notice"
    GENERIC_JSON = "generic_json"
    GENERIC_CSV = "generic_csv"


@dataclass
class WatchedEvent:
    """A single event ingested from a watched log file."""
    event_id: str
    timestamp: float
    source_file: str
    source_format: str
    line_number: int
    raw_line: str
    # Parsed fields
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: str = ""
    length: int = 0
    event_type: str = ""
    signature: str = ""
    severity: int = 0
    category: str = ""
    # AI classification
    threat_category: str = ""
    threat_score: float = 0.0
    confidence: float = 0.0
    is_threat: bool = False
    classification_reasons: list = field(default_factory=list)
    response_actions: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "time_human": time.strftime("%H:%M:%S", time.gmtime(self.timestamp)),
            "source_file": os.path.basename(self.source_file),
            "source_format": self.source_format,
            "line_number": self.line_number,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "length": self.length,
            "event_type": self.event_type,
            "signature": self.signature[:100],
            "severity": self.severity,
            "category": self.category,
            "threat_category": self.threat_category,
            "threat_score": round(self.threat_score, 3),
            "confidence": round(self.confidence, 3),
            "is_threat": self.is_threat,
            "classification_reasons": self.classification_reasons,
            "response_actions": self.response_actions,
        }


class LogFileWatcher:
    """Watches log files and ingests new entries in real-time.

    Uses file polling (compatible with all OS) to detect new lines,
    parses them based on format, and feeds through the AI pipeline.
    """

    MAX_EVENTS = 50_000
    POLL_INTERVAL = 0.5  # seconds

    def __init__(self):
        self._watchers: dict[str, dict] = {}  # path -> watcher state
        self._events: deque[WatchedEvent] = deque(maxlen=self.MAX_EVENTS)
        self._threats: deque[WatchedEvent] = deque(maxlen=self.MAX_EVENTS)
        self._counter = 0
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._threads: dict[str, threading.Thread] = {}
        self._stats = {
            "total_ingested": 0,
            "total_threats": 0,
            "events_per_second": 0.0,
            "active_watchers": 0,
            "by_format": {},
            "by_source": {},
        }
        self._on_event_callback = None
        self._on_threat_callback = None

    def add_suricata_watch(self, eve_json_path: str) -> dict:
        """Watch a Suricata eve.json file."""
        return self._add_watch(eve_json_path, WatchTarget.SURICATA)

    def add_zeek_watch(self, log_path: str, log_type: str = "conn") -> dict:
        """Watch a Zeek log file."""
        target_map = {
            "conn": WatchTarget.ZEEK_CONN,
            "dns": WatchTarget.ZEEK_DNS,
            "http": WatchTarget.ZEEK_HTTP,
            "ssl": WatchTarget.ZEEK_SSL,
            "notice": WatchTarget.ZEEK_NOTICE,
        }
        target = target_map.get(log_type, WatchTarget.ZEEK_CONN)
        return self._add_watch(log_path, target)

    def add_generic_watch(self, file_path: str, fmt: str = "json") -> dict:
        """Watch a generic JSON or CSV log file."""
        target = WatchTarget.GENERIC_JSON if fmt == "json" else WatchTarget.GENERIC_CSV
        return self._add_watch(file_path, target)

    def stop_all(self) -> dict:
        """Stop all watchers."""
        self._stop_event.set()
        stopped = []
        for path, thread in self._threads.items():
            if thread.is_alive():
                thread.join(timeout=3)
                stopped.append(path)
        self._threads.clear()
        self._watchers.clear()
        self._stats["active_watchers"] = 0
        return {"status": "stopped", "watchers_stopped": len(stopped)}

    def stop_watch(self, file_path: str) -> dict:
        """Stop a specific watcher."""
        if file_path in self._watchers:
            self._watchers[file_path]["stop"] = True
            if file_path in self._threads:
                self._threads[file_path].join(timeout=3)
                del self._threads[file_path]
            del self._watchers[file_path]
            self._stats["active_watchers"] = len(self._watchers)
            return {"status": "stopped", "file": file_path}
        return {"status": "not_found", "file": file_path}

    def get_events(self, limit: int = 50, threats_only: bool = False) -> list[dict]:
        source = self._threats if threats_only else self._events
        return [e.to_dict() for e in list(source)[-limit:]]

    def get_status(self) -> dict:
        return {
            "active_watchers": len(self._watchers),
            "watched_files": list(self._watchers.keys()),
            "total_ingested": self._stats["total_ingested"],
            "total_threats": self._stats["total_threats"],
            "threat_rate": round(
                self._stats["total_threats"] / max(self._stats["total_ingested"], 1) * 100, 1
            ),
            "events_per_second": self._stats["events_per_second"],
            "by_format": dict(self._stats["by_format"]),
            "by_source": dict(self._stats["by_source"]),
        }

    def set_on_event(self, callback):
        self._on_event_callback = callback

    def set_on_threat(self, callback):
        self._on_threat_callback = callback

    #  Internal 

    def _add_watch(self, file_path: str, target: WatchTarget) -> dict:
        if file_path in self._watchers:
            return {"status": "already_watching", "file": file_path}

        # Create file if it doesn't exist (for demo)
        if not os.path.exists(file_path):
            try:
                os.makedirs(os.path.dirname(file_path) or ".", exist_ok=True)
                open(file_path, "w").close()
            except Exception as exc:
                logger.error(f"Error in log_watcher: {exc}")
                pass

        self._stop_event.clear()
        self._watchers[file_path] = {
            "target": target,
            "last_position": os.path.getsize(file_path) if os.path.exists(file_path) else 0,
            "stop": False,
            "start_time": time.time(),
        }
        self._stats["active_watchers"] = len(self._watchers)

        def _watch_thread():
            try:
                last_pos = self._watchers[file_path]["last_position"]
                while not self._stop_event.is_set() and not self._watchers.get(file_path, {}).get("stop"):
                    try:
                        if not os.path.exists(file_path):
                            time.sleep(self.POLL_INTERVAL)
                            continue

                        current_size = os.path.getsize(file_path)
                        if current_size > last_pos:
                            with open(file_path, "r", errors="replace") as f:
                                f.seek(last_pos)
                                new_data = f.read(current_size - last_pos)
                                last_pos = current_size

                            for line in new_data.strip().split("\n"):
                                line = line.strip()
                                if not line:
                                    continue
                                event = self._parse_line(line, file_path, target)
                                if event:
                                    self._store_event(event)
                        elif current_size < last_pos:
                            # File was truncated/rotated
                            last_pos = 0

                    except Exception as exc:
                        logger.error(f"Error in log_watcher: {exc}")
                        pass
                    time.sleep(self.POLL_INTERVAL)
            except Exception as exc:
                logger.error(f"Error in log_watcher: {exc}")
                pass

        thread = threading.Thread(target=_watch_thread, daemon=True, name=f"watcher-{os.path.basename(file_path)}")
        thread.start()
        self._threads[file_path] = thread

        return {"status": "watching", "file": file_path, "format": target.value}

    def _parse_line(self, line: str, source_file: str, target: WatchTarget) -> Optional[WatchedEvent]:
        """Parse a log line into a WatchedEvent."""
        import json as _json

        now = time.time()
        self._counter += 1

        try:
            if target == WatchTarget.SURICATA:
                return self._parse_suricata(line, source_file, now)
            elif target in (WatchTarget.ZEEK_CONN, WatchTarget.ZEEK_DNS, WatchTarget.ZEEK_HTTP,
                           WatchTarget.ZEEK_SSL, WatchTarget.ZEEK_NOTICE):
                return self._parse_zeek(line, source_file, target, now)
            elif target == WatchTarget.GENERIC_JSON:
                return self._parse_generic_json(line, source_file, now)
        except Exception as exc:
            logger.error(f"Error in log_watcher: {exc}")
            pass
        return None

    def _parse_suricata(self, line: str, source_file: str, now: float) -> Optional[WatchedEvent]:
        import json as _json
        try:
            data = _json.loads(line)
        except _json.JSONDecodeError as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

        event_type = data.get("event_type", "")
        ts = data.get("timestamp", "")
        try:
            from datetime import datetime
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            event_ts = dt.timestamp()
        except (ImportError, ModuleNotFoundError) as exc:
            logger.debug("Optional dependency not available: %s" % exc)
            event_ts = now

        src_ip = data.get("src_ip", "")
        dst_ip = data.get("dest_ip", "")
        src_port = data.get("src_port", 0)
        dst_port = data.get("dest_port", 0)
        proto = data.get("proto", "TCP").upper()

        event = WatchedEvent(
            event_id=f"watch_{self._counter:08d}",
            timestamp=event_ts,
            source_file=source_file,
            source_format="suricata",
            line_number=self._counter,
            raw_line=line[:500],
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
        )

        if event_type == "alert":
            alert = data.get("alert", {})
            event.event_type = "alert"
            event.signature = alert.get("signature", "")
            event.severity = alert.get("severity", 3)
            event.category = alert.get("category", "")
            event.length = len(data.get("payload", ""))
        elif event_type == "dns":
            dns = data.get("dns", {})
            event.event_type = "dns"
            event.length = dns.get("tx_id", 0)
        elif event_type == "http":
            http = data.get("http", {})
            event.event_type = "http"
            event.length = http.get("length", 0)
        elif event_type == "tls":
            event.event_type = "tls"
        elif event_type == "flow":
            flow = data.get("flow", {})
            event.event_type = "flow"
            event.length = flow.get("bytes_toserver", 0) + flow.get("bytes_toclient", 0)

        return event

    def _parse_zeek(self, line: str, source_file: str, target: WatchTarget, now: float) -> Optional[WatchedEvent]:
        parts = line.split("\t")
        if len(parts) < 6:
            return None

        try:
            uid = parts[0]
            ts = float(parts[1])
            src_ip = parts[2]
            src_port = int(parts[3])
            dst_ip = parts[4]
            dst_port = int(parts[5])
            proto = parts[6].upper() if len(parts) > 6 else "TCP"

            event = WatchedEvent(
                event_id=f"watch_{self._counter:08d}",
                timestamp=ts,
                source_file=source_file,
                source_format=target.value,
                line_number=self._counter,
                raw_line=line[:500],
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto,
            )

            if target == WatchTarget.ZEEK_DNS:
                event.event_type = "dns"
                event.length = len(parts)
            elif target == WatchTarget.ZEEK_HTTP:
                event.event_type = "http"
                event.length = len(parts)
            elif target == WatchTarget.ZEEK_NOTICE:
                event.event_type = "notice"
                event.signature = parts[11] if len(parts) > 11 else ""
            else:
                event.event_type = "conn"

            return event
        except (ValueError, IndexError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

    def _parse_generic_json(self, line: str, source_file: str, now: float) -> Optional[WatchedEvent]:
        import json as _json
        try:
            data = _json.loads(line)
        except _json.JSONDecodeError as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

        return WatchedEvent(
            event_id=f"watch_{self._counter:08d}",
            timestamp=now,
            source_file=source_file,
            source_format="generic_json",
            line_number=self._counter,
            raw_line=line[:500],
            src_ip=data.get("src_ip", data.get("source", "")),
            dst_ip=data.get("dst_ip", data.get("destination", "")),
            src_port=data.get("src_port", 0),
            dst_port=data.get("dst_port", 0),
            protocol=data.get("protocol", "TCP"),
            length=data.get("length", data.get("bytes", 0)),
            event_type=data.get("event_type", data.get("type", "unknown")),
            signature=data.get("signature", data.get("message", "")),
            severity=data.get("severity", 0),
            category=data.get("category", ""),
        )

    def _store_event(self, event: WatchedEvent):
        """Store an event and classify it through the AI pipeline."""
        with self._lock:
            self._events.append(event)
            self._stats["total_ingested"] += 1
            fmt = event.source_format
            self._stats["by_format"][fmt] = self._stats["by_format"].get(fmt, 0) + 1
            src = os.path.basename(event.source_file)
            self._stats["by_source"][src] = self._stats["by_source"].get(src, 0) + 1

        # Classify through pipeline
        try:
            from src.network.pipeline import attack_pipeline
            pipeline_event = attack_pipeline.process_packet(
                src_ip=event.src_ip,
                dst_ip=event.dst_ip,
                src_port=event.src_port,
                dst_port=event.dst_port,
                protocol=event.protocol,
                length=event.length,
                payload=event.raw_line.encode("utf-8", errors="replace"),
            )

            event.threat_category = pipeline_event.threat_category
            event.threat_score = pipeline_event.threat_score
            event.confidence = pipeline_event.confidence
            event.is_threat = pipeline_event.threat_category != "normal"
            event.classification_reasons = pipeline_event.classification_reasons
            event.response_actions = pipeline_event.response_actions

            if event.is_threat:
                with self._lock:
                    self._threats.append(event)
                    self._stats["total_threats"] += 1
                if self._on_threat_callback:
                    try:
                        self._on_threat_callback(event.to_dict())
                    except Exception as exc:
                        logger.error(f"Error in log_watcher: {exc}")
                        pass

            if self._on_event_callback:
                try:
                    self._on_event_callback(event.to_dict())
                except Exception as exc:
                    logger.error(f"Error in log_watcher: {exc}")
                    pass

        except Exception as exc:
            logger.error(f"Error in log_watcher: {exc}")
            pass


# Singleton
log_watcher = LogFileWatcher()
