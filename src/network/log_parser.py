"""Network Log Parser — ingests Zeek, Suricata, and custom network logs.

Parses real-world network log formats into PipelineEvent objects
that flow through the unified attack pipeline: capture -> classify -> respond.

Supported formats:
- Zeek (conn.log, dns.log, http.log, ssl.log, notice.log)
- Suricata (eve.json)
- Custom CSV/syslog from firewalls, IDS, NDR
"""

from __future__ import annotations

import csv
import json
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from io import StringIO
from typing import Generator, Optional
import logging

logger = logging.getLogger(__name__)


class LogFormat(str, Enum):
    ZEEK_CONN = "zeek_conn"
    ZEEK_DNS = "zeek_dns"
    ZEEK_HTTP = "zeek_http"
    ZEEK_SSL = "zeek_ssl"
    ZEEK_NOTICE = "zeek_notice"
    SURICATA = "suricata"
    CSV = "csv"
    SYSLOG = "syslog"


@dataclass
class ParsedEvent:
    """A parsed network log event ready for pipeline processing."""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    log_format: str
    raw_line: str = ""
    # Enrichment fields
    dns_query: str = ""
    http_host: str = ""
    http_uri: str = ""
    http_method: str = ""
    tls_sni: str = ""
    threat_type: str = ""
    zeek_uid: str = ""
    suricata_sid: int = 0
    alert_signature: str = ""
    # Connection metadata
    conn_state: str = ""
    duration: float = 0
    bytes_orig: int = 0
    bytes_resp: int = 0
    packets_orig: int = 0
    packets_resp: int = 0

    def to_payload(self) -> bytes:
        """Convert to raw bytes for DPI pipeline."""
        parts = []
        if self.http_method:
            parts.append(f"{self.http_method} {self.http_uri} HTTP/1.1\r\nHost: {self.http_host}")
        if self.dns_query:
            parts.append(f"DNS: {self.dns_query}")
        if self.tls_sni:
            parts.append(f"TLS SNI: {self.tls_sni}")
        if self.alert_signature:
            parts.append(f"ALERT: {self.alert_signature}")
        return "\r\n".join(parts).encode("utf-8", errors="replace")

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "src_ip": self.src_ip, "dst_ip": self.dst_ip,
            "src_port": self.src_port, "dst_port": self.dst_port,
            "protocol": self.protocol, "length": self.length,
            "log_format": self.log_format,
            "dns_query": self.dns_query,
            "http_host": self.http_host, "http_uri": self.http_uri,
            "tls_sni": self.tls_sni,
            "alert_signature": self.alert_signature,
            "conn_state": self.conn_state,
            "duration": self.duration,
            "bytes_orig": self.bytes_orig, "bytes_resp": self.bytes_resp,
        }


class NetworkLogParser:
    """Parse real network logs from Zeek, Suricata, and other sources."""

    # Suricata alert categories that indicate high-threat events
    HIGH_THREAT_SIDS = {
        2013028,  # ET TROJAN
        2024217,  # ET MALWARE
        2001219,  # ET POLICY
        2013502,  # ET EXPLOIT
        2100366,  # GPL ATTACK
        2002911,  # ET SCAN
        2027757,  # ET POLICY Suspicious inbound to
        2014169,  # ET WEB SERVER
        2210040,  # SURICATA STREAM
    }

    ZEEK_NOTICE_TYPES = {
        "Scan::Port_Scan": "port_scan",
        "Scan::Address_Scan": "port_scan",
        "Notice::Attack": "attack",
        "Intel::Match": "threat_intel",
        "DPD::Protocol_Failed": "protocol_anomaly",
        "SSL::Invalid_Server_Cert": "tls_anomaly",
        "HTTP::SQL_Injection_Attempt": "attack",
        "DNS::Query_to_Reverse_DNS": "suspicious",
        "GroupMatch::Known_C2": "c2_beacon",
    }

    def __init__(self):
        self._stats = {
            "lines_parsed": 0,
            "events_extracted": 0,
            "parse_errors": 0,
            "by_format": {},
        }
        self._line_buffer: list[str] = []

    def parse_line(self, line: str, fmt: LogFormat) -> Optional[ParsedEvent]:
        """Parse a single log line into a ParsedEvent."""
        self._stats["lines_parsed"] += 1
        self._stats["by_format"][fmt.value] = self._stats["by_format"].get(fmt.value, 0) + 1

        try:
            event = None
            if fmt == LogFormat.ZEEK_CONN:
                event = self._parse_zeek_conn(line)
            elif fmt == LogFormat.ZEEK_DNS:
                event = self._parse_zeek_dns(line)
            elif fmt == LogFormat.ZEEK_HTTP:
                event = self._parse_zeek_http(line)
            elif fmt == LogFormat.ZEEK_SSL:
                event = self._parse_zeek_ssl(line)
            elif fmt == LogFormat.ZEEK_NOTICE:
                event = self._parse_zeek_notice(line)
            elif fmt == LogFormat.SURICATA:
                event = self._parse_suricata(line)
            elif fmt == LogFormat.CSV:
                event = self._parse_csv(line)

            if event:
                self._stats["events_extracted"] += 1
            return event

        except Exception as exc:
            logger.error(f"Error in log_parser: {exc}")
            self._stats["parse_errors"] += 1
            return None

    def parse_batch(self, lines: list[str], fmt: LogFormat) -> list[ParsedEvent]:
        """Parse a batch of log lines."""
        events = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            event = self.parse_line(line, fmt)
            if event:
                events.append(event)
        return events

    def parse_json_events(self, data: str, fmt: LogFormat) -> list[ParsedEvent]:
        """Parse JSON-formatted logs (Suricata eve.json)."""
        events = []
        for line in data.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            event = self.parse_line(line, fmt)
            if event:
                events.append(event)
        return events

    def generate_sample_logs(self, count: int = 100, fmt: LogFormat = LogFormat.SURICATA) -> list[str]:
        """Generate realistic sample logs for testing."""
        import random

        if fmt == LogFormat.SURICATA:
            return self._generate_suricata_sample(count)
        elif fmt in (LogFormat.ZEEK_CONN, LogFormat.ZEEK_DNS, LogFormat.ZEEK_HTTP):
            return self._generate_zeek_sample(count, fmt)
        return []

    #  Zeek Parsers 

    def _parse_zeek_conn(self, line: str) -> Optional[ParsedEvent]:
        """Parse Zeek conn.log: tab-separated with set separator."""
        parts = line.split("\t")
        if len(parts) < 21:
            return None
        try:
            uid = parts[0]
            ts = float(parts[1])
            src_ip = parts[2]
            src_port = int(parts[3])
            dst_ip = parts[4]
            dst_port = int(parts[5])
            proto = parts[6].upper()
            conn_state = parts[8]
            orig_bytes = int(parts[10]) if parts[10] != "-" else 0
            resp_bytes = int(parts[11]) if parts[11] != "-" else 0
            orig_pkts = int(parts[13]) if parts[13] != "-" else 0
            resp_pkts = int(parts[14]) if parts[14] != "-" else 0
            duration = float(parts[9]) if parts[9] != "-" else 0

            return ParsedEvent(
                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=proto, length=orig_bytes + resp_bytes,
                log_format="zeek_conn", raw_line=line,
                conn_state=conn_state, duration=duration,
                bytes_orig=orig_bytes, bytes_resp=resp_bytes,
                packets_orig=orig_pkts, packets_resp=resp_pkts,
                zeek_uid=uid,
            )
        except (ValueError, IndexError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

    def _parse_zeek_dns(self, line: str) -> Optional[ParsedEvent]:
        """Parse Zeek dns.log."""
        parts = line.split("\t")
        if len(parts) < 9:
            return None
        try:
            uid = parts[0]
            ts = float(parts[1])
            src_ip = parts[2]
            src_port = int(parts[3])
            dst_ip = parts[4]
            dst_port = int(parts[5])
            proto = parts[6].upper()
            query = parts[9] if len(parts) > 9 else ""
            answers = parts[22] if len(parts) > 22 else ""

            return ParsedEvent(
                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=proto, length=len(line),
                log_format="zeek_dns", raw_line=line,
                dns_query=query, zeek_uid=uid,
            )
        except (ValueError, IndexError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

    def _parse_zeek_http(self, line: str) -> Optional[ParsedEvent]:
        """Parse Zeek http.log."""
        parts = line.split("\t")
        if len(parts) < 16:
            return None
        try:
            uid = parts[0]
            ts = float(parts[1])
            src_ip = parts[2]
            src_port = int(parts[3])
            dst_ip = parts[4]
            dst_port = int(parts[5])
            method = parts[7] if len(parts) > 7 else ""
            host = parts[8] if len(parts) > 8 else ""
            uri = parts[9] if len(parts) > 9 else ""

            return ParsedEvent(
                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol="HTTP", length=len(line),
                log_format="zeek_http", raw_line=line,
                http_method=method, http_host=host, http_uri=uri,
                zeek_uid=uid,
            )
        except (ValueError, IndexError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

    def _parse_zeek_ssl(self, line: str) -> Optional[ParsedEvent]:
        """Parse Zeek ssl.log."""
        parts = line.split("\t")
        if len(parts) < 10:
            return None
        try:
            uid = parts[0]
            ts = float(parts[1])
            src_ip = parts[2]
            src_port = int(parts[3])
            dst_ip = parts[4]
            dst_port = int(parts[5])
            sni = parts[9] if len(parts) > 9 else ""

            return ParsedEvent(
                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol="TLS", length=len(line),
                log_format="zeek_ssl", raw_line=line,
                tls_sni=sni, zeek_uid=uid,
            )
        except (ValueError, IndexError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

    def _parse_zeek_notice(self, line: str) -> Optional[ParsedEvent]:
        """Parse Zeek notice.log."""
        parts = line.split("\t")
        if len(parts) < 12:
            return None
        try:
            uid = parts[0]
            ts = float(parts[1])
            src_ip = parts[2] if parts[2] != "-" else ""
            src_port = int(parts[3]) if parts[3] != "-" else 0
            dst_ip = parts[4] if parts[4] != "-" else ""
            dst_port = int(parts[5]) if parts[5] != "-" else 0
            notice_type = parts[6]
            msg = parts[11] if len(parts) > 11 else ""
            sub_msg = parts[12] if len(parts) > 12 else ""

            threat = self.ZEEK_NOTICE_TYPES.get(notice_type, "unknown")

            return ParsedEvent(
                timestamp=ts, src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol="TCP", length=0,
                log_format="zeek_notice", raw_line=line,
                alert_signature=f"[{notice_type}] {msg} {sub_msg}",
                threat_type=threat, zeek_uid=uid,
            )
        except (ValueError, IndexError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

    #  Suricata Parser 

    def _parse_suricata(self, line: str) -> Optional[ParsedEvent]:
        """Parse Suricata eve.json (one JSON object per line)."""
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

        event_type = data.get("event_type", "")
        ts = data.get("timestamp", "")
        # Parse ISO timestamp to epoch
        try:
            from datetime import datetime, timezone
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            epoch = dt.timestamp()
        except Exception as exc:
            logger.error(f"Error in log_parser: {exc}")
            epoch = time.time()

        if event_type == "alert":
            src_ip = data.get("src_ip", "")
            dst_ip = data.get("dest_ip", "")
            src_port = data.get("src_port", 0)
            dst_port = data.get("dest_port", 0)
            proto = data.get("proto", "TCP").upper()
            alert = data.get("alert", {})
            sid = alert.get("signature_id", 0)
            sig = alert.get("signature", "")
            category = alert.get("category", "")
            severity = alert.get("severity", 3)
            payload = data.get("payload", "")

            return ParsedEvent(
                timestamp=epoch, src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=proto, length=len(payload),
                log_format="suricata", raw_line=line,
                alert_signature=sig, suricata_sid=sid,
                threat_type="malware" if sid in self.HIGH_THREAT_SIDS else "alert",
            )

        elif event_type == "http":
            http = data.get("http", {})
            src_ip = data.get("src_ip", "")
            dst_ip = data.get("dest_ip", "")
            return ParsedEvent(
                timestamp=self._parse_iso(ts),
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=data.get("src_port", 0),
                dst_port=data.get("dest_port", 0),
                protocol="HTTP", length=http.get("length", 0),
                log_format="suricata", raw_line=line,
                http_method=http.get("http_method", ""),
                http_host=http.get("hostname", ""),
                http_uri=http.get("url", ""),
            )

        elif event_type == "dns":
            dns = data.get("dns", {})
            query = dns.get("rrname", "")
            return ParsedEvent(
                timestamp=self._parse_iso(ts),
                src_ip=data.get("src_ip", ""),
                dst_ip=data.get("dest_ip", ""),
                src_port=data.get("src_port", 0),
                dst_port=data.get("dest_port", 53),
                protocol="DNS", length=dns.get("tx_id", 0),
                log_format="suricata", raw_line=line,
                dns_query=query,
            )

        elif event_type == "tls":
            tls = data.get("tls", {})
            sni = tls.get("sni", "")
            return ParsedEvent(
                timestamp=self._parse_iso(ts),
                src_ip=data.get("src_ip", ""),
                dst_ip=data.get("dest_ip", ""),
                src_port=data.get("src_port", 0),
                dst_port=data.get("dest_port", 443),
                protocol="TLS", length=tls.get("size", 0),
                log_format="suricata", raw_line=line,
                tls_sni=sni,
            )

        elif event_type == "flow":
            flow = data.get("flow", {})
            return ParsedEvent(
                timestamp=self._parse_iso(ts),
                src_ip=data.get("src_ip", ""),
                dst_ip=data.get("dest_ip", ""),
                src_port=data.get("src_port", 0),
                dst_port=data.get("dest_port", 0),
                protocol=data.get("proto", "TCP").upper(),
                length=flow.get("bytes_toserver", 0) + flow.get("bytes_toclient", 0),
                log_format="suricata", raw_line=line,
                bytes_orig=flow.get("bytes_toserver", 0),
                bytes_resp=flow.get("bytes_toclient", 0),
                duration=flow.get("age", 0),
            )

        return None

    #  CSV Parser 

    def _parse_csv(self, line: str) -> Optional[ParsedEvent]:
        """Parse a CSV log line with standard fields."""
        try:
            reader = csv.reader(StringIO(line))
            fields = next(reader)
            if len(fields) < 6:
                return None

            # Expected: timestamp, src_ip, dst_ip, src_port, dst_port, protocol, [extra]
            ts = float(fields[0]) if "." in fields[0] else time.time()
            return ParsedEvent(
                timestamp=ts, src_ip=fields[1], dst_ip=fields[2],
                src_port=int(fields[3]), dst_port=int(fields[4]),
                protocol=fields[5].upper(), length=int(fields[6]) if len(fields) > 6 else 0,
                log_format="csv", raw_line=line,
            )
        except (ValueError, IndexError) as exc:
            logger.warning("Validation/parse error: %s" % exc)
            return None

    #  Sample Generators 

    def _generate_suricata_sample(self, count: int) -> list[str]:
        """Generate realistic Suricata eve.json samples."""
        import random
        events = []
        malicious_ips = ["185.220.101.1", "203.0.113.45", "91.215.85.142"]
        internal_ips = [f"10.0.{random.randint(1,5)}.{random.randint(1,254)}" for _ in range(5)]
        now = time.time()

        for i in range(count):
            ts = now - random.uniform(0, 3600)
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(ts))
            is_malicious = random.random() < 0.2

            if is_malicious:
                src_ip = random.choice(malicious_ips)
                dst_ip = random.choice(internal_ips)
            else:
                src_ip = random.choice(internal_ips)
                dst_ip = random.choice(internal_ips + ["8.8.8.8", "1.1.1.1"])

            event_type = random.choice(["alert", "http", "dns", "tls", "flow"])

            if event_type == "alert":
                sid = random.choice([2013028, 2024217, 2001219, 2013502])
                events.append(json.dumps({
                    "timestamp": ts_iso, "event_type": "alert",
                    "src_ip": src_ip, "dest_ip": dst_ip,
                    "src_port": random.randint(40000, 65535),
                    "dest_port": random.choice([80, 443, 4444]),
                    "proto": "TCP",
                    "alert": {
                        "signature_id": sid,
                        "signature": f"ET MALWARE C2 Beacon from {src_ip}",
                        "category": "A Network Trojan was Detected",
                        "severity": 1,
                    },
                    "payload": f"POST /gate.php HTTP/1.1 Host: c2.evil.com",
                }))
            elif event_type == "dns":
                query = random.choice(["evil.com", "google.com", "c2.malware.net", "update.microsoft.com"])
                events.append(json.dumps({
                    "timestamp": ts_iso, "event_type": "dns",
                    "src_ip": src_ip, "dest_ip": "10.0.1.1",
                    "src_port": random.randint(40000, 65535), "dest_port": 53,
                    "proto": "UDP",
                    "dns": {"rrname": query, "type": "query"},
                }))
            elif event_type == "tls":
                sni = random.choice(["google.com", "evil-c2.com", "malware-drop.net", "office365.com"])
                events.append(json.dumps({
                    "timestamp": ts_iso, "event_type": "tls",
                    "src_ip": src_ip, "dest_ip": dst_ip,
                    "src_port": random.randint(40000, 65535), "dest_port": 443,
                    "proto": "TCP",
                    "tls": {"sni": sni, "size": random.randint(100, 5000)},
                }))
            else:
                events.append(json.dumps({
                    "timestamp": ts_iso, "event_type": event_type,
                    "src_ip": src_ip, "dest_ip": dst_ip,
                    "src_port": random.randint(40000, 65535),
                    "dest_port": random.choice([80, 443, 22]),
                    "proto": "TCP",
                    "flow": {
                        "bytes_toserver": random.randint(100, 50000),
                        "bytes_toclient": random.randint(100, 100000),
                        "age": round(random.uniform(0.1, 30), 2),
                    },
                }))

        return events

    def _generate_zeek_sample(self, count: int, fmt: LogFormat) -> list[str]:
        """Generate realistic Zeek log samples."""
        import random
        lines = []
        malicious_ips = ["185.220.101.1", "203.0.113.45"]
        internal_ips = [f"10.0.{random.randint(1,5)}.{random.randint(1,254)}" for _ in range(5)]
        now = time.time()

        for i in range(count):
            ts = now - random.uniform(0, 3600)
            uid = f"C{random.randint(100000, 999999):06d}"
            is_mal = random.random() < 0.15
            src = random.choice(malicious_ips) if is_mal else random.choice(internal_ips)
            dst = random.choice(internal_ips) if is_mal else random.choice(["8.8.8.8", "1.1.1.1"])

            if fmt == LogFormat.ZEEK_CONN:
                lines.append(
                    f"{uid}\t{ts:.6f}\t{src}\t{random.randint(40000,65535)}\t"
                    f"{dst}\t{random.choice([80,443,445,22,53])}\t"
                    f"tcp\t-\tSF\t{round(random.uniform(0.01, 30), 3)}\t"
                    f"{random.randint(60,50000)}\t{random.randint(60,100000)}\t"
                    f"{random.randint(1,50)}\t{random.randint(1,50)}\t"
                    f"-\t-\t-\t-\t-\t-\t-\t-"
                )
            elif fmt == LogFormat.ZEEK_DNS:
                query = random.choice(["google.com", "evil-c2.net", "malware.com", "microsoft.com"])
                lines.append(
                    f"{uid}\t{ts:.6f}\t{src}\t{random.randint(40000,65535)}\t"
                    f"{dst}\t53\tudp\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t-\t"
                    f"-\t-\t-\t{query}\tA\tCNAME\t-\t-\t1\t0\tNOERROR\t"
                )
            elif fmt == LogFormat.ZEEK_HTTP:
                lines.append(
                    f"{uid}\t{ts:.6f}\t{src}\t{random.randint(40000,65535)}\t"
                    f"{dst}\t80\ttcp\t-\t-\t{random.choice(['GET','POST'])}\t"
                    f"evil.com\t/{random.choice(['index.html','upload.exe','cmd.php'])}\t"
                    f"-\t-\t-\t-\t-\t200\tOK\t-\t-"
                )

        return lines

    def _parse_iso(self, ts: str) -> float:
        """Parse ISO timestamp to epoch."""
        try:
            from datetime import datetime, timezone
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return dt.timestamp()
        except Exception as exc:
            logger.error(f"Error in log_parser: {exc}")
            return time.time()

    def get_stats(self) -> dict:
        return dict(self._stats)


# Singleton
log_parser = NetworkLogParser()
