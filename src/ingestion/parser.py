"""Multi-format Log Parser — ingests logs from diverse SOC sources.

Supported formats:
  - Syslog (RFC 3164 / RFC 5424)
  - Windows Event Logs (XML and JSON exports)
  - Suricata EVE JSON
  - Zeek (Bro) logs (conn.log, http.log, dns.log, etc.)
  - Splunk Common Information Model (CIM) JSON
  - Generic key=value pairs
  - CSV with header detection
  - CICIDS dataset CSV
  - CERT dataset CSV

Each parser returns a list of normalized dicts with standardized field names.
"""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Optional
import logging
logger = logging.getLogger(__name__)


#  Standard field names (CIM-aligned) 

class Fields:
    """Standard field names across all log sources."""
    TIMESTAMP = "timestamp"
    SOURCE = "source"
    SOURCE_IP = "source_ip"
    DEST_IP = "dest_ip"
    SOURCE_PORT = "source_port"
    DEST_PORT = "dest_port"
    PROTOCOL = "protocol"
    HOSTNAME = "hostname"
    USER = "user"
    SEVERITY = "severity"
    CATEGORY = "category"
    TITLE = "title"
    DESCRIPTION = "description"
    ACTION = "action"
    RULE_ID = "rule_id"
    RULE_NAME = "rule_name"
    PROCESS_NAME = "process_name"
    FILE_HASH = "file_hash"
    URL = "url"
    DOMAIN = "domain"
    BYTES_SENT = "bytes_sent"
    BYTES_RECEIVED = "bytes_received"
    PACKETS = "packets"
    DURATION = "duration"
    RAW = "raw"
    LOG_SOURCE = "log_source"  # which system generated this


class LogParser:
    """Parse raw log lines or files into normalized dicts."""

    # Suricata event types that map to our categories
    SURICATA_CATEGORIES = {
        "alert": "alert",
        "dns": "dns",
        "http": "http",
        "tls": "tls",
        "fileinfo": "fileinfo",
        "flow": "flow",
        "ssh": "ssh",
        "smtp": "smtp",
        "ftp": "ftp",
        "ikev2": "vpn",
        "dhcp": "dhcp",
        "files": "file_transfer",
        "netflow": "netflow",
    }

    # Zeek log types
    ZEEK_TYPES = {
        "conn": "connection",
        "http": "http",
        "dns": "dns",
        "ssl": "tls",
        "files": "file_transfer",
        "smtp": "email",
        "ssh": "ssh",
        "ftp": "ftp",
        "dhcp": "dhcp",
        "notice": "alert",
        "software": "software",
        "intel": "threat_intel",
        "signatures": "alert",
    }

    def parse(self, data: str, fmt: str = "auto") -> list[dict]:
        """Parse input data and return list of normalized log entries.

        Args:
            data: Raw log data (string)
            fmt: Format hint: "auto", "json", "syslog", "csv", "suricata",
                 "zeek", "windows_xml", "splunk_cim", "keyvalue"

        Returns:
            List of dicts with standardized field names.
        """
        if fmt == "auto":
            fmt = self._detect_format(data)

        parsers = {
            "json": self._parse_json,
            "jsonl": self._parse_jsonl,
            "syslog": self._parse_syslog,
            "csv": self._parse_csv,
            "suricata": self._parse_suricata,
            "zeek": self._parse_zeek,
            "windows_xml": self._parse_windows_xml,
            "splunk_cim": self._parse_splunk_cim,
            "keyvalue": self._parse_keyvalue,
        }

        parser = parsers.get(fmt, self._parse_jsonl)
        return parser(data)

    def parse_file(self, filepath: str, fmt: str = "auto") -> list[dict]:
        """Parse a log file."""
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            data = f.read()

        if fmt == "auto":
            if filepath.endswith(".json") or filepath.endswith(".jsonl"):
                fmt = "jsonl"
            elif filepath.endswith(".csv"):
                fmt = "csv"
            elif filepath.endswith(".log") or filepath.endswith(".eve.json"):
                fmt = self._detect_format(data)

        return self.parse(data, fmt)

    #  Format detection 

    def _detect_format(self, data: str) -> str:
        """Auto-detect the log format."""
        stripped = data.strip()

        # JSON array
        if stripped.startswith("["):
            return "json"
        # JSONL (one JSON object per line)
        if stripped.startswith("{"):
            lines = stripped.split("\n")
            if len(lines) > 1 and lines[1].strip().startswith("{"):
                return "jsonl"
            return "json"

        # Suricata EVE JSON
        if '"event_type"' in stripped[:500]:
            return "suricata"

        # Zeek log
        if stripped.startswith("#separator") or stripped.startswith("#fields"):
            return "zeek"

        # Windows XML
        if stripped.startswith("<?xml") or stripped.startswith("<Event"):
            return "windows_xml"

        # Syslog
        if re.match(r"^<[0-9]+>", stripped):
            return "syslog"
        # Syslog RFC 5424
        if re.match(r"^\d{4}-\d{2}-\d{2}T", stripped):
            return "syslog"

        # CSV (has commas and header-like first line)
        first_line = stripped.split("\n")[0]
        if "," in first_line and not first_line.startswith("{"):
            return "csv"

        # Key=value
        if "=" in first_line and ":" not in first_line:
            return "keyvalue"

        return "jsonl"

    #  JSON parser 

    def _parse_json(self, data: str) -> list[dict]:
        parsed = json.loads(data)
        if isinstance(parsed, list):
            return [self._normalize_fields(item) for item in parsed]
        return [self._normalize_fields(parsed)]

    def _parse_jsonl(self, data: str) -> list[dict]:
        results = []
        for line in data.strip().split("\n"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                obj = json.loads(line)
                results.append(self._normalize_fields(obj))
            except json.JSONDecodeError as exc:
                logger.warning("Validation/parse error: %s" % exc)
                continue
        return results

    #  Syslog parser 

    def _parse_syslog(self, data: str) -> list[dict]:
        results = []
        for line in data.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            entry = {Fields.RAW: line, Fields.LOG_SOURCE: "syslog"}

            # RFC 3164: <pri>timestamp hostname app[pid]: message
            m = re.match(r"^<(\d+)>(\w+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S?)(?:\[(\d+)\])?:\s*(.*)", line)
            if m:
                pri, ts, hostname, app, pid, msg = m.groups()
                entry[Fields.TIMESTAMP] = self._parse_syslog_ts(ts)
                entry[Fields.HOSTNAME] = hostname
                entry[Fields.SOURCE] = app
                entry[Fields.DESCRIPTION] = msg
                entry[Fields.SEVERITY] = self._syslog_pri_to_severity(int(pri))
                results.append(entry)
                continue

            # RFC 5424: version timestamp hostname app-name procid msgid structured-data msg
            m = re.match(r"^\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+\S*\s*(.*)", line)
            if m:
                ts, hostname, app, msg = m.groups()
                entry[Fields.TIMESTAMP] = self._parse_iso_ts(ts)
                entry[Fields.HOSTNAME] = hostname
                entry[Fields.SOURCE] = app
                entry[Fields.DESCRIPTION] = msg
                results.append(entry)
                continue

            # Fallback
            entry[Fields.DESCRIPTION] = line
            results.append(entry)

        return results

    #  Suricata parser 

    def _parse_suricata(self, data: str) -> list[dict]:
        results = []
        for line in data.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                eve = json.loads(line)
            except json.JSONDecodeError as exc:
                logger.warning("Validation/parse error: %s" % exc)
                continue

            event_type = eve.get("event_type", "alert")
            entry = {
                Fields.TIMESTAMP: eve.get("timestamp"),
                Fields.LOG_SOURCE: "suricata",
                Fields.RULE_ID: str(eve.get("alert", {}).get("signature_id", "")),
                Fields.RULE_NAME: eve.get("alert", {}).get("signature", ""),
                Fields.SEVERITY: self._suricata_severity(eve.get("alert", {}).get("severity", 3)),
                Fields.ACTION: eve.get("alert", {}).get("action", ""),
            }

            # Network info
            src = eve.get("src_ip")
            dst = eve.get("dest_ip")
            if src:
                entry[Fields.SOURCE_IP] = src
            if dst:
                entry[Fields.DEST_IP] = dst
            if eve.get("src_port"):
                entry[Fields.SOURCE_PORT] = eve["src_port"]
            if eve.get("dest_port"):
                entry[Fields.DEST_PORT] = eve["dest_port"]
            if eve.get("proto"):
                entry[Fields.PROTOCOL] = eve["proto"]

            # Event-type-specific fields
            if event_type == "alert":
                entry[Fields.TITLE] = eve.get("alert", {}).get("signature", "Suricata Alert")
                entry[Fields.DESCRIPTION] = eve.get("alert", {}).get("category", "")
                entry[Fields.CATEGORY] = self._classify_suricata(eve)
            elif event_type == "dns":
                entry[Fields.DOMAIN] = eve.get("dns", {}).get("query", {}).get("rrname", "")
                entry[Fields.TITLE] = f"DNS query: {entry.get(Fields.DOMAIN, '')}"
                entry[Fields.CATEGORY] = "dns_query"
            elif event_type == "http":
                entry[Fields.URL] = eve.get("http", {}).get("url", "")
                entry[Fields.HOSTNAME] = eve.get("http", {}).get("hostname", "")
                entry[Fields.TITLE] = f"HTTP: {eve.get('http', {}).get('http_method', '')} {entry.get(Fields.URL, '')}"
                entry[Fields.CATEGORY] = "http"
            elif event_type == "tls":
                entry[Fields.DOMAIN] = eve.get("tls", {}).get("sni", "")
                entry[Fields.TITLE] = f"TLS: {entry.get(Fields.DOMAIN, '')}"
                entry[Fields.CATEGORY] = "tls"
            else:
                entry[Fields.TITLE] = f"Suricata {event_type}"
                entry[Fields.CATEGORY] = self.SURICATA_CATEGORIES.get(event_type, event_type)

            results.append(entry)

        return results

    #  Zeek parser 

    def _parse_zeek(self, data: str) -> list[dict]:
        results = []
        lines = data.strip().split("\n")
        fields_line = None
        separator = "\t"

        for line in lines:
            line = line.strip()
            if line.startswith("#separator"):
                sep_char = line.split("#separator")[1].strip().strip('"')
                separator = sep_char.encode().decode("unicode_escape")
                continue
            if line.startswith("#fields"):
                fields_line = line.split("#fields")[1].strip().split(separator)
                continue
            if line.startswith("#") or not line:
                continue

            if not fields_line:
                continue

            values = line.split(separator)
            entry = {Fields.LOG_SOURCE: "zeek"}

            for i, field in enumerate(fields_line):
                if i < len(values):
                    val = values[i]
                    if val == "-":
                        val = ""
                    # Map Zeek fields to standard names
                    mapped = self._map_zeek_field(field)
                    if mapped:
                        entry[mapped] = val

            # Set title and category
            entry[Fields.TITLE] = self._zeek_title(entry)
            entry[Fields.CATEGORY] = self._zeek_category(fields_line)
            entry[Fields.SEVERITY] = "info"  # Zeek logs are observational

            results.append(entry)

        return results

    #  Windows XML parser 

    def _parse_windows_xml(self, data: str) -> list[dict]:
        results = []
        # Handle multiple <Event> blocks
        if "<Events>" in data:
            data = data
        elif "<Event" in data:
            data = f"<Events>{data}</Events>"

        try:
            root = ET.fromstring(data)
        except ET.ParseError as exc:
            logger.error("Unexpected error: %s" % exc)
            # Try parsing individual events
            for match in re.finditer(r"<Event[^>]*>.*?</Event>", data, re.DOTALL):
                try:
                    event_xml = match.group()
                    event = ET.fromstring(event_xml)
                    results.append(self._parse_single_windows_event(event))
                except ET.ParseError as exc:
                    logger.error("Unexpected error: %s" % exc)
                    continue
            return results

        for event in root.findall(".//Event"):
            results.append(self._parse_single_windows_event(event))

        return results

    def _parse_single_windows_event(self, event: ET.Element) -> dict:
        ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
        entry = {Fields.LOG_SOURCE: "windows_event"}

        # System fields
        system = event.find(f"{ns}System")
        if system is not None:
            time_created = system.find(f"{ns}TimeCreated")
            if time_created is not None:
                entry[Fields.TIMESTAMP] = time_created.get("SystemTime")

            provider = system.find(f"{ns}Provider")
            if provider is not None:
                entry[Fields.SOURCE] = provider.get("Name", "")

            event_id_el = system.find(f"{ns}EventID")
            if event_id_el is not None:
                entry[Fields.RULE_ID] = f"WinEvent-{event_id_el.text}"

            level = system.find(f"{ns}Level")
            if level is not None:
                entry[Fields.SEVERITY] = self._windows_level_to_severity(int(level.text))

            computer = system.find(f"{ns}Computer")
            if computer is not None:
                entry[Fields.HOSTNAME] = computer.text

        # Event data
        data_el = event.find(f"{ns}EventData")
        if data_el is not None:
            data_fields = {}
            for data_item in data_el.findall(f"{ns}Data"):
                name = data_item.get("Name", "")
                value = data_item.text or ""
                data_fields[name] = value

            # Extract common fields
            entry[Fields.USER] = data_fields.get("TargetUserName", data_fields.get("SubjectUserName", ""))
            entry[Fields.SOURCE_IP] = data_fields.get("IpAddress", data_fields.get("SrcIp", ""))
            entry[Fields.DEST_IP] = data_fields.get("DestinationIp", "")
            entry[Fields.PROCESS_NAME] = data_fields.get("NewProcessName", data_fields.get("Image", ""))
            entry[Fields.TITLE] = data_fields.get("SubjectUserName", "") or f"Windows Event {entry.get(Fields.RULE_ID, '')}"
            entry[Fields.DESCRIPTION] = json.dumps(data_fields, ensure_ascii=False)[:500]

        return entry

    #  Splunk CIM parser 

    def _parse_splunk_cim(self, data: str) -> list[dict]:
        """Parse Splunk CIM-formatted JSON."""
        results = []
        for line in data.strip().split("\n"):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                logger.warning("Validation/parse error: %s" % exc)
                continue

            entry = {
                Fields.TIMESTAMP: obj.get("time", obj.get("_time", "")),
                Fields.SOURCE_IP: obj.get("src_ip", obj.get("src", "")),
                Fields.DEST_IP: obj.get("dest_ip", obj.get("dest", "")),
                Fields.SOURCE_PORT: obj.get("src_port", ""),
                Fields.DEST_PORT: obj.get("dest_port", ""),
                Fields.PROTOCOL: obj.get("transport", obj.get("proto", "")),
                Fields.HOSTNAME: obj.get("host", obj.get("dest_host", "")),
                Fields.USER: obj.get("user", obj.get("src_user", "")),
                Fields.SEVERITY: obj.get("severity", obj.get("urgency", "medium")),
                Fields.TITLE: obj.get("name", obj.get("signature", "")),
                Fields.DESCRIPTION: obj.get("description", obj.get("message", "")),
                Fields.RULE_ID: obj.get("signature_id", obj.get("rule_id", "")),
                Fields.RULE_NAME: obj.get("signature", obj.get("rule_name", "")),
                Fields.ACTION: obj.get("action", ""),
                Fields.CATEGORY: obj.get("category", obj.get("type", "")),
                Fields.BYTES_SENT: obj.get("bytes_out", obj.get("bytes_sent", 0)),
                Fields.BYTES_RECEIVED: obj.get("bytes_in", obj.get("bytes_received", 0)),
                Fields.DOMAIN: obj.get("query", obj.get("domain", "")),
                Fields.URL: obj.get("url", ""),
                Fields.LOG_SOURCE: "splunk_cim",
            }
            results.append(entry)

        return results

    #  CSV parser 

    def _parse_csv(self, data: str) -> list[dict]:
        reader = csv.DictReader(io.StringIO(data))
        results = []
        for row in reader:
            entry = {k: v for k, v in row.items() if v}
            entry[Fields.LOG_SOURCE] = "csv"
            # Map common CSV column names
            mapped = self._normalize_fields(entry)
            results.append(mapped)
        return results

    #  Key=value parser 

    def _parse_keyvalue(self, data: str) -> list[dict]:
        results = []
        for line in data.strip().split("\n"):
            entry = {Fields.RAW: line, Fields.LOG_SOURCE: "keyvalue"}
            for pair in line.split():
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    entry[k] = v.strip('"')
            if len(entry) > 2:
                results.append(self._normalize_fields(entry))
        return results

    #  Field normalization 

    def _normalize_fields(self, raw: dict) -> dict:
        """Map various field names to our standard field names."""
        FIELD_MAP = {
            # Timestamps
            "time": Fields.TIMESTAMP, "timestamp": Fields.TIMESTAMP,
            "date": Fields.TIMESTAMP, "@timestamp": Fields.TIMESTAMP,
            "ts": Fields.TIMESTAMP, "event_time": Fields.TIMESTAMP,
            "ClockTime": Fields.TIMESTAMP,
            # IPs
            "src_ip": Fields.SOURCE_IP, "source_ip": Fields.SOURCE_IP,
            "src": Fields.SOURCE_IP, "SourceAddress": Fields.SOURCE_IP,
            "src_addr": Fields.SOURCE_IP, "ip.src": Fields.SOURCE_IP,
            "dest_ip": Fields.DEST_IP, "destination_ip": Fields.DEST_IP,
            "dst": Fields.DEST_IP, "DestinationAddress": Fields.DEST_IP,
            "dst_addr": Fields.DEST_IP, "ip.dst": Fields.DEST_IP,
            # Ports
            "src_port": Fields.SOURCE_PORT, "source_port": Fields.SOURCE_PORT,
            "sport": Fields.SOURCE_PORT, "SourcePort": Fields.SOURCE_PORT,
            "dest_port": Fields.DEST_PORT, "destination_port": Fields.DEST_PORT,
            "dport": Fields.DEST_PORT, "DestinationPort": Fields.DEST_PORT,
            # Protocol
            "protocol": Fields.PROTOCOL, "proto": Fields.PROTOCOL,
            "transport": Fields.PROTOCOL,
            # Host
            "host": Fields.HOSTNAME, "hostname": Fields.HOSTNAME,
            "ComputerName": Fields.HOSTNAME, "dest_host": Fields.HOSTNAME,
            # User
            "user": Fields.USER, "username": Fields.USER, "account": Fields.USER,
            "src_user": Fields.USER, "TargetUserName": Fields.USER,
            # Severity
            "severity": Fields.SEVERITY, "priority": Fields.SEVERITY,
            "urgency": Fields.SEVERITY, "Level": Fields.SEVERITY,
            # Title/Description
            "name": Fields.TITLE, "signature": Fields.TITLE,
            "alert": Fields.TITLE, "msg": Fields.TITLE,
            "description": Fields.DESCRIPTION, "message": Fields.DESCRIPTION,
            "info": Fields.DESCRIPTION,
            # Rule
            "sid": Fields.RULE_ID, "signature_id": Fields.RULE_ID,
            "rule_id": Fields.RULE_ID, "EventID": Fields.RULE_ID,
            "rule_name": Fields.RULE_NAME,
            # Action
            "action": Fields.ACTION, "verdict": Fields.ACTION,
            # Category
            "category": Fields.CATEGORY, "type": Fields.CATEGORY,
            "event_type": Fields.CATEGORY,
            # Network
            "bytes_out": Fields.BYTES_SENT, "bytes_in": Fields.BYTES_RECEIVED,
            "bytes": Fields.BYTES_SENT,
            # Domain/URL
            "domain": Fields.DOMAIN, "query": Fields.DOMAIN,
            "hostname": Fields.DOMAIN,
            "url": Fields.URL, "uri": Fields.URL,
            # Process
            "process": Fields.PROCESS_NAME, "process_name": Fields.PROCESS_NAME,
            "Image": Fields.PROCESS_NAME,
        }

        result = {}
        for key, value in raw.items():
            standard_key = FIELD_MAP.get(key, key)
            result[standard_key] = value

        # Ensure title exists
        if Fields.TITLE not in result and Fields.DESCRIPTION in result:
            result[Fields.TITLE] = str(result[Fields.DESCRIPTION])[:100]
        elif Fields.TITLE not in result:
            result[Fields.TITLE] = f"{result.get(Fields.LOG_SOURCE, 'log')} event"

        return result

    #  Helpers 

    def _parse_syslog_ts(self, ts: str) -> str:
        try:
            now = datetime.now(timezone.utc)
            dt = datetime.strptime(ts, "%b %d %H:%M:%S").replace(
                year=now.year, tzinfo=timezone.utc
            )
            return dt.isoformat()
        except Exception as exc:
            logger.error(f"Error in parser: {exc}")
            return ts

    def _parse_iso_ts(self, ts: str) -> str:
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return dt.isoformat()
        except Exception as exc:
            logger.error(f"Error in parser: {exc}")
            return ts

    def _syslog_pri_to_severity(self, pri: int) -> str:
        sev = pri % 8
        if sev <= 2:
            return "critical"
        if sev <= 4:
            return "high"
        if sev <= 5:
            return "medium"
        if sev <= 6:
            return "low"
        return "info"

    def _suricata_severity(self, sev: int) -> str:
        return {1: "critical", 2: "high", 3: "medium", 4: "low"}.get(sev, "medium")

    def _classify_suricata(self, eve: dict) -> str:
        alert = eve.get("alert", {})
        sig = (alert.get("signature", "") + alert.get("category", "")).lower()
        if any(w in sig for w in ["malware", "trojan", "ransomware", "virus"]):
            return "malware"
        if any(w in sig for w in ["phishing", "credential", "password"]):
            return "credential_access"
        if any(w in sig for w in ["scan", "recon", "enumeration"]):
            return "discovery"
        if any(w in sig for w in ["exfil", "upload", "data"]):
            return "data_exfiltration"
        if any(w in sig for w in ["c2", "command", "beacon", "callback"]):
            return "command_and_control"
        return "unknown"

    def _windows_level_to_severity(self, level: int) -> str:
        if level <= 1:
            return "critical"
        if level <= 2:
            return "high"
        if level <= 3:
            return "medium"
        return "info"

    def _map_zeek_field(self, field: str) -> Optional[str]:
        MAP = {
            "ts": Fields.TIMESTAMP, "time": Fields.TIMESTAMP,
            "id.orig_h": Fields.SOURCE_IP, "id.orig_p": Fields.SOURCE_PORT,
            "id.resp_h": Fields.DEST_IP, "id.resp_p": Fields.DEST_PORT,
            "proto": Fields.PROTOCOL, "service": Fields.CATEGORY,
            "duration": Fields.DURATION, "orig_bytes": Fields.BYTES_SENT,
            "resp_bytes": Fields.BYTES_RECEIVED,
            "conn_state": Fields.ACTION,
            "host": Fields.DOMAIN, "query": Fields.DOMAIN,
            "rcode": Fields.ACTION, "qtype_name": Fields.CATEGORY,
            "method": Fields.ACTION, "uri": Fields.URL,
            "status_code": Fields.ACTION, "resp_mime_types": Fields.CATEGORY,
            "user_agent": Fields.DESCRIPTION,
            "sender": Fields.USER, "recipient": Fields.USER,
            "subject": Fields.TITLE, "note": Fields.TITLE,
            "msg": Fields.DESCRIPTION, "sub": Fields.DESCRIPTION,
            "src": Fields.SOURCE_IP, "dst": Fields.DEST_IP,
        }
        return MAP.get(field)

    def _zeek_title(self, entry: dict) -> str:
        if entry.get(Fields.DOMAIN):
            return f"Zeek: {entry.get(Fields.DOMAIN, '')}"
        if entry.get(Fields.URL):
            return f"Zeek HTTP: {entry.get(Fields.URL, '')}"
        if entry.get(Fields.SOURCE_IP) and entry.get(Fields.DEST_IP):
            return f"Zeek conn: {entry[Fields.SOURCE_IP]}:{entry.get(Fields.SOURCE_PORT, '')} -> {entry[Fields.DEST_IP]}:{entry.get(Fields.DEST_PORT, '')}"
        return "Zeek event"

    def _zeek_category(self, fields: list[str]) -> str:
        if "query" in fields:
            return "dns"
        if "method" in fields:
            return "http"
        if "duration" in fields:
            return "connection"
        if "note" in fields:
            return "alert"
        return "unknown"
