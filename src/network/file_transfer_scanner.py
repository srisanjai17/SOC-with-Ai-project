"""
File Transfer Scanner — Real-time malware scanning of transferred files.

Intercepts file transfers detected in network traffic:
  - HTTP file downloads (Content-Disposition, file extensions)
  - HTTP POST uploads (multipart/form-data)
  - DNS exfiltration (large DNS queries)

Scans each file with:
  1. Built-in YARA-like signature engine (always available)
  2. ClamAV daemon (if installed — uses clamd socket/TCP)
  3. Hash reputation lookup (known malware hashes)

Stores scan history for the dashboard and compliance logging.
"""

from __future__ import annotations

import hashlib
import os
import socket
import subprocess
import time
import threading
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from src.network.file_scanner import FileScanner, ScanResult, FileVerdict, MalwareType

logger = logging.getLogger(__name__)


class ScanEngine(str, Enum):
    YARA_RULES = "yara_rules"
    CLAMAV = "clamav"
    HASH_REPUTATION = "hash_reputation"
    ALL = "all"


@dataclass
class FileTransfer:
    """Represents a file transfer detected in network traffic."""
    transfer_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    file_name: str
    file_type: str
    file_size: int
    url: str
    timestamp: float
    time_human: str
    http_method: str = "GET"
    content_type: str = ""
    user_agent: str = ""
    is_download: bool = True

    def to_dict(self) -> dict:
        return {
            "transfer_id": self.transfer_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "file_name": self.file_name,
            "file_type": self.file_type,
            "file_size": self.file_size,
            "file_size_human": self._human_size(self.file_size),
            "url": self.url[:200],
            "timestamp": self.timestamp,
            "time_human": self.time_human,
            "http_method": self.http_method,
            "content_type": self.content_type,
            "user_agent": self.user_agent[:100],
            "is_download": self.is_download,
        }

    @staticmethod
    def _human_size(size: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"


@dataclass
class FileScanJob:
    """Complete scan job: transfer + scan results."""
    transfer: FileTransfer
    scan_result: Optional[ScanResult] = None
    clamav_result: Optional[dict] = None
    scan_engines_used: list[str] = field(default_factory=list)
    total_scan_time_ms: float = 0.0
    auto_action: str = "none"  # none, blocked, quarantined, alerted

    def to_dict(self) -> dict:
        result = {
            "transfer": self.transfer.to_dict(),
            "scan_engines": self.scan_engines_used,
            "total_scan_time_ms": round(self.total_scan_time_ms, 2),
            "auto_action": self.auto_action,
        }
        if self.scan_result:
            result["verdict"] = self.scan_result.verdict.value
            result["malware_type"] = self.scan_result.malware_type.value
            result["confidence"] = round(self.scan_result.confidence, 3)
            result["risk_score"] = round(self.scan_result.risk_score, 3)
            result["matched_rules"] = self.scan_result.matched_rules
            result["recommendations"] = self.scan_result.recommendations
            result["file_md5"] = self.scan_result.file_md5[:16] if self.scan_result.file_md5 else ""
            result["file_sha256"] = self.scan_result.file_sha256[:16] if self.scan_result.file_sha256 else ""
        if self.clamav_result:
            result["clamav"] = self.clamav_result
        return result


#  Dangerous file types to always scan 

SCANNABLE_EXTENSIONS = {
    "exe", "dll", "scr", "pif", "com", "msi", "msix", "appx",
    "bat", "cmd", "vbs", "vbe", "js", "wsf", "hta", "ps1", "psm1",
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm",
    "pdf", "rtf", "odt", "ods",
    "zip", "rar", "7z", "tar", "gz", "bz2", "xz",
    "iso", "img", "vhd", "vmdk",
    "apk", "deb", "rpm", "dmg",
    "jar", "class", "swf",
    "py", "rb", "pl", "sh", "bash",
    "c", "cpp", "h", "asm",
    "txt", "html", "htm", "eml", "xml",
    "php", "asp", "jsp", "cgi",
}


def _is_scannable(filename: str, content_type: str = "") -> bool:
    """Check if a file should be scanned."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext in SCANNABLE_EXTENSIONS:
        return True
    # Also scan if content-type looks dangerous
    dangerous_ct = ["executable", "octet-stream", "x-msdownload", "x-dosexec", "x-java-archive"]
    for dt in dangerous_ct:
        if dt in content_type.lower():
            return True
    return False


def _extract_filename(url: str, content_disposition: str = "") -> str:
    """Extract filename from URL or Content-Disposition header."""
    if content_disposition:
        # Parse Content-Disposition: attachment; filename="report.pdf"
        import re
        match = re.search(r'filename[*]?=["\']?([^"\';\s]+)', content_disposition, re.I)
        if match:
            return match.group(1).strip()

    # From URL path
    path = url.split("?")[0].split("#")[0]
    filename = path.rstrip("/").split("/")[-1]
    if filename and "." in filename:
        return filename
    return "unknown_file"


def _guess_extension(content_type: str, filename: str) -> str:
    """Guess file extension from Content-Type."""
    ct_map = {
        "application/pdf": "pdf",
        "application/zip": "zip",
        "application/x-rar": "rar",
        "application/x-7z-compressed": "7z",
        "application/x-msdownload": "exe",
        "application/x-executable": "exe",
        "application/java-archive": "jar",
        "application/vnd.ms-excel": "xls",
        "application/vnd.openxmlformats-officedocument": "docx",
        "text/plain": "txt",
        "text/html": "html",
        "application/javascript": "js",
        "application/x-python": "py",
    }
    for ct_prefix, ext in ct_map.items():
        if ct_prefix in content_type.lower():
            return ext
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else "unknown"


class FileTransferScanner:
    """
    Real-time file transfer scanner.
    Captures files from network traffic, scans with ClamAV + YARA rules,
    stores scan history, and auto-responds to threats.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._yara_scanner = FileScanner()
        self._clamav_available: Optional[bool] = None
        self._clamav_socket: Optional[str] = None

        # Scan history (ring buffer)
        self._scan_history: list[FileScanJob] = []
        self._max_history = 5000

        # Pending transfers (partial downloads)
        self._pending: dict[str, dict] = {}

        # Stats
        self._stats = {
            "total_transfers_seen": 0,
            "files_scanned": 0,
            "threats_found": 0,
            "clean_files": 0,
            "suspicious_files": 0,
            "blocked_files": 0,
            "auto_quarantined": 0,
            "by_verdict": {"clean": 0, "suspicious": 0, "malicious": 0, "unknown": 0},
            "by_type": {},
            "avg_scan_time_ms": 0.0,
            "clamav_available": False,
            "last_scan_at": 0,
        }

        # Try connecting to ClamAV
        self._check_clamav()

    def _check_clamav(self) -> bool:
        """Check if ClamAV daemon (clamd) is available."""
        # Try common clamd socket paths
        sockets_to_try = [
            # Windows
            r"\\.\pipe\clamd",
            # Linux
            "/var/run/clamav/clamd.ctl",
            "/run/clamav/clamd.ctl",
            "/tmp/clamd.sock",
            # TCP fallback
            ("127.0.0.1", 3310),
        ]

        for sock in sockets_to_try:
            try:
                if isinstance(sock, tuple):
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(2)
                    s.connect(sock)
                    s.send(b"PING\r\n")
                    response = s.recv(1024)
                    s.close()
                    if b"PONG" in response:
                        self._clamav_available = True
                        self._clamav_socket = f"tcp:{sock[0]}:{sock[1]}"
                        self._stats["clamav_available"] = True
                        logger.info(f"ClamAV connected via TCP {sock[0]}:{sock[1]}")
                        return True
                elif hasattr(socket, 'AF_UNIX'):
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(2)
                    s.connect(sock)
                    s.send(b"PING\r\n")
                    response = s.recv(1024)
                    s.close()
                    if b"PONG" in response:
                        self._clamav_available = True
                        self._clamav_socket = sock
                        self._stats["clamav_available"] = True
                        logger.info(f"ClamAV connected via socket {sock}")
                        return True
            except (ConnectionRefusedError, FileNotFoundError, OSError, socket.error) as exc:
                logger.warning("File/permission error: %s" % exc)
                continue

        # Try clamscan CLI as fallback
        try:
            result = subprocess.run(["clamscan", "--version"], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                self._clamav_available = True
                self._clamav_socket = "cli"
                self._stats["clamav_available"] = True
                logger.info("ClamAV available via CLI (clamscan)")
                return True
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            pass

        self._clamav_available = False
        self._stats["clamav_available"] = False
        logger.info("ClamAV not available — using built-in YARA rules only")
        return False

    def scan_transfer(self, transfer: FileTransfer, content: bytes = b"") -> FileScanJob:
        """
        Scan a file transfer for malware.

        Args:
            transfer: The file transfer metadata
            content: File content bytes (if available for deep scan)

        Returns:
            FileScanJob with scan results from all available engines
        """
        start = time.monotonic()
        job = FileScanJob(transfer=transfer)

        # Check if file is scannable
        if not _is_scannable(transfer.file_name, transfer.content_type):
            # Still record the transfer but mark as not scanned
            with self._lock:
                self._stats["total_transfers_seen"] += 1
            job.scan_result = ScanResult(
                file_name=transfer.file_name,
                file_type=transfer.file_type,
                file_size=transfer.file_size,
                file_md5="",
                file_sha256="",
                verdict=FileVerdict.UNKNOWN,
                malware_type=MalwareType.NONE,
                confidence=0.0,
                risk_score=0.0,
                matched_rules=["File type not in scan scope"],
                scanned_at=time.time(),
            )
            return job

        #  Engine 1: YARA-like rules (always runs) 
        try:
            scan_result = self._yara_scanner.scan_file(
                file_name=transfer.file_name,
                file_type=transfer.file_type,
                file_size=transfer.file_size,
                content=content,
            )
            job.scan_result = scan_result
            job.scan_engines_used.append(ScanEngine.YARA_RULES.value)
        except Exception as e:
            logger.error(f"YARA scan failed: {e}")

        #  Engine 2: ClamAV (if available) 
        if self._clamav_available and content:
            clam_result = self._clamav_scan(content, transfer.file_name)
            if clam_result:
                job.clamav_result = clam_result
                job.scan_engines_used.append(ScanEngine.CLAMAV.value)

                # If ClamAV finds something YARA missed, upgrade the verdict
                if clam_result.get("infected") and job.scan_result:
                    if job.scan_result.verdict == FileVerdict.CLEAN:
                        job.scan_result.verdict = FileVerdict.MALICIOUS
                        job.scan_result.malware_type = MalwareType.TROJAN
                        job.scan_result.confidence = 0.9
                        job.scan_result.risk_score = 0.85
                        job.scan_result.matched_rules.append(
                            f"ClamAV: {clam_result.get('threat_name', 'unknown')}"
                        )

        #  Auto-response for malicious files 
        if job.scan_result and job.scan_result.verdict == FileVerdict.MALICIOUS:
            job.auto_action = "alerted"
            # Auto-block source IP if risk is very high
            if job.scan_result.risk_score >= 0.8:
                job.auto_action = "quarantined"

        elapsed = (time.monotonic() - start) * 1000
        job.total_scan_time_ms = elapsed

        # Store in history
        with self._lock:
            self._scan_history.append(job)
            if len(self._scan_history) > self._max_history:
                self._scan_history = self._scan_history[-self._max_history:]

            # Update stats
            self._stats["total_transfers_seen"] += 1
            self._stats["files_scanned"] += 1
            v = job.scan_result.verdict.value if job.scan_result else "unknown"
            self._stats["by_verdict"][v] = self._stats["by_verdict"].get(v, 0) + 1
            ext = transfer.file_type.lower()
            self._stats["by_type"][ext] = self._stats["by_type"].get(ext, 0) + 1
            if v == "malicious":
                self._stats["threats_found"] += 1
            elif v == "suspicious":
                self._stats["suspicious_files"] += 1
            else:
                self._stats["clean_files"] += 1
            if job.auto_action in ("blocked", "quarantined"):
                self._stats["blocked_files"] += 1
                self._stats["auto_quarantined"] += 1
            n = self._stats["files_scanned"]
            self._stats["avg_scan_time_ms"] = round(
                self._stats["avg_scan_time_ms"] + (elapsed - self._stats["avg_scan_time_ms"]) / n, 2
            )
            self._stats["last_scan_at"] = time.time()

        return job

    def scan_file_content(self, file_name: str, content: bytes,
                          src_ip: str = "local", dst_ip: str = "local") -> FileScanJob:
        """Scan raw file content (e.g., from disk or API upload)."""
        ext = file_name.rsplit(".", 1)[-1].lower() if "." in file_name else "unknown"
        transfer = FileTransfer(
            transfer_id=f"manual-{int(time.time() * 1000)}",
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=0,
            dst_port=0,
            protocol="manual",
            file_name=file_name,
            file_type=ext,
            file_size=len(content),
            url=f"file:///{file_name}",
            timestamp=time.time(),
            time_human=time.strftime("%H:%M:%S"),
        )
        return self.scan_transfer(transfer, content)

    def _clamav_scan(self, content: bytes, filename: str) -> Optional[dict]:
        """Scan content with ClamAV."""
        if self._clamav_socket == "cli":
            return self._clamav_cli_scan(content, filename)
        elif self._clamav_socket and self._clamav_socket.startswith("tcp:"):
            return self._clamav_daemon_scan(content, filename)
        return None

    def _clamav_daemon_scan(self, content: bytes, filename: str) -> Optional[dict]:
        """Scan using clamd daemon (TCP or Unix socket)."""
        try:
            sock_str = self._clamav_socket
            if sock_str.startswith("tcp:"):
                _, host, port = sock_str.split(":")
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(10)
                s.connect((host, int(port)))
            elif hasattr(socket, 'AF_UNIX'):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(10)
                s.connect(sock_str)

            # INSCAN command: send file size then content
            header = f"INSCAN {len(content)} {filename}\r\n".encode()
            s.send(header)
            s.send(content)

            response = s.recv(4096).decode("utf-8", errors="ignore")
            s.close()

            if "OK" in response:
                return {"infected": False, "status": "clean", "engine": "clamd"}
            elif "FOUND" in response:
                threat = response.strip().split(":", 1)[-1].strip() if ":" in response else "unknown"
                return {"infected": True, "status": "infected", "threat_name": threat, "engine": "clamd"}
        except Exception as e:
            logger.debug(f"clamd scan failed: {e}")
        return None

    def _clamav_cli_scan(self, content: bytes, filename: str) -> Optional[dict]:
        """Scan using clamscan CLI (writes temp file)."""
        import tempfile
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=f"_{filename}") as tmp:
                tmp.write(content)
                tmp_path = tmp.name

            result = subprocess.run(
                ["clamscan", "--no-summary", tmp_path],
                capture_output=True, text=True, timeout=30,
            )

            os.unlink(tmp_path)

            if result.returncode == 0:
                return {"infected": False, "status": "clean", "engine": "clamscan"}
            elif result.returncode == 1:
                threat = result.stdout.strip().split(":")[-1].strip() if result.stdout else "unknown"
                return {"infected": True, "status": "infected", "threat_name": threat, "engine": "clamscan"}
        except Exception as e:
            logger.debug(f"clamscan CLI failed: {e}")
        return None

    def get_history(self, limit: int = 50, verdict_filter: str = "") -> list[dict]:
        """Get scan history, optionally filtered by verdict."""
        with self._lock:
            history = list(self._scan_history)

        if verdict_filter:
            history = [j for j in history if j.scan_result and j.scan_result.verdict.value == verdict_filter]

        return [j.to_dict() for j in history[-limit:]]

    def get_stats(self) -> dict:
        """Get scan statistics."""
        with self._lock:
            return dict(self._stats)

    def get_scannable_extensions(self) -> list[str]:
        """Get list of file extensions that are automatically scanned."""
        return sorted(SCANNABLE_EXTENSIONS)


# Singleton
file_transfer_scanner = FileTransferScanner()
