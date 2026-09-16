"""Packet Capture Rate Limiter — prevents network congestion during live capture.

Provides configurable:
  - Max packets-per-second (PPS) limit
  - Max bandwidth (bytes/sec) limit
  - Burst tolerance (allows short spikes above the limit)
  - Adaptive mode (auto-adjusts limits based on system load)

When limits are exceeded, packets are:
  1. Counted as "dropped" (never processed)
  2. Optionally sampled (every Nth packet kept)
  3. Stats tracked for monitoring
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional
import logging

logger = logging.getLogger(__name__)


@dataclass
class RateLimitConfig:
    """Configuration for capture rate limiting."""
    # Packets per second limit (0 = unlimited)
    max_pps: int = 0
    # Bytes per second limit (0 = unlimited)
    max_bandwidth_bps: int = 0
    # Burst tolerance: allow up to this many packets above PPS limit in a 1-second window
    burst_allowance: int = 50
    # Sampling rate: keep 1 out of N packets when rate-limited (1 = keep all, 0 = drop all)
    sample_rate: int = 1
    # Adaptive mode: auto-adjust limits based on system load
    adaptive: bool = False
    # Max CPU usage before throttling kicks in (adaptive mode only)
    max_cpu_percent: float = 80.0

    def to_dict(self) -> dict:
        return {
            "max_pps": self.max_pps,
            "max_bandwidth_bps": self.max_bandwidth_bps,
            "burst_allowance": self.burst_allowance,
            "sample_rate": self.sample_rate,
            "adaptive": self.adaptive,
            "max_cpu_percent": self.max_cpu_percent,
        }


@dataclass
class RateLimitStats:
    """Statistics for rate limiting."""
    packets_seen: int = 0
    packets_allowed: int = 0
    packets_dropped: int = 0
    packets_sampled: int = 0
    bytes_seen: int = 0
    bytes_allowed: int = 0
    bytes_dropped: int = 0
    current_pps: float = 0.0
    current_bps: float = 0.0
    pps_limit_hit: int = 0
    bandwidth_limit_hit: int = 0
    adaptive_throttle_events: int = 0

    def to_dict(self) -> dict:
        return {
            "packets_seen": self.packets_seen,
            "packets_allowed": self.packets_allowed,
            "packets_dropped": self.packets_dropped,
            "packets_sampled": self.packets_sampled,
            "drop_rate_percent": round(
                self.packets_dropped / max(self.packets_seen, 1) * 100, 1
            ),
            "bytes_seen": self.bytes_seen,
            "bytes_allowed": self.bytes_allowed,
            "bytes_dropped": self.bytes_dropped,
            "current_pps": round(self.current_pps, 1),
            "current_bps": round(self.current_bps, 1),
            "current_bandwidth_mbps": round(self.current_bps * 8 / 1_000_000, 2),
            "pps_limit_hit": self.pps_limit_hit,
            "bandwidth_limit_hit": self.bandwidth_limit_hit,
            "adaptive_throttle_events": self.adaptive_throttle_events,
        }


class CaptureRateLimiter:
    """Rate limiter for packet capture.

    Tracks packets and bytes in sliding time windows and enforces
    configurable PPS and bandwidth limits. Packets exceeding limits
    are dropped or sampled.

    Thread-safe: uses a lock for concurrent capture threads.
    """

    # Sliding window size in seconds
    WINDOW_SIZE = 1.0

    def __init__(self, config: Optional[RateLimitConfig] = None):
        self._config = config or RateLimitConfig()
        self._stats = RateLimitStats()
        self._lock = threading.Lock()

        # Sliding window tracking: (timestamp, byte_count)
        self._pps_window: deque = deque()
        self._bps_window: deque = deque()

        # Burst tracking
        self._burst_count = 0
        self._burst_window_start = time.time()

        # Sampling counter
        self._sample_counter = 0

    @property
    def config(self) -> RateLimitConfig:
        return self._config

    @property
    def stats(self) -> RateLimitStats:
        with self._lock:
            self._update_rates()
            return self._stats

    def update_config(self, **kwargs) -> dict:
        """Update rate limit configuration at runtime."""
        with self._lock:
            for key, value in kwargs.items():
                if hasattr(self._config, key):
                    setattr(self._config, key, value)
            return self._config.to_dict()

    def should_allow(self, packet_bytes: int) -> bool:
        """Check if a packet should be allowed through.

        Args:
            packet_bytes: Size of the packet in bytes

        Returns:
            True if packet should be processed, False if it should be dropped
        """
        now = time.time()

        with self._lock:
            self._stats.packets_seen += 1
            self._stats.bytes_seen += packet_bytes

            # No limits configured — allow everything
            if self._config.max_pps <= 0 and self._config.max_bandwidth_bps <= 0:
                self._stats.packets_allowed += 1
                self._stats.bytes_allowed += packet_bytes
                self._record_packet(now, packet_bytes)
                return True

            # Clean old entries from sliding windows
            self._clean_window(now)

            # Check PPS limit
            if self._config.max_pps > 0:
                current_pps = len(self._pps_window)
                if current_pps >= self._config.max_pps:
                    # Check burst tolerance
                    burst_elapsed = now - self._burst_window_start
                    if burst_elapsed >= 1.0:
                        # Reset burst window
                        self._burst_count = 0
                        self._burst_window_start = now

                    if self._burst_count < self._config.burst_allowance:
                        self._burst_count += 1
                        # Allow through (burst tolerance)
                    else:
                        self._stats.packets_dropped += 1
                        self._stats.bytes_dropped += packet_bytes
                        self._stats.pps_limit_hit += 1

                        # Sampling: keep every Nth packet even when rate-limited
                        if self._config.sample_rate > 1:
                            self._sample_counter += 1
                            if self._sample_counter % self._config.sample_rate == 0:
                                self._stats.packets_sampled += 1
                                self._stats.packets_allowed += 1
                                self._stats.bytes_allowed += packet_bytes
                                self._record_packet(now, packet_bytes)
                                return True

                        return False

            # Check bandwidth limit
            if self._config.max_bandwidth_bps > 0:
                current_bps = self._bps_window[-1][1] if self._bps_window else 0
                # Calculate bytes in current window
                window_bytes = sum(b for _, b in self._bps_window)
                # Estimate current bandwidth (bytes in 1-second window)
                if self._bps_window:
                    window_start = self._bps_window[0][0]
                    window_duration = max(now - window_start, 0.001)
                    estimated_bps = window_bytes / window_duration
                else:
                    estimated_bps = 0

                if estimated_bps + packet_bytes > self._config.max_bandwidth_bps:
                    self._stats.packets_dropped += 1
                    self._stats.bytes_dropped += packet_bytes
                    self._stats.bandwidth_limit_hit += 1
                    return False

            # Adaptive mode: check CPU usage
            if self._config.adaptive:
                try:
                    import psutil
                    cpu = psutil.cpu_percent(interval=0)
                    if cpu > self._config.max_cpu_percent:
                        self._stats.adaptive_throttle_events += 1
                        self._stats.packets_dropped += 1
                        self._stats.bytes_dropped += packet_bytes
                        return False
                except ImportError as exc:
                    logger.debug("Optional dependency not available: %s" % exc)
                    pass  # psutil not available, skip adaptive

            # Allow the packet
            self._stats.packets_allowed += 1
            self._stats.bytes_allowed += packet_bytes
            self._record_packet(now, packet_bytes)
            return True

    def _record_packet(self, now: float, packet_bytes: int):
        """Record packet in sliding windows."""
        self._pps_window.append((now, packet_bytes))
        self._bps_window.append((now, packet_bytes))

    def _clean_window(self, now: float):
        """Remove entries older than WINDOW_SIZE from sliding windows."""
        cutoff = now - self.WINDOW_SIZE
        while self._pps_window and self._pps_window[0][0] < cutoff:
            self._pps_window.popleft()
        while self._bps_window and self._bps_window[0][0] < cutoff:
            self._bps_window.popleft()

    def _update_rates(self):
        """Update current PPS and BPS from sliding windows."""
        now = time.time()
        self._clean_window(now)

        if self._pps_window:
            self._stats.current_pps = len(self._pps_window)
        else:
            self._stats.current_pps = 0

        if self._bps_window:
            window_bytes = sum(b for _, b in self._bps_window)
            window_start = self._bps_window[0][0]
            duration = max(now - window_start, 0.001)
            self._stats.current_bps = window_bytes / duration
        else:
            self._stats.current_bps = 0

    def reset(self):
        """Reset all stats and windows."""
        with self._lock:
            self._stats = RateLimitStats()
            self._pps_window.clear()
            self._bps_window.clear()
            self._burst_count = 0
            self._burst_window_start = time.time()
            self._sample_counter = 0


#  Preset Configurations 

def preset_conservative() -> RateLimitConfig:
    """Conservative: 1000 PPS, 10 MB/s — safe for production."""
    return RateLimitConfig(
        max_pps=1000,
        max_bandwidth_bps=10 * 1024 * 1024,
        burst_allowance=100,
        sample_rate=1,
    )

def preset_balanced() -> RateLimitConfig:
    """Balanced: 5000 PPS, 50 MB/s — good for development."""
    return RateLimitConfig(
        max_pps=5000,
        max_bandwidth_bps=50 * 1024 * 1024,
        burst_allowance=200,
        sample_rate=1,
    )

def preset_aggressive() -> RateLimitConfig:
    """Aggressive: 50000 PPS, 500 MB/s — for high-speed networks."""
    return RateLimitConfig(
        max_pps=50000,
        max_bandwidth_bps=500 * 1024 * 1024,
        burst_allowance=500,
        sample_rate=5,
    )

def preset_unlimited() -> RateLimitConfig:
    """No limits — use with caution."""
    return RateLimitConfig(max_pps=0, max_bandwidth_bps=0)


# Singleton
capture_rate_limiter = CaptureRateLimiter()
