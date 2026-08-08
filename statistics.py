"""
===============================================================================
FILE: statistics.py
PURPOSE: Live Traffic Analytics, PPM Calculation & Metrics Engine.
===============================================================================
This module calculates real-time network metrics:
- Packets Per Minute (PPM) rate calculation
- Allowed vs Blocked ratio counter
- Incoming vs Outgoing traffic split
- Protocol distribution (TCP, UDP, ICMP, DNS, HTTP, HTTPS)
- Active TCP/UDP connections scanner via psutil
- Identifies Top Active IP address and Most Used Protocol
===============================================================================
"""

import time
import threading
from collections import Counter, deque
import psutil
from database import DatabaseManager


class StatisticsEngine:
    """Real-time network traffic analytics aggregator."""

    def __init__(self):
        self.lock = threading.Lock()
        self.db = DatabaseManager()

        # Cumulative Metrics
        self.total_packets = 0
        self.total_allowed = 0
        self.total_blocked = 0
        self.total_detected = 0
        self.total_incoming = 0
        self.total_outgoing = 0
        self.total_bytes = 0

        # Frequency Distributions
        self.protocol_counts = Counter()
        self.ip_activity = Counter()

        # Rolling 60-second window for Packets Per Minute (PPM) calculation
        self.packet_timestamps = deque()

    def process_packet(self, packet_dict: dict):
        """Update metrics state with data from processed packet."""
        with self.lock:
            now = time.time()
            self.packet_timestamps.append(now)
            self.total_packets += 1
            self.total_bytes += packet_dict.get("packet_size", 0)

            # Allowed vs Blocked vs Detected
            act = packet_dict.get("action")
            if act == "ALLOWED":
                self.total_allowed += 1
            elif act == "BLOCKED":
                self.total_blocked += 1
            elif act == "DETECTED":
                self.total_detected += 1
            else:
                self.total_allowed += 1

            # Direction split
            if packet_dict.get("direction") == "IN":
                self.total_incoming += 1
                ip_key = packet_dict.get("src_ip")
            else:
                self.total_outgoing += 1
                ip_key = packet_dict.get("dst_ip")

            # Protocol and IP tracking
            proto = packet_dict.get("protocol", "UNKNOWN").upper()
            self.protocol_counts[proto] += 1
            if ip_key:
                self.ip_activity[ip_key] += 1

    def get_ppm(self) -> int:
        """Calculate Packets Per Minute rate using sliding window."""
        with self.lock:
            now = time.time()
            # Evict timestamps older than 60 seconds
            while self.packet_timestamps and (now - self.packet_timestamps[0]) > 60.0:
                self.packet_timestamps.popleft()
            return len(self.packet_timestamps)

    def get_top_active_ip(self) -> str:
        """Return the IP address generating the most network traffic."""
        with self.lock:
            if not self.ip_activity:
                return "N/A"
            return self.ip_activity.most_common(1)[0][0]

    def get_most_used_protocol(self) -> str:
        """Return the most frequent protocol observed."""
        with self.lock:
            if not self.protocol_counts:
                return "N/A"
            return self.protocol_counts.most_common(1)[0][0]

    def get_active_connections_count(self) -> int:
        """Query operating system for active ESTABLISHED network socket connections."""
        try:
            conns = psutil.net_connections(kind='inet')
            established = [c for c in conns if c.status == 'ESTABLISHED']
            return len(established)
        except Exception:
            return 0

    def get_summary(self) -> dict:
        """Return snapshot dictionary of current system metrics for UI display."""
        with self.lock:
            top_ip = self.ip_activity.most_common(1)[0][0] if self.ip_activity else "None"
            top_proto = self.protocol_counts.most_common(1)[0][0] if self.protocol_counts else "None"

            return {
                "ppm": self.get_ppm(),
                "total_packets": self.total_packets,
                "total_allowed": self.total_allowed,
                "total_blocked": self.total_blocked,
                "total_detected": self.total_detected,
                "total_incoming": self.total_incoming,
                "total_outgoing": self.total_outgoing,
                "total_bytes": self.total_bytes,
                "top_active_ip": top_ip,
                "most_used_protocol": top_proto,
                "active_connections": self.get_active_connections_count(),
                "protocol_distribution": dict(self.protocol_counts)
            }

    def save_snapshot_to_db(self):
        """Save a periodic statistics snapshot into SQLite Database."""
        summary = self.get_summary()
        query = """
            INSERT INTO Statistics (ppm, total_allowed, total_blocked, top_active_ip)
            VALUES (?, ?, ?, ?);
        """
        self.db.execute_non_query(query, (
            summary["ppm"],
            summary["total_allowed"],
            summary["total_blocked"],
            summary["top_active_ip"]
        ))
