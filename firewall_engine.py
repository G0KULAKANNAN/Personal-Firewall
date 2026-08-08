"""
===============================================================================
FILE: firewall_engine.py
PURPOSE: Firewall Engine Orchestrator & Alert Controller.
===============================================================================
This central manager integrates all system modules:
- Starts & stops background threads (Capture, Logger, Stats)
- Consumes packet events queue and routes to statistics & logging engines
- Evaluates security conditions and triggers real-time UI popup alerts:
  1. Unknown External IP detected
  2. Blocked Connection Attempted
  3. High Traffic Spike (PPM threshold exceeded)
===============================================================================
"""

import threading
import queue
import time
from config import CYBERPUNK_THEME, HIGH_TRAFFIC_PPM_THRESHOLD, UNKNOWN_IP_ALERT_ENABLED
from utils import is_private_ip
from database import DatabaseManager
from rules import RuleEngine
from packet_filter import PacketFilter
from packet_capture import PacketCaptureThread
from logger import LoggerSystem
from statistics import StatisticsEngine


class FirewallEngine:
    """Core controller governing network capture, filtering, logging, and security alerts."""

    def __init__(self, alert_callback=None, packet_ui_callback=None):
        self.alert_callback = alert_callback          # GUI popup callback function
        self.packet_ui_callback = packet_ui_callback  # GUI live table update callback

        self.db = DatabaseManager()
        self.rule_engine = RuleEngine()
        self.packet_filter = PacketFilter(self.rule_engine)
        self.stats = StatisticsEngine()

        # Thread Queues
        self.packet_queue = queue.Queue()
        self.log_queue = queue.Queue()

        # Subsystems
        self.capture_thread = None
        self.logger_system = LoggerSystem(self.log_queue)

        # Execution State
        self.is_running = False
        self.consumer_thread = None

        # Alert Rate Limiting Cache (prevents popup flooding)
        self.last_alert_time = {}

    def start(self, interface: str = None):
        """Start firewall protection engine and background workers."""
        if self.is_running:
            return

        self.is_running = True

        # 1. Start Async Logger System Thread
        if not self.logger_system.is_alive():
            self.logger_system = LoggerSystem(self.log_queue)
            self.logger_system.start()

        # 2. Start Packet Capture Worker Thread
        self.capture_thread = PacketCaptureThread(
            packet_queue=self.packet_queue,
            packet_filter=self.packet_filter,
            interface=interface
        )
        self.capture_thread.start()

        # 3. Start Queue Event Consumer Worker Thread
        self.consumer_thread = threading.Thread(target=self._process_queue_events, daemon=True)
        self.consumer_thread.start()

    def stop(self):
        """Gracefully shutdown firewall engine threads."""
        if not self.is_running:
            return

        self.is_running = False

        if self.capture_thread:
            self.capture_thread.stop()

        if self.logger_system:
            self.logger_system.stop()

    def get_capture_mode(self) -> str:
        """Return active capture mode name (e.g. PyDivert, Scapy, Raw Socket)."""
        if self.capture_thread:
            return self.capture_thread.capture_mode
        return "INACTIVE"

    def _process_queue_events(self):
        """Background thread taking packets from packet_queue and forwarding to stats, logging, and alerts."""
        while self.is_running:
            try:
                packet_dict = self.packet_queue.get(timeout=0.5)
                if packet_dict is None:
                    continue

                # 1. Update Statistics Engine Metrics
                self.stats.process_packet(packet_dict)

                # 2. Push to Async Logger System Queue
                self.log_queue.put(packet_dict)

                # 3. Security Alert Threshold Checks
                self._check_security_alerts(packet_dict)

                # 4. Notify GUI live packet table if subscriber exists
                if self.packet_ui_callback:
                    self.packet_ui_callback(packet_dict)

                self.packet_queue.task_done()

            except queue.Empty:
                continue
            except Exception as e:
                print(f"[FirewallEngine] Event processing error: {e}")

    def _check_security_alerts(self, packet_dict: dict):
        """Evaluate packet event against security alert rules."""
        if not self.alert_callback:
            return

        now = time.time()
        action = packet_dict.get("action")
        src_ip = packet_dict.get("src_ip")
        reason = packet_dict.get("reason")
        direction = packet_dict.get("direction")

        # Alert Type 1: Blocked Connection Attempted
        if action == "BLOCK":
            key = f"BLOCK_{src_ip}"
            if now - self.last_alert_time.get(key, 0) > 10.0:  # 10s cooldown
                self.last_alert_time[key] = now
                self.alert_callback(
                    title="SECURITY ALERT: CONNECTION BLOCKED",
                    message=f"Blocked traffic from {src_ip}\nProtocol: {packet_dict.get('protocol')}\nReason: {reason}",
                    severity="HIGH"
                )

        # Alert Type 2: Unknown Incoming IP Detected
        elif UNKNOWN_IP_ALERT_ENABLED and direction == "IN" and not is_private_ip(src_ip):
            key = f"UNKNOWN_{src_ip}"
            if now - self.last_alert_time.get(key, 0) > 30.0:  # 30s cooldown
                self.last_alert_time[key] = now
                self.alert_callback(
                    title="NOTICE: UNKNOWN INCOMING TRAFFIC",
                    message=f"Incoming packet from public IP: {src_ip}\nProtocol: {packet_dict.get('protocol')}",
                    severity="MEDIUM"
                )

        # Alert Type 3: High Traffic Volume Exceeded (PPM Spike)
        current_ppm = self.stats.get_ppm()
        if current_ppm > HIGH_TRAFFIC_PPM_THRESHOLD:
            key = "HIGH_TRAFFIC_SPIKE"
            if now - self.last_alert_time.get(key, 0) > 60.0:  # 60s cooldown
                self.last_alert_time[key] = now
                self.alert_callback(
                    title="WARNING: HIGH TRAFFIC VOLUME DETECTED",
                    message=f"Traffic spike detected! Current rate: {current_ppm} packets/min.",
                    severity="HIGH"
                )
