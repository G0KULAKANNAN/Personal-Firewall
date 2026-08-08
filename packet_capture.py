"""
===============================================================================
FILE: packet_capture.py
PURPOSE: Multi-Threaded Real-Time Network Packet Interceptor.
===============================================================================
This module captures live network packets using a dual-mode fallback strategy:
1. PyDivert / WinDivert Mode (Active Interception & Direct Dropping on Windows)
2. Scapy Sniffer Mode (Passive Monitoring Fallback)
Converts raw frames into standardized packet dictionaries for filtering.
===============================================================================
"""

import threading
import queue
import time
import socket
from utils import is_admin, resolve_protocol_name
from packet_filter import PacketFilter

# Optional imports with graceful degradation
TRY_PYDIVERT = True
TRY_SCAPY = True

try:
    import pydivert
except ImportError:
    TRY_PYDIVERT = False

try:
    import scapy.all as scapy
except ImportError:
    TRY_SCAPY = False


class PacketCaptureThread(threading.Thread):
    """
    Background worker thread capturing real-time network traffic.
    Pushes processed packet events to a thread-safe Queue.
    """

    def __init__(self, packet_queue: queue.Queue, packet_filter: PacketFilter, interface: str = None):
        super(PacketCaptureThread, self).__init__()
        self.daemon = True
        self.packet_queue = packet_queue
        self.filter = packet_filter
        self.interface = interface
        self.running = False
        self._stop_event = threading.Event()
        self.capture_mode = "NONE"

    def stop(self):
        """Signal capture thread to terminate."""
        self.running = False
        self._stop_event.set()

    def run(self):
        """Main thread loop selecting the best available capture engine."""
        self.running = True
        self._stop_event.clear()

        # Attempt 1: PyDivert (Active WinDivert Kernel Blocking)
        if TRY_PYDIVERT and is_admin():
            try:
                self.capture_mode = "PYDIVERT (ACTIVE BLOCKING)"
                self._run_pydivert()
                return
            except Exception as e:
                print(f"[PacketCapture] PyDivert failed: {e}. Falling back to Scapy...")

        # Attempt 2: Scapy Sniffing (Passive Monitoring)
        if TRY_SCAPY:
            try:
                self.capture_mode = "SCAPY (PASSIVE MONITORING)"
                self._run_scapy()
                return
            except Exception as e:
                print(f"[PacketCapture] Scapy failed: {e}. Falling back to Raw Socket...")

        # Attempt 3: Native Raw Socket Fallback
        self.capture_mode = "RAW SOCKET (BASIC MONITORING)"
        self._run_raw_socket()

    def _run_pydivert(self):
        """Active WinDivert kernel driver packet capture & blocking loop."""
        # WinDivert filter: intercept IPv4 traffic
        filter_str = "ip"
        with pydivert.WinDivert(filter_str) as w:
            while self.running and not self._stop_event.is_set():
                try:
                    packet = w.recv(timeout=1.0)
                    if packet is None:
                        continue

                    # Extract header information
                    src_ip = packet.src_addr
                    dst_ip = packet.dst_addr
                    src_port = packet.src_port if packet.src_port else 0
                    dst_port = packet.dst_port if packet.dst_port else 0
                    protocol = packet.protocol[1] if isinstance(packet.protocol, tuple) else packet.protocol
                    payload = packet.payload if hasattr(packet, 'payload') else b""
                    packet_size = len(packet.raw) if hasattr(packet, 'raw') else 64

                    packet_dict = {
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": src_port,
                        "dst_port": dst_port,
                        "protocol": protocol,
                        "packet_size": packet_size,
                        "payload": payload
                    }

                    # Filter evaluation with active enforcement enabled
                    result = self.filter.inspect_and_filter(packet_dict, is_active_enforcement=True)

                    # Active Blocking Action
                    if result["action"] == "ALLOWED":
                        w.send(packet)  # Forward packet to OS stack
                    else:
                        pass  # Drop packet silently (Firewall Block!)

                    # Push event to UI & Logging Queue
                    self.packet_queue.put(result)

                except Exception as e:
                    if self.running:
                        time.sleep(0.01)

    def _run_scapy(self):
        """Passive Scapy packet sniffer fallback."""
        def scapy_callback(packet):
            if not self.running:
                return

            if packet.haslayer(scapy.IP):
                ip_layer = packet.getlayer(scapy.IP)
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst
                proto_num = ip_layer.proto
                packet_size = len(packet)

                src_port, dst_port = 0, 0
                payload = b""

                if packet.haslayer(scapy.TCP):
                    tcp_layer = packet.getlayer(scapy.TCP)
                    src_port = tcp_layer.sport
                    dst_port = tcp_layer.dport
                    payload = bytes(tcp_layer.payload) if hasattr(tcp_layer, 'payload') else b""
                elif packet.haslayer(scapy.UDP):
                    udp_layer = packet.getlayer(scapy.UDP)
                    src_port = udp_layer.sport
                    dst_port = udp_layer.dport
                    payload = bytes(udp_layer.payload) if hasattr(udp_layer, 'payload') else b""

                packet_dict = {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": proto_num,
                    "packet_size": packet_size,
                    "payload": payload
                }

                # Passive mode: active enforcement is False
                result = self.filter.inspect_and_filter(packet_dict, is_active_enforcement=False)
                self.packet_queue.put(result)

        # Start Scapy Sniffer Loop with short timeout intervals
        while self.running and not self._stop_event.is_set():
            try:
                scapy.sniff(
                    iface=self.interface,
                    prn=scapy_callback,
                    store=False,
                    timeout=1.0
                )
            except Exception as e:
                time.sleep(0.5)

    def _run_raw_socket(self):
        """Native Raw Socket monitoring fallback."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sock.settimeout(1.0)
            sock.bind((self.filter.local_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

            # Promiscuous mode on Windows
            if socket.name == 'nt':
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

            while self.running and not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                    src_ip = addr[0]
                    packet_size = len(data)

                    packet_dict = {
                        "src_ip": src_ip,
                        "dst_ip": self.filter.local_ip,
                        "src_port": 0,
                        "dst_port": 0,
                        "protocol": "IP",
                        "packet_size": packet_size,
                        "payload": data[:50]
                    }
                    # Passive mode: active enforcement is False
                    result = self.filter.inspect_and_filter(packet_dict, is_active_enforcement=False)
                    self.packet_queue.put(result)
                except socket.timeout:
                    continue
                except Exception:
                    time.sleep(0.1)

            if socket.name == 'nt':
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            sock.close()
        except Exception as e:
            print(f"[PacketCapture] Raw Socket initialization failed: {e}")
