"""
===============================================================================
FILE: packet_filter.py
PURPOSE: Deep Packet Inspection & Application-Layer Protocol Identifier.
===============================================================================
This module analyzes raw packet attributes and identifies:
- Transport Layer Protocols: TCP, UDP, ICMP
- Application Layer Protocols: DNS (53), HTTP (80), HTTPS (443)
- Directionality (IN vs OUT bound traffic)
- Integrates with RuleEngine to issue ALLOW or BLOCK security decisions
===============================================================================
"""

from utils import get_local_ip, resolve_protocol_name
from rules import RuleEngine


class PacketFilter:
    """Deep Packet Inspector and Policy Decision Point."""

    def __init__(self, rule_engine: RuleEngine = None):
        self.rule_engine = rule_engine if rule_engine else RuleEngine()
        self.local_ip = get_local_ip()

    def update_local_ip(self, ip: str):
        """Update local IP binding if network interface changes."""
        self.local_ip = ip

    def detect_application_protocol(self, protocol_name: str, src_port: int, dst_port: int, payload_snippet: bytes = b"") -> str:
        """
        Refine base protocol (TCP/UDP) into specific Application Layer protocols:
        - DNS (Port 53)
        - HTTP (Port 80 or HTTP/1.x headers)
        - HTTPS (Port 443 or TLS handshake)
        """
        proto = protocol_name.upper()

        if src_port == 53 or dst_port == 53 or proto == "DNS":
            return "DNS"

        if src_port == 80 or dst_port == 80:
            return "HTTP"

        if src_port == 443 or dst_port == 443:
            return "HTTPS"

        # Content inspection on TCP payload bytes if available
        if payload_snippet:
            if b"GET " in payload_snippet or b"POST " in payload_snippet or b"HTTP/1." in payload_snippet:
                return "HTTP"
            if payload_snippet.startswith(b"\x16\x03"):  # TLS Record Header
                return "HTTPS"

        return proto

    def inspect_and_filter(self, raw_packet_dict: dict, is_active_enforcement: bool = False) -> dict:
        """
        Processes normalized raw packet dictionary, performs protocol detection,
        determines direction (IN vs OUT), and evaluates against active firewall rules.
        
        :param raw_packet_dict: Dict containing packet attributes
        :param is_active_enforcement: True if capture backend can actively drop packets (WinDivert), False if passive
        """
        src_ip = raw_packet_dict.get("src_ip", "0.0.0.0")
        dst_ip = raw_packet_dict.get("dst_ip", "0.0.0.0")
        src_port = raw_packet_dict.get("src_port", 0)
        dst_port = raw_packet_dict.get("dst_port", 0)
        raw_proto = raw_packet_dict.get("protocol", "TCP")
        packet_size = raw_packet_dict.get("packet_size", 0)
        payload = raw_packet_dict.get("payload", b"")

        # Resolve Protocol Name
        proto_name = resolve_protocol_name(raw_proto)

        # Refine Application Protocol (DNS, HTTP, HTTPS, TCP, UDP, ICMP)
        refined_protocol = self.detect_application_protocol(proto_name, src_port, dst_port, payload)

        # Determine Traffic Direction
        direction = "OUT" if src_ip == self.local_ip else "IN"

        # Evaluate Security Rule
        action, reason = self.rule_engine.evaluate_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=refined_protocol,
            direction=direction
        )

        # Handle Passive vs Active Enforcement
        if action == "BLOCK":
            if is_active_enforcement:
                final_action = "BLOCKED"
            else:
                final_action = "DETECTED"
                reason = f"[PASSIVE MODE] {reason} (Detection Only)"
        else:
            final_action = "ALLOWED"

        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": refined_protocol,
            "packet_size": packet_size,
            "action": final_action,
            "reason": reason,
            "direction": direction
        }
