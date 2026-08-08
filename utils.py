"""
===============================================================================
FILE: utils.py
PURPOSE: Utility Helper Module for Network & System Diagnostics.
===============================================================================
This module provides operational support functions:
- IPv4 & Port validation algorithms
- Protocol & Service Port resolution helpers
- System privilege verification (Administrator check)
- Network interface enumeration via psutil
- Data rate & packet byte size formatting
===============================================================================
"""

import ipaddress
import socket
import os
import sys
import ctypes
import psutil
from config import PROTOCOL_MAP, KNOWN_PORTS


def is_valid_ip(ip_str: str) -> bool:
    """Validate if a given string is a valid IPv4 address."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        ipaddress.IPv4Address(ip_str.strip())
        return True
    except ValueError:
        return False


def is_valid_port(port: int or str) -> bool:
    """Validate if a given value is a valid TCP/UDP port number (1 - 65535)."""
    try:
        port_num = int(port)
        return 1 <= port_num <= 65535
    except (ValueError, TypeError):
        return False


def is_admin() -> bool:
    """
    Check if the current process is running with Administrator / Root privileges.
    Required for WinDivert packet interception and raw socket capture.
    """
    try:
        if os.name == 'nt':
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            return os.geteuid() == 0
    except Exception:
        return False


def get_local_ip() -> str:
    """Determine the primary local IPv4 address of the active network interface."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Does not send actual packets, used to select routing interface
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = '127.0.0.1'
    finally:
        s.close()
    return local_ip


def get_network_interfaces() -> list:
    """
    Retrieve active system network interface names and IP addresses using psutil.
    Returns a list of dicts containing interface metadata.
    """
    interfaces = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    for iface_name, addr_list in addrs.items():
        is_up = stats[iface_name].isup if iface_name in stats else False
        ip_addr = None
        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ip_addr = addr.address
                break
        if ip_addr and is_up:
            interfaces.append({
                "name": iface_name,
                "ip": ip_addr,
                "is_up": is_up
            })
    return interfaces


def resolve_protocol_name(proto_val: int or str) -> str:
    """Convert numerical protocol identifier or string to standard uppercase protocol name."""
    if isinstance(proto_val, int):
        return PROTOCOL_MAP.get(proto_val, f"PROTO-{proto_val}")
    if isinstance(proto_val, str):
        val_str = proto_val.strip().upper()
        if val_str.isdigit():
            return PROTOCOL_MAP.get(int(val_str), f"PROTO-{val_str}")
        return val_str
    return "UNKNOWN"


def resolve_service(port: int, protocol: str = "TCP") -> str:
    """Identify well-known network service by port number."""
    if port in KNOWN_PORTS:
        return KNOWN_PORTS[port]
    try:
        proto = "tcp" if "TCP" in protocol.upper() else "udp"
        return socket.getservbyport(port, proto).upper()
    except Exception:
        return f"PORT-{port}"


def format_bytes(bytes_count: float or int) -> str:
    """Format raw byte counts into human-readable data units (B, KB, MB, GB)."""
    try:
        count = float(bytes_count)
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if count < 1024.0:
                return f"{count:.2f} {unit}"
            count /= 1024.0
        return f"{count:.2f} PB"
    except Exception:
        return "0.00 B"


def is_private_ip(ip_str: str) -> bool:
    """Check if an IPv4 address belongs to a RFC1918 private / loopback network."""
    if not is_valid_ip(ip_str):
        return False
    try:
        ip_obj = ipaddress.IPv4Address(ip_str.strip())
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        return False
