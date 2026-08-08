"""
===============================================================================
FILE: config.py
PURPOSE: Central Configuration Module for Personal Firewall Application.
===============================================================================
This module defines application-wide parameters including:
- Cyberpunk UI color palette & design tokens
- File system directory & database paths
- Network protocol & port mappings
- Security alert thresholds
- Application metadata
===============================================================================
"""

import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent
DATABASE_DIR = BASE_DIR / "database"
LOGS_DIR = BASE_DIR / "logs"
EXPORTS_DIR = BASE_DIR / "exports"
ASSETS_DIR = BASE_DIR / "assets"

DATABASE_PATH = DATABASE_DIR / "firewall.db"
TEXT_LOG_PATH = LOGS_DIR / "firewall.log"

# Ensure essential directories exist
for directory in [DATABASE_DIR, LOGS_DIR, EXPORTS_DIR, ASSETS_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Cyberpunk UI Color Palette & Design System
CYBERPUNK_THEME = {
    "bg_dark": "#0d0f18",          # Deep space dark background
    "bg_card": "#161b2e",          # Dark slate container card background
    "bg_card_hover": "#1f2640",    # Slightly lighter slate on hover
    "bg_sidebar": "#0a0c14",       # Sidebar dark accent
    "border_color": "#2a3b5c",     # Subtle cyan-slate border
    
    # Neon Accent Highlights
    "neon_cyan": "#00f3ff",        # Primary action / Allowed indicator
    "neon_pink": "#ff007f",        # Secondary highlight / Alert accent
    "neon_green": "#00ff66",       # Active status / Pass indicator
    "neon_purple": "#b500ff",      # Special feature / Header accent
    "neon_yellow": "#ffe600",      # Warning / Notice accent
    "neon_red": "#ff2a5f",         # Blocked indicator / High severity alert
    
    # Typography Colors
    "text_primary": "#ffffff",     # High contrast body text
    "text_secondary": "#8b9bb4",   # Muted labels / Subheadings
    "text_muted": "#55647b",       # Disabled text / Placeholder
    
    # Font Families
    "font_family_main": "Consolas", # Monospace cyber feel
    "font_family_heading": "Segoe UI"
}

# Network Configuration & Protocol Mappings
PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP"
}

KNOWN_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-Server",
    68: "DHCP-Client",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt"
}

# Security Alert Thresholds
HIGH_TRAFFIC_PPM_THRESHOLD = 300   # Alert if packets per minute exceed 300
UNKNOWN_IP_ALERT_ENABLED = True     # Trigger alert on incoming traffic from external unlisted IPs
DEFAULT_CAPTURE_INTERFACE = None    # None selects default active interface

# Application Metadata
APP_TITLE = "Personal Cyberpunk Firewall v1.0"
APP_AUTHOR = "Senior Cybersecurity Project"
APP_VERSION = "1.0.0"
