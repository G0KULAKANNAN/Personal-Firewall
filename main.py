"""
===============================================================================
FILE: main.py
PURPOSE: Primary Application Entry Point & UAC Privilege Escalator.
===============================================================================
This is the execution entry point for the Personal Firewall project:
1. Verifies Administrator / Root system privileges (prompts Windows UAC escalation)
2. Verifies filesystem directory requirements
3. Populates initial sample firewall rules into database on first run
4. Instantiates and launches the Cyberpunk Desktop GUI application
===============================================================================
"""

import sys
import os
import ctypes
from config import APP_TITLE, DATABASE_PATH
from utils import is_admin
from database import DatabaseManager


def main():
    """Application initialization and main event loop runner."""
    print("=================================================================")
    print(f"       STARTING {APP_TITLE.upper()}")
    print("=================================================================")

    # Check for Admin Privileges on Windows
    if os.name == 'nt' and not is_admin():
        print("[Notice] Requesting Administrator UAC Escalation for Packet Capture...")
        try:
            # Re-launch current script with runas admin prompt
            ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, " ".join(sys.argv), None, 1
            )
            sys.exit(0)
        except Exception as e:
            print(f"[Warning] Admin escalation failed: {e}. Starting in passive mode...")

    # Initialize Database
    db = DatabaseManager()

    # Import & Launch Cyberpunk GUI
    from gui import CyberpunkFirewallGUI
    app = CyberpunkFirewallGUI()
    app.run()


if __name__ == "__main__":
    main()
