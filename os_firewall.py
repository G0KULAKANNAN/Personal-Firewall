"""
===============================================================================
FILE: os_firewall.py
PURPOSE: Native Windows Defender Firewall Rule Integration & Persistence.
===============================================================================
This module manages system-level firewall rules using Windows Netsh / WinAPI:
- Adds native OS firewall rules (prefixed with 'CyberWall_Rule_')
- Deletes native OS firewall rules by Rule ID
- Synchronizes SQLite rules with OS Firewall on application startup
- Verifies rule persistence in the Windows Firewall table
===============================================================================
"""

import os
import subprocess
import sys


class OSFirewallManager:
    """Manages system-level OS firewall rules using Windows netsh advfirewall."""

    RULE_PREFIX = "CyberWall_Rule_"

    @classmethod
    def is_windows(cls) -> bool:
        """Check if operating system is Windows."""
        return os.name == 'nt'

    @classmethod
    def _run_netsh(cls, args: list) -> tuple:
        """Helper to run a netsh command safely via subprocess."""
        if not cls.is_windows():
            return False, "OS Firewall persistence is currently supported on Windows."

        cmd = ["netsh", "advfirewall", "firewall"] + args
        try:
            startupinfo = None
            if hasattr(subprocess, 'STARTUPINFO'):
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=10,
                startupinfo=startupinfo
            )
            return (result.returncode == 0), result.stdout + result.stderr
        except Exception as e:
            return False, str(e)

    @classmethod
    def add_os_rule(cls, rule_id: int, rule_type: str, target_type: str,
                    target_value: str, direction: str = "BOTH") -> bool:
        """
        Add a native rule to Windows Defender Firewall.
        :param rule_id: Internal rule ID integer
        :param rule_type: 'ALLOW' or 'BLOCK'
        :param target_type: 'IP', 'PORT', or 'PROTOCOL'
        :param target_value: IP string, Port number, or Protocol name
        :param direction: 'IN', 'OUT', or 'BOTH'
        """
        if not cls.is_windows():
            return True

        rule_name = f"{cls.RULE_PREFIX}{rule_id}"
        action = "block" if rule_type.upper() == "BLOCK" else "allow"
        
        # Directions to apply
        dirs = []
        dir_upper = direction.upper()
        if dir_upper in ["IN", "BOTH"]:
            dirs.append("in")
        if dir_upper in ["OUT", "BOTH"]:
            dirs.append("out")

        success_all = True
        target_type_upper = target_type.upper()
        val_upper = target_value.strip().upper()

        for d in dirs:
            rule_suffix = f"_{d.upper()}"
            full_rule_name = f"{rule_name}{rule_suffix}"

            if target_type_upper == "IP":
                # Remote IP filtering
                args = ["add", "rule", f"name={full_rule_name}", f"dir={d}", f"action={action}", f"remoteip={target_value}", "enable=yes"]
                ok, output = cls._run_netsh(args)
                if not ok:
                    print(f"[OSFirewallManager] Failed to add IP rule {full_rule_name}: {output}")
                    success_all = False

            elif target_type_upper == "PORT":
                port_val = val_upper
                # Set port filter depending on direction
                port_arg = f"localport={port_val}" if d == "in" else f"remoteport={port_val}"

                # TCP port rule
                tcp_args = ["add", "rule", f"name={full_rule_name}_TCP", f"dir={d}", f"action={action}", "protocol=TCP", port_arg, "enable=yes"]
                ok_tcp, out_tcp = cls._run_netsh(tcp_args)

                # UDP port rule
                udp_args = ["add", "rule", f"name={full_rule_name}_UDP", f"dir={d}", f"action={action}", "protocol=UDP", port_arg, "enable=yes"]
                ok_udp, out_udp = cls._run_netsh(udp_args)

                if not (ok_tcp and ok_udp):
                    print(f"[OSFirewallManager] Failed to add Port rule {full_rule_name}: {out_tcp} {out_udp}")
                    success_all = False

            elif target_type_upper == "PROTOCOL":
                if val_upper == "ICMP":
                    args = ["add", "rule", f"name={full_rule_name}", f"dir={d}", f"action={action}", "protocol=icmpv4", "enable=yes"]
                    ok, output = cls._run_netsh(args)
                    if not ok:
                        success_all = False
                elif val_upper in ["TCP", "UDP"]:
                    args = ["add", "rule", f"name={full_rule_name}", f"dir={d}", f"action={action}", f"protocol={val_upper.lower()}", "enable=yes"]
                    ok, output = cls._run_netsh(args)
                    if not ok:
                        success_all = False
                elif val_upper == "HTTP":
                    port_arg = "localport=80" if d == "in" else "remoteport=80"
                    args = ["add", "rule", f"name={full_rule_name}", f"dir={d}", f"action={action}", "protocol=TCP", port_arg, "enable=yes"]
                    ok, output = cls._run_netsh(args)
                    if not ok:
                        success_all = False
                elif val_upper == "HTTPS":
                    port_arg = "localport=443" if d == "in" else "remoteport=443"
                    args = ["add", "rule", f"name={full_rule_name}", f"dir={d}", f"action={action}", "protocol=TCP", port_arg, "enable=yes"]
                    ok, output = cls._run_netsh(args)
                    if not ok:
                        success_all = False
                elif val_upper == "DNS":
                    port_arg = "localport=53" if d == "in" else "remoteport=53"
                    tcp_args = ["add", "rule", f"name={full_rule_name}_TCP", f"dir={d}", f"action={action}", "protocol=TCP", port_arg, "enable=yes"]
                    udp_args = ["add", "rule", f"name={full_rule_name}_UDP", f"dir={d}", f"action={action}", "protocol=UDP", port_arg, "enable=yes"]
                    ok1, _ = cls._run_netsh(tcp_args)
                    ok2, _ = cls._run_netsh(udp_args)
                    if not (ok1 and ok2):
                        success_all = False

        return success_all

    @classmethod
    def delete_os_rule(cls, rule_id: int) -> bool:
        """Delete native Windows Firewall rules associated with rule_id."""
        if not cls.is_windows():
            return True

        rule_name = f"{cls.RULE_PREFIX}{rule_id}"
        # Delete rules matching base name prefix and directional variants
        ok_base, _ = cls._run_netsh(["delete", "rule", f"name={rule_name}"])
        
        for d in ["IN", "OUT"]:
            cls._run_netsh(["delete", "rule", f"name={rule_name}_{d}"])
            cls._run_netsh(["delete", "rule", f"name={rule_name}_{d}_TCP"])
            cls._run_netsh(["delete", "rule", f"name={rule_name}_{d}_UDP"])

        return True

    @classmethod
    def verify_os_rule_exists(cls, rule_id: int) -> bool:
        """Check if Windows Firewall actually contains the specified rule ID."""
        if not cls.is_windows():
            return True

        rule_name = f"{cls.RULE_PREFIX}{rule_id}"
        ok, output = cls._run_netsh(["show", "rule", f"name={rule_name}"])
        if ok and "No rules match" not in output:
            return True

        for d in ["IN", "OUT"]:
            for proto_suffix in ["", "_TCP", "_UDP"]:
                check_name = f"{rule_name}_{d}{proto_suffix}"
                ok_dir, out_dir = cls._run_netsh(["show", "rule", f"name={check_name}"])
                if ok_dir and "No rules match" not in out_dir:
                    return True
        return False

    @classmethod
    def sync_os_rules(cls, db_rules: list):
        """
        Synchronize application SQLite database rules with system OS Firewall rules.
        Ensures all DB rules are present in Windows Defender Firewall.
        """
        if not cls.is_windows():
            return

        print("[OSFirewallManager] Synchronizing application rules with Windows Defender Firewall...")
        for rule in db_rules:
            rule_id = rule['id']
            # Re-apply OS firewall rule if not present
            if not cls.verify_os_rule_exists(rule_id):
                cls.add_os_rule(
                    rule_id=rule['id'],
                    rule_type=rule['rule_type'],
                    target_type=rule['target_type'],
                    target_value=rule['target_value'],
                    direction=rule.get('direction', 'BOTH')
                )
