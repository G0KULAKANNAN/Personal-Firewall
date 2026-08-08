"""
===============================================================================
FILE: rules.py
PURPOSE: Firewall Rules Engine & Decision Evaluator.
===============================================================================
This module manages active security rules:
- IP Allow/Block rules
- Port Allow/Block rules (TCP/UDP)
- Protocol Allow/Block rules (ICMP, TCP, UDP, DNS, HTTP, HTTPS)
- Temporary rules with automatic TTL expiration
- In-memory fast cache for high-throughput packet evaluation
===============================================================================
"""

import time
import threading
from datetime import datetime, timedelta
from database import DatabaseManager
from os_firewall import OSFirewallManager


class RuleEngine:
    """Manages creation, deletion, expiration, and evaluation of Firewall Rules."""

    def __init__(self):
        self.db = DatabaseManager()
        self.lock = threading.Lock()
        self.rules_cache = []
        self.reload_rules()

    def reload_rules(self):
        """Fetch all active rules from SQLite database into memory cache and sync OS rules."""
        with self.lock:
            # First purge expired temporary rules from DB
            self._cleanup_expired_temporary_rules()
            rows = self.db.execute_query("SELECT * FROM Rules ORDER BY id DESC")
            self.rules_cache = rows
            # Synchronize active rules with OS-level firewall
            OSFirewallManager.sync_os_rules(self.rules_cache)

    def _cleanup_expired_temporary_rules(self):
        """Remove temporary rules whose duration has expired."""
        now = datetime.now()
        # Find temporary rules
        temp_rules = self.db.execute_query("SELECT * FROM Rules WHERE is_temporary = 1")
        for rule in temp_rules:
            created_at_str = rule['created_at']
            duration = rule['duration_seconds']
            try:
                created_at = datetime.strptime(created_at_str, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue

            if now > (created_at + timedelta(seconds=duration)):
                # Remove from OS firewall
                OSFirewallManager.delete_os_rule(rule['id'])
                self.db.execute_non_query("DELETE FROM Rules WHERE id = ?", (rule['id'],))

    def add_rule(self, rule_type: str, target_type: str, target_value: str,
                 direction: str = "BOTH", is_temporary: bool = False, duration_seconds: int = 0) -> int:
        """
        Add a new firewall rule to database, apply to OS kernel firewall, and reload memory cache.
        :param rule_type: 'ALLOW' or 'BLOCK'
        :param target_type: 'IP', 'PORT', or 'PROTOCOL'
        :param target_value: e.g. '192.168.1.100', '80', 'ICMP'
        :param direction: 'IN', 'OUT', or 'BOTH'
        :param is_temporary: Boolean flag for temporary TTL rule
        :param duration_seconds: Seconds after which rule expires
        """
        rule_type = rule_type.upper()
        target_type = target_type.upper()
        target_value = target_value.strip().upper() if target_type == "PROTOCOL" else target_value.strip()
        direction = direction.upper()

        query = """
            INSERT INTO Rules (rule_type, target_type, target_value, direction, is_temporary, duration_seconds)
            VALUES (?, ?, ?, ?, ?, ?);
        """
        rule_id = self.db.execute_non_query(query, (
            rule_type, target_type, target_value, direction,
            1 if is_temporary else 0, duration_seconds
        ))

        # Also populate Blocked_IPs or Allowed_IPs helper tables if target_type is IP
        if target_type == "IP":
            if rule_type == "BLOCK":
                self.db.execute_non_query(
                    "INSERT OR REPLACE INTO Blocked_IPs (ip_address, reason) VALUES (?, ?)",
                    (target_value, f"Firewall Rule #{rule_id}")
                )
            elif rule_type == "ALLOW":
                self.db.execute_non_query(
                    "INSERT OR REPLACE INTO Allowed_IPs (ip_address, notes) VALUES (?, ?)",
                    (target_value, f"Firewall Rule #{rule_id}")
                )

        # Apply OS-Level Firewall Rule (Windows Defender Firewall persistence)
        OSFirewallManager.add_os_rule(
            rule_id=rule_id,
            rule_type=rule_type,
            target_type=target_type,
            target_value=target_value,
            direction=direction
        )

        self.reload_rules()
        return rule_id

    def delete_rule(self, rule_id: int):
        """Remove a firewall rule by ID from database and OS kernel firewall."""
        # Fetch target info before delete to clean Blocked/Allowed tables
        rows = self.db.execute_query("SELECT * FROM Rules WHERE id = ?", (rule_id,))
        if rows:
            rule = rows[0]
            if rule['target_type'] == 'IP':
                if rule['rule_type'] == 'BLOCK':
                    self.db.execute_non_query("DELETE FROM Blocked_IPs WHERE ip_address = ?", (rule['target_value'],))
                elif rule['rule_type'] == 'ALLOW':
                    self.db.execute_non_query("DELETE FROM Allowed_IPs WHERE ip_address = ?", (rule['target_value'],))

        # Delete rule from OS-level firewall
        OSFirewallManager.delete_os_rule(rule_id)

        self.db.execute_non_query("DELETE FROM Rules WHERE id = ?", (rule_id,))
        self.reload_rules()

    def get_all_rules(self) -> list:
        """Return list of active rules from cache."""
        self._cleanup_expired_temporary_rules()
        return self.rules_cache

    def evaluate_packet(self, src_ip: str, dst_ip: str, src_port: int, dst_port: int,
                        protocol: str, direction: str = "IN") -> tuple:
        """
        Evaluate packet header against active rule set.
        Returns tuple: (action, reason) where action is 'ALLOW' or 'BLOCK'.
        Rule Matching Order:
        1. Explicit BLOCK rules take priority over ALLOW.
        2. Explicit ALLOW rules matched next.
        3. If unmatched, default action is ALLOW.
        """
        protocol = protocol.upper()
        
        # Check against active rules cache
        with self.lock:
            # Phase 1: Check BLOCK Rules
            for rule in self.rules_cache:
                if rule['rule_type'] != 'BLOCK':
                    continue
                if rule['direction'] != 'BOTH' and rule['direction'] != direction:
                    continue

                # Match IP Block
                if rule['target_type'] == 'IP':
                    if rule['target_value'] == src_ip or rule['target_value'] == dst_ip:
                        return "BLOCK", f"Rule #{rule['id']}: Block IP {rule['target_value']}"

                # Match Port Block
                elif rule['target_type'] == 'PORT':
                    try:
                        target_port = int(rule['target_value'])
                        if src_port == target_port or dst_port == target_port:
                            return "BLOCK", f"Rule #{rule['id']}: Block Port {target_port}"
                    except ValueError:
                        pass

                # Match Protocol Block
                elif rule['target_type'] == 'PROTOCOL':
                    target_proto = rule['target_value'].upper()
                    if target_proto == protocol or (target_proto in ["HTTP", "HTTPS", "DNS"] and protocol in [target_proto, "TCP", "UDP"]):
                        return "BLOCK", f"Rule #{rule['id']}: Block Protocol {target_proto}"

            # Phase 2: Check ALLOW Rules
            for rule in self.rules_cache:
                if rule['rule_type'] != 'ALLOW':
                    continue
                if rule['direction'] != 'BOTH' and rule['direction'] != direction:
                    continue

                if rule['target_type'] == 'IP':
                    if rule['target_value'] == src_ip or rule['target_value'] == dst_ip:
                        return "ALLOW", f"Rule #{rule['id']}: Allow IP {rule['target_value']}"

                elif rule['target_type'] == 'PORT':
                    try:
                        target_port = int(rule['target_value'])
                        if src_port == target_port or dst_port == target_port:
                            return "ALLOW", f"Rule #{rule['id']}: Allow Port {target_port}"
                    except ValueError:
                        pass

                elif rule['target_type'] == 'PROTOCOL':
                    if rule['target_value'].upper() == protocol:
                        return "ALLOW", f"Rule #{rule['id']}: Allow Protocol {protocol}"

        # Default Policy: Allow network traffic if no explicit block matches
        return "ALLOW", "Default Policy: Safe Traffic"
