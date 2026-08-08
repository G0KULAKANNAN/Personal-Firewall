"""
===============================================================================
FILE: database.py
PURPOSE: SQLite Database Interface & Persistence Manager.
===============================================================================
This module handles all database interactions for the Personal Firewall:
- Thread-safe SQLite connections with execution locks
- Automatic initialization of 5 primary tables:
  1. Rules
  2. Logs
  3. Blocked_IPs
  4. Allowed_IPs
  5. Statistics
- Parameterized SQL execution to prevent SQL injection vulnerabilities
- Optimized indexing for fast log searching by IP, Date, and Protocol
===============================================================================
"""

import sqlite3
import threading
from datetime import datetime
from config import DATABASE_PATH


class DatabaseManager:
    """Thread-safe SQLite Database Manager for Personal Firewall."""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        """Singleton pattern ensuring single database manager instance."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(DatabaseManager, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self.db_path = str(DATABASE_PATH)
        self.db_lock = threading.Lock()
        self._init_database()
        self._initialized = True

    def get_connection(self):
        """Create a new SQLite connection with extended timeout."""
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_database(self):
        """Create database tables and performance indices if they do not exist."""
        with self.db_lock:
            conn = self.get_connection()
            cursor = conn.cursor()

            # 1. Rules Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS Rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_type TEXT NOT NULL,         -- 'ALLOW' or 'BLOCK'
                    target_type TEXT NOT NULL,       -- 'IP', 'PORT', or 'PROTOCOL'
                    target_value TEXT NOT NULL,      -- e.g. '192.168.1.50', '80', 'ICMP'
                    direction TEXT DEFAULT 'BOTH',   -- 'IN', 'OUT', or 'BOTH'
                    is_temporary INTEGER DEFAULT 0,  -- 0 = Permanent, 1 = Temporary
                    duration_seconds INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)

            # 2. Logs Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS Logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    packet_size INTEGER DEFAULT 0,
                    action TEXT NOT NULL,            -- 'ALLOWED' or 'BLOCKED'
                    reason TEXT NOT NULL,
                    direction TEXT DEFAULT 'IN'      -- 'IN' or 'OUT'
                );
            """)

            # Indices for Fast Log Search & Analytics
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_src_ip ON Logs(src_ip);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_dst_ip ON Logs(dst_ip);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON Logs(timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_protocol ON Logs(protocol);")

            # 3. Blocked_IPs Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS Blocked_IPs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    reason TEXT,
                    blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at TIMESTAMP
                );
            """)

            # 4. Allowed_IPs Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS Allowed_IPs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    notes TEXT,
                    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)

            # 5. Statistics Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS Statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    ppm INTEGER DEFAULT 0,
                    total_allowed INTEGER DEFAULT 0,
                    total_blocked INTEGER DEFAULT 0,
                    top_active_ip TEXT
                );
            """)

            conn.commit()
            conn.close()

    def execute_query(self, query: str, params: tuple = ()) -> list:
        """Execute a SELECT query and return rows as dictionary list."""
        with self.db_lock:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            result = [dict(row) for row in rows]
            conn.close()
            return result

    def execute_non_query(self, query: str, params: tuple = ()) -> int:
        """Execute INSERT, UPDATE, or DELETE queries and return last row ID."""
        with self.db_lock:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute(query, params)
            conn.commit()
            last_id = cursor.lastrowid
            conn.close()
            return last_id

    def execute_batch(self, query: str, params_list: list):
        """Execute batch insert operations for performance."""
        with self.db_lock:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.executemany(query, params_list)
            conn.commit()
            conn.close()

    def insert_log(self, src_ip, dst_ip, src_port, dst_port, protocol, packet_size, action, reason, direction="IN"):
        """Insert a packet processing event record into Logs table."""
        query = """
            INSERT INTO Logs (src_ip, dst_ip, src_port, dst_port, protocol, packet_size, action, reason, direction)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        return self.execute_non_query(query, (src_ip, dst_ip, src_port, dst_port, protocol, packet_size, action, reason, direction))

    def search_logs(self, ip_query=None, date_query=None, protocol_query=None, limit=500):
        """
        Search logs dynamically by IP address, Date string (YYYY-MM-DD), or Protocol name.
        """
        query = "SELECT * FROM Logs WHERE 1=1"
        params = []

        if ip_query:
            query += " AND (src_ip LIKE ? OR dst_ip LIKE ?)"
            params.extend([f"%{ip_query}%", f"%{ip_query}%"])
        if date_query:
            query += " AND timestamp LIKE ?"
            params.append(f"{date_query}%")
        if protocol_query and protocol_query.upper() != "ALL":
            query += " AND protocol = ?"
            params.append(protocol_query.upper())

        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        return self.execute_query(query, tuple(params))
