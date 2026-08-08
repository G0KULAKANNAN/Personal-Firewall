"""
===============================================================================
FILE: gui.py
PURPOSE: Cyberpunk-Themed CustomTkinter GUI Desktop Application Interface.
===============================================================================
This module implements the user interface for the Personal Firewall:
- Dark Theme with Neon Cyan (#00f3ff), Neon Pink (#ff007f), Neon Green (#00ff66), Neon Purple (#b500ff)
- Sidebar Navigation (Dashboard, Live Packets, Firewall Rules, Logs & Search, Statistics, Settings)
- Dynamic Cards & Live Matplotlib Dark Traffic Graph
- Real-Time Packet Monitoring Table
- Interactive Firewall Rule Management Modal Form
- Log Search, CSV Export, and PDF Export Actions
- Non-blocking Alert Popups (Toast Dialogs)
- Bottom Status Bar showing admin privilege & engine mode
===============================================================================
"""

import sys
import os
import threading
import time
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# Try CustomTkinter import, fallback to standard Tkinter with Cyber Styling
TRY_CTK = True
try:
    import customtkinter as ctk
    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("blue")
except ImportError:
    TRY_CTK = False

# Try Matplotlib import for dark cyberpunk graphs
TRY_MATPLOTLIB = True
try:
    import matplotlib
    matplotlib.use("TkAgg")
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    from matplotlib.figure import Figure
except ImportError:
    TRY_MATPLOTLIB = False

from config import CYBERPUNK_THEME, APP_TITLE, APP_VERSION
from utils import is_admin, is_valid_ip, is_valid_port, format_bytes
from firewall_engine import FirewallEngine
from exporter import LogExporter


class CyberpunkFirewallGUI:
    """Main Cyberpunk Desktop GUI Application."""

    def __init__(self):
        # Initialize Root Window
        if TRY_CTK:
            self.root = ctk.CTk()
        else:
            self.root = tk.Tk()

        self.root.title(f"⚡ {APP_TITLE}")
        self.root.geometry("1280x780")
        self.root.minsize(1024, 650)
        self.root.configure(bg=CYBERPUNK_THEME["bg_dark"])

        # Instantiate Firewall Engine
        self.engine = FirewallEngine(
            alert_callback=self._on_security_alert,
            packet_ui_callback=self._on_packet_received
        )

        # UI State Variables
        self.active_tab = "dashboard"
        self.is_monitoring_paused = False
        self.packet_table_buffer = []

        # Graph Data Buffers & Rate Tracking
        self.time_series = []
        self.allowed_series = []
        self.blocked_series = []
        self.last_allowed = 0
        self.last_blocked = 0

        # Apply Modern Custom Cyber Styling for ttk elements
        self._setup_styles()

        # Build UI Architecture
        self._build_layout()

        # Start Periodic UI Refresh Timer (1000ms loop)
        self._schedule_gui_updates()

        # Start Firewall Protection Automatically
        self.engine.start()

    def _setup_styles(self):
        """Configure ttk styles for dark theme widgets."""
        style = ttk.Style()
        style.theme_use("clam")

        # Treeview Dark Styling
        style.configure("Cyber.Treeview",
                        background=CYBERPUNK_THEME["bg_card"],
                        foreground=CYBERPUNK_THEME["text_primary"],
                        fieldbackground=CYBERPUNK_THEME["bg_card"],
                        bordercolor=CYBERPUNK_THEME["border_color"],
                        rowheight=26,
                        font=(CYBERPUNK_THEME["font_family_main"], 9))
        
        style.configure("Cyber.Treeview.Heading",
                        background=CYBERPUNK_THEME["bg_sidebar"],
                        foreground=CYBERPUNK_THEME["neon_cyan"],
                        font=(CYBERPUNK_THEME["font_family_main"], 10, "bold"),
                        bordercolor=CYBERPUNK_THEME["border_color"])
        
        style.map("Cyber.Treeview",
                  background=[("selected", CYBERPUNK_THEME["border_color"])],
                  foreground=[("selected", CYBERPUNK_THEME["neon_cyan"])])

    def _build_layout(self):
        """Construct top-level layout grid: Sidebar + Main Content + Status Bar."""
        self.root.grid_columnconfigure(1, weight=1)
        self.root.grid_rowconfigure(0, weight=1)

        # 1. Sidebar Navigation Frame
        self._build_sidebar()

        # 2. Main Content View Frame
        if TRY_CTK:
            self.main_content = ctk.CTkFrame(self.root, fg_color=CYBERPUNK_THEME["bg_dark"], corner_radius=0)
        else:
            self.main_content = tk.Frame(self.root, bg=CYBERPUNK_THEME["bg_dark"])
        self.main_content.grid(row=0, column=1, sticky="nsew", padx=15, pady=15)
        self.main_content.grid_columnconfigure(0, weight=1)
        self.main_content.grid_rowconfigure(0, weight=1)

        # 3. Bottom Status Bar
        self._build_status_bar()

        # Default View: Load Dashboard Tab
        self.show_tab("dashboard")

    def _build_sidebar(self):
        """Construct left Cyberpunk navigation panel."""
        if TRY_CTK:
            self.sidebar = ctk.CTkFrame(self.root, width=220, fg_color=CYBERPUNK_THEME["bg_sidebar"], corner_radius=0)
        else:
            self.sidebar = tk.Frame(self.root, width=220, bg=CYBERPUNK_THEME["bg_sidebar"])
        self.sidebar.grid(row=0, column=0, sticky="nsew")

        # Cyber Logo / Header
        logo_label = tk.Label(
            self.sidebar,
            text="🛡️ CYBER-WALL",
            font=(CYBERPUNK_THEME["font_family_heading"], 16, "bold"),
            fg=CYBERPUNK_THEME["neon_cyan"],
            bg=CYBERPUNK_THEME["bg_sidebar"]
        )
        logo_label.pack(pady=(25, 5), padx=20, anchor="w")

        sub_logo = tk.Label(
            self.sidebar,
            text="PERSONAL FIREWALL v1.0",
            font=(CYBERPUNK_THEME["font_family_main"], 8),
            fg=CYBERPUNK_THEME["neon_pink"],
            bg=CYBERPUNK_THEME["bg_sidebar"]
        )
        sub_logo.pack(pady=(0, 25), padx=20, anchor="w")

        # Navigation Buttons List
        nav_items = [
            ("📊 Dashboard", "dashboard"),
            ("📡 Live Packets", "packets"),
            ("🔒 Firewall Rules", "rules"),
            ("🔍 Search Logs", "logs"),
            ("📈 Analytics", "analytics"),
            ("⚙️ Settings", "settings"),
        ]

        self.nav_buttons = {}
        for text, tab_name in nav_items:
            if TRY_CTK:
                btn = ctk.CTkButton(
                    self.sidebar,
                    text=text,
                    anchor="w",
                    fg_color="transparent",
                    text_color=CYBERPUNK_THEME["text_secondary"],
                    hover_color=CYBERPUNK_THEME["bg_card"],
                    font=(CYBERPUNK_THEME["font_family_main"], 12, "bold"),
                    height=40,
                    command=lambda t=tab_name: self.show_tab(t)
                )
                btn.pack(fill="x", padx=10, pady=4)
            else:
                btn = tk.Button(
                    self.sidebar,
                    text=text,
                    anchor="w",
                    bg=CYBERPUNK_THEME["bg_sidebar"],
                    fg=CYBERPUNK_THEME["text_secondary"],
                    activebackground=CYBERPUNK_THEME["bg_card"],
                    activeforeground=CYBERPUNK_THEME["neon_cyan"],
                    bd=0,
                    font=(CYBERPUNK_THEME["font_family_main"], 11, "bold"),
                    command=lambda t=tab_name: self.show_tab(t)
                )
                btn.pack(fill="x", padx=10, pady=4, ipady=8)
            self.nav_buttons[tab_name] = btn

    def _build_status_bar(self):
        """Construct bottom status indicators."""
        status_bg = CYBERPUNK_THEME["bg_sidebar"]
        self.status_bar = tk.Frame(self.root, bg=status_bg, height=28)
        self.status_bar.grid(row=1, column=0, columnspan=2, sticky="ew")

        # Engine Protection Indicator
        self.status_engine_label = tk.Label(
            self.status_bar,
            text="● ENGINE ACTIVE",
            font=(CYBERPUNK_THEME["font_family_main"], 9, "bold"),
            fg=CYBERPUNK_THEME["neon_green"],
            bg=status_bg
        )
        self.status_engine_label.pack(side="left", padx=15)

        # Admin Privilege Indicator
        admin_text = "PRIVILEGE: ADMIN (ACTIVE BLOCKING)" if is_admin() else "PRIVILEGE: USER (PASSIVE MODE)"
        admin_color = CYBERPUNK_THEME["neon_cyan"] if is_admin() else CYBERPUNK_THEME["neon_yellow"]
        self.status_admin_label = tk.Label(
            self.status_bar,
            text=admin_text,
            font=(CYBERPUNK_THEME["font_family_main"], 9),
            fg=admin_color,
            bg=status_bg
        )
        self.status_admin_label.pack(side="left", padx=20)

        # Capture Mode Indicator
        self.status_mode_label = tk.Label(
            self.status_bar,
            text=f"MODE: {self.engine.get_capture_mode()}",
            font=(CYBERPUNK_THEME["font_family_main"], 9),
            fg=CYBERPUNK_THEME["neon_purple"],
            bg=status_bg
        )
        self.status_mode_label.pack(side="right", padx=15)

    def show_tab(self, tab_name: str):
        """Switch active view frame in main content panel."""
        self.active_tab = tab_name

        # Highlight active button
        for t, btn in self.nav_buttons.items():
            if t == tab_name:
                if TRY_CTK:
                    btn.configure(fg_color=CYBERPUNK_THEME["bg_card"], text_color=CYBERPUNK_THEME["neon_cyan"])
                else:
                    btn.configure(bg=CYBERPUNK_THEME["bg_card"], fg=CYBERPUNK_THEME["neon_cyan"])
            else:
                if TRY_CTK:
                    btn.configure(fg_color="transparent", text_color=CYBERPUNK_THEME["text_secondary"])
                else:
                    btn.configure(bg=CYBERPUNK_THEME["bg_sidebar"], fg=CYBERPUNK_THEME["text_secondary"])

        # Clear existing children in main content container
        for child in self.main_content.winfo_children():
            child.destroy()

        # Route to view generator
        if tab_name == "dashboard":
            self._render_dashboard()
        elif tab_name == "packets":
            self._render_live_packets()
        elif tab_name == "rules":
            self._render_firewall_rules()
        elif tab_name == "logs":
            self._render_search_logs()
        elif tab_name == "analytics":
            self._render_analytics()
        elif tab_name == "settings":
            self._render_settings()

    # =========================================================================
    # TAB 1: DASHBOARD VIEW
    # =========================================================================
    def _render_dashboard(self):
        parent = self.main_content

        # Top Metric Cards Frame
        cards_frame = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_dark"])
        cards_frame.pack(fill="x", pady=(0, 15))
        cards_frame.columnconfigure((0, 1, 2, 3, 4), weight=1)

        self.card_widgets = {}
        card_configs = [
            ("LIVE INCOMING", "0 Pkts", CYBERPUNK_THEME["neon_cyan"], "incoming"),
            ("LIVE OUTGOING", "0 Pkts", CYBERPUNK_THEME["neon_purple"], "outgoing"),
            ("ACTIVE CONNS", "0", CYBERPUNK_THEME["neon_green"], "conns"),
            ("ALLOWED TOTAL", "0", CYBERPUNK_THEME["neon_cyan"], "allowed"),
            ("BLOCKED TOTAL", "0", CYBERPUNK_THEME["neon_red"], "blocked"),
        ]

        for i, (title, val, color, key) in enumerate(card_configs):
            card = tk.Frame(cards_frame, bg=CYBERPUNK_THEME["bg_card"], bd=1, relief="solid",
                            highlightbackground=CYBERPUNK_THEME["border_color"])
            card.grid(row=0, column=i, padx=5, sticky="ew", ipady=10)

            lbl_title = tk.Label(card, text=title, font=(CYBERPUNK_THEME["font_family_main"], 8, "bold"),
                                 fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"])
            lbl_title.pack(anchor="w", padx=10, pady=(5, 2))

            lbl_val = tk.Label(card, text=val, font=(CYBERPUNK_THEME["font_family_heading"], 14, "bold"),
                               fg=color, bg=CYBERPUNK_THEME["bg_card"])
            lbl_val.pack(anchor="w", padx=10, pady=(0, 5))

            self.card_widgets[key] = lbl_val

        # Middle Chart Frame: Live Cyber Traffic Graph
        chart_frame = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_card"], bd=1, relief="solid")
        chart_frame.pack(fill="both", expand=True, pady=5)

        lbl_chart_heading = tk.Label(
            chart_frame,
            text="⚡ REAL-TIME NETWORK TRAFFIC STREAM (PACKETS / SEC)",
            font=(CYBERPUNK_THEME["font_family_main"], 10, "bold"),
            fg=CYBERPUNK_THEME["neon_cyan"],
            bg=CYBERPUNK_THEME["bg_card"]
        )
        lbl_chart_heading.pack(anchor="w", padx=15, pady=10)

        if TRY_MATPLOTLIB:
            self.fig = Figure(figsize=(6, 3.5), facecolor=CYBERPUNK_THEME["bg_card"])
            self.ax = self.fig.add_subplot(111)
            self.ax.set_facecolor(CYBERPUNK_THEME["bg_dark"])
            self.ax.tick_params(colors=CYBERPUNK_THEME["text_secondary"], labelsize=8)
            for spine in self.ax.spines.values():
                spine.set_color(CYBERPUNK_THEME["border_color"])

            self.canvas = FigureCanvasTkAgg(self.fig, master=chart_frame)
            self.canvas.get_tk_widget().pack(fill="both", expand=True, padx=10, pady=(0, 10))
        else:
            lbl_no_plot = tk.Label(chart_frame, text="Install Matplotlib for real-time live traffic graph",
                                   fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"])
            lbl_no_plot.pack(expand=True)

    # =========================================================================
    # TAB 2: LIVE PACKET MONITOR VIEW
    # =========================================================================
    def _render_live_packets(self):
        parent = self.main_content

        # Control Bar (Pause/Resume, Clear Table)
        top_bar = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_dark"])
        top_bar.pack(fill="x", pady=(0, 10))

        btn_pause_text = "▶ RESUME CAPTURE" if self.is_monitoring_paused else "⏸ PAUSE CAPTURE"
        btn_pause = tk.Button(
            top_bar,
            text=btn_pause_text,
            bg=CYBERPUNK_THEME["bg_card"],
            fg=CYBERPUNK_THEME["neon_cyan"],
            bd=1,
            font=(CYBERPUNK_THEME["font_family_main"], 9, "bold"),
            command=self._toggle_pause_monitoring
        )
        btn_pause.pack(side="left", padx=5)

        btn_clear = tk.Button(
            top_bar,
            text="🗑️ CLEAR TABLE",
            bg=CYBERPUNK_THEME["bg_card"],
            fg=CYBERPUNK_THEME["neon_pink"],
            bd=1,
            font=(CYBERPUNK_THEME["font_family_main"], 9, "bold"),
            command=self._clear_packet_table
        )
        btn_clear.pack(side="left", padx=5)

        # Treeview Live Table
        table_frame = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_card"])
        table_frame.pack(fill="both", expand=True)

        columns = ("Time", "Src IP", "Dst IP", "Proto", "Port", "Size", "Action", "Reason")
        self.packet_tree = ttk.Treeview(table_frame, columns=columns, show="headings", style="Cyber.Treeview")

        col_widths = {"Time": 90, "Src IP": 140, "Dst IP": 140, "Proto": 70, "Port": 70, "Size": 80, "Action": 90, "Reason": 200}
        for col in columns:
            self.packet_tree.heading(col, text=col)
            self.packet_tree.column(col, width=col_widths.get(col, 100), anchor="center")

        # Scrollbar
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.packet_tree.yview)
        self.packet_tree.configure(yscroll=scrollbar.set)

        self.packet_tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

    def _toggle_pause_monitoring(self):
        self.is_monitoring_paused = not self.is_monitoring_paused
        self.show_tab("packets")

    def _clear_packet_table(self):
        if hasattr(self, 'packet_tree'):
            for item in self.packet_tree.get_children():
                self.packet_tree.delete(item)

    # =========================================================================
    # TAB 3: FIREWALL RULES MANAGER
    # =========================================================================
    def _render_firewall_rules(self):
        parent = self.main_content

        # Top Rule Add Form Frame
        form_frame = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_card"], bd=1, relief="solid")
        form_frame.pack(fill="x", pady=(0, 15), ipady=10)

        lbl_form_title = tk.Label(form_frame, text="🔒 CREATE FIREWALL RULE",
                                  font=(CYBERPUNK_THEME["font_family_main"], 10, "bold"),
                                  fg=CYBERPUNK_THEME["neon_cyan"], bg=CYBERPUNK_THEME["bg_card"])
        lbl_form_title.pack(anchor="w", padx=15, pady=5)

        controls_row = tk.Frame(form_frame, bg=CYBERPUNK_THEME["bg_card"])
        controls_row.pack(fill="x", padx=15, pady=5)

        # Rule Action (ALLOW / BLOCK)
        tk.Label(controls_row, text="Action:", fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"]).grid(row=0, column=0, padx=5)
        self.rule_action_var = tk.StringVar(value="BLOCK")
        combo_action = ttk.Combobox(controls_row, textvariable=self.rule_action_var, values=["BLOCK", "ALLOW"], width=8)
        combo_action.grid(row=0, column=1, padx=5)

        # Target Type (IP / PORT / PROTOCOL)
        tk.Label(controls_row, text="Type:", fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"]).grid(row=0, column=2, padx=5)
        self.rule_target_type_var = tk.StringVar(value="IP")
        combo_target = ttk.Combobox(controls_row, textvariable=self.rule_target_type_var, values=["IP", "PORT", "PROTOCOL"], width=10)
        combo_target.grid(row=0, column=3, padx=5)

        # Target Value Input
        tk.Label(controls_row, text="Target Value:", fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"]).grid(row=0, column=4, padx=5)
        self.rule_target_val_entry = tk.Entry(controls_row, bg=CYBERPUNK_THEME["bg_dark"], fg=CYBERPUNK_THEME["neon_cyan"],
                                              insertbackground="white", width=20)
        self.rule_target_val_entry.grid(row=0, column=5, padx=5)

        # Direction (IN / OUT / BOTH)
        tk.Label(controls_row, text="Direction:", fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"]).grid(row=0, column=6, padx=5)
        self.rule_dir_var = tk.StringVar(value="BOTH")
        combo_dir = ttk.Combobox(controls_row, textvariable=self.rule_dir_var, values=["BOTH", "IN", "OUT"], width=8)
        combo_dir.grid(row=0, column=7, padx=5)

        # Temporary TTL Checkbox
        self.rule_temp_var = tk.BooleanVar(value=False)
        chk_temp = tk.Checkbutton(controls_row, text="Temp Rule (TTL)", variable=self.rule_temp_var,
                                  fg=CYBERPUNK_THEME["neon_yellow"], bg=CYBERPUNK_THEME["bg_card"],
                                  selectcolor=CYBERPUNK_THEME["bg_dark"])
        chk_temp.grid(row=0, column=8, padx=5)

        # Add Rule Button
        btn_add = tk.Button(controls_row, text="➕ ADD RULE", bg=CYBERPUNK_THEME["neon_cyan"],
                            fg=CYBERPUNK_THEME["bg_dark"], font=(CYBERPUNK_THEME["font_family_main"], 9, "bold"),
                            command=self._on_add_rule_submit)
        btn_add.grid(row=0, column=9, padx=10)

        # Rules List Table Frame
        rules_table_frame = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_card"])
        rules_table_frame.pack(fill="both", expand=True)

        cols = ("ID", "Action", "Type", "Target Value", "Direction", "Mode", "Created At")
        self.rules_tree = ttk.Treeview(rules_table_frame, columns=cols, show="headings", style="Cyber.Treeview")

        for c in cols:
            self.rules_tree.heading(c, text=c)
            self.rules_tree.column(c, width=110, anchor="center")

        self.rules_tree.pack(side="left", fill="both", expand=True)

        # Delete Selected Rule Button
        btn_delete = tk.Button(parent, text="❌ DELETE SELECTED RULE", bg=CYBERPUNK_THEME["neon_red"],
                               fg="white", font=(CYBERPUNK_THEME["font_family_main"], 9, "bold"),
                               command=self._on_delete_rule_submit)
        btn_delete.pack(anchor="e", pady=10)

        self._refresh_rules_tree()

    def _on_add_rule_submit(self):
        action = self.rule_action_var.get()
        target_type = self.rule_target_type_var.get()
        target_val = self.rule_target_val_entry.get().strip()
        direction = self.rule_dir_var.get()
        is_temp = self.rule_temp_var.get()

        if not target_val:
            messagebox.showerror("Error", "Please enter a target value!")
            return

        if target_type == "IP" and not is_valid_ip(target_val):
            messagebox.showerror("Error", f"Invalid IPv4 Address format: {target_val}")
            return

        if target_type == "PORT" and not is_valid_port(target_val):
            messagebox.showerror("Error", f"Invalid Port Number (1-65535): {target_val}")
            return

        self.engine.rule_engine.add_rule(
            rule_type=action,
            target_type=target_type,
            target_value=target_val,
            direction=direction,
            is_temporary=is_temp,
            duration_seconds=300 if is_temp else 0
        )
        self.rule_target_val_entry.delete(0, tk.END)
        self._refresh_rules_tree()
        messagebox.showinfo("Success", f"Rule added successfully: {action} {target_type} {target_val}")

    def _on_delete_rule_submit(self):
        selected = self.rules_tree.selection()
        if not selected:
            messagebox.showwarning("Warning", "Select a rule to delete!")
            return
        item = self.rules_tree.item(selected[0])
        rule_id = item['values'][0]
        self.engine.rule_engine.delete_rule(rule_id)
        self._refresh_rules_tree()

    def _refresh_rules_tree(self):
        if not hasattr(self, 'rules_tree'):
            return
        for item in self.rules_tree.get_children():
            self.rules_tree.delete(item)
        rules = self.engine.rule_engine.get_all_rules()
        for r in rules:
            mode = f"Temp ({r['duration_seconds']}s)" if r['is_temporary'] else "Permanent"
            self.rules_tree.insert("", "end", values=(
                r['id'], r['rule_type'], r['target_type'], r['target_value'], r['direction'], mode, r['created_at']
            ))

    # =========================================================================
    # TAB 4: SEARCH LOGS & EXPORT VIEW
    # =========================================================================
    def _render_search_logs(self):
        parent = self.main_content

        # Filter Options Bar
        filter_bar = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_card"], bd=1, relief="solid")
        filter_bar.pack(fill="x", pady=(0, 15), ipady=8)

        tk.Label(filter_bar, text="Search IP:", fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"]).grid(row=0, column=0, padx=5)
        self.search_ip_entry = tk.Entry(filter_bar, bg=CYBERPUNK_THEME["bg_dark"], fg=CYBERPUNK_THEME["neon_cyan"], width=15)
        self.search_ip_entry.grid(row=0, column=1, padx=5)

        tk.Label(filter_bar, text="Date (YYYY-MM-DD):", fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"]).grid(row=0, column=2, padx=5)
        self.search_date_entry = tk.Entry(filter_bar, bg=CYBERPUNK_THEME["bg_dark"], fg=CYBERPUNK_THEME["neon_cyan"], width=12)
        self.search_date_entry.grid(row=0, column=3, padx=5)

        tk.Label(filter_bar, text="Protocol:", fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"]).grid(row=0, column=4, padx=5)
        self.search_proto_var = tk.StringVar(value="ALL")
        combo_proto = ttk.Combobox(filter_bar, textvariable=self.search_proto_var, values=["ALL", "TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS"], width=8)
        combo_proto.grid(row=0, column=5, padx=5)

        btn_search = tk.Button(filter_bar, text="🔍 SEARCH", bg=CYBERPUNK_THEME["neon_cyan"], fg=CYBERPUNK_THEME["bg_dark"],
                               font=(CYBERPUNK_THEME["font_family_main"], 9, "bold"), command=self._execute_log_search)
        btn_search.grid(row=0, column=6, padx=10)

        # Export Buttons
        btn_csv = tk.Button(filter_bar, text="📄 EXPORT CSV", bg=CYBERPUNK_THEME["neon_green"], fg=CYBERPUNK_THEME["bg_dark"],
                            font=(CYBERPUNK_THEME["font_family_main"], 9, "bold"), command=self._export_logs_csv)
        btn_csv.grid(row=0, column=7, padx=5)

        btn_pdf = tk.Button(filter_bar, text="📕 EXPORT PDF", bg=CYBERPUNK_THEME["neon_pink"], fg="white",
                            font=(CYBERPUNK_THEME["font_family_main"], 9, "bold"), command=self._export_logs_pdf)
        btn_pdf.grid(row=0, column=8, padx=5)

        # Search Results Treeview Table
        table_frame = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_card"])
        table_frame.pack(fill="both", expand=True)

        cols = ("ID", "Timestamp", "Src IP", "Dst IP", "Proto", "Action", "Reason")
        self.logs_tree = ttk.Treeview(table_frame, columns=cols, show="headings", style="Cyber.Treeview")

        for c in cols:
            self.logs_tree.heading(c, text=c)
            self.logs_tree.column(c, width=110, anchor="center")

        self.logs_tree.pack(side="left", fill="both", expand=True)

        self._execute_log_search()

    def _execute_log_search(self):
        if not hasattr(self, 'logs_tree'):
            return
        ip_q = self.search_ip_entry.get().strip()
        date_q = self.search_date_entry.get().strip()
        proto_q = self.search_proto_var.get()

        results = self.engine.db.search_logs(ip_query=ip_q, date_query=date_q, protocol_query=proto_q)
        self.last_search_results = results

        for item in self.logs_tree.get_children():
            self.logs_tree.delete(item)

        for row in results:
            self.logs_tree.insert("", "end", values=(
                row['id'], row['timestamp'], f"{row['src_ip']}:{row['src_port']}",
                f"{row['dst_ip']}:{row['dst_port']}", row['protocol'], row['action'], row['reason']
            ))

    def _export_logs_csv(self):
        if hasattr(self, 'last_search_results') and self.last_search_results:
            path = LogExporter.export_to_csv(self.last_search_results)
            messagebox.showinfo("Export Successful", f"Logs exported to CSV file:\n{path}")
        else:
            messagebox.showwarning("Export Empty", "No log search records available to export!")

    def _export_logs_pdf(self):
        if hasattr(self, 'last_search_results') and self.last_search_results:
            path = LogExporter.export_to_pdf(self.last_search_results)
            messagebox.showinfo("Export Successful", f"Audit report exported to PDF:\n{path}")
        else:
            messagebox.showwarning("Export Empty", "No log search records available to export!")

    # =========================================================================
    # TAB 5: ANALYTICS & STATISTICS VIEW
    # =========================================================================
    def _render_analytics(self):
        parent = self.main_content

        summary = self.engine.stats.get_summary()

        stats_frame = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_card"], bd=1, relief="solid")
        stats_frame.pack(fill="x", pady=10, ipady=15)

        lbl_header = tk.Label(stats_frame, text="📈 STATISTICAL SUMMARY & TRAFFIC DISTRIBUTION",
                              font=(CYBERPUNK_THEME["font_family_main"], 11, "bold"),
                              fg=CYBERPUNK_THEME["neon_cyan"], bg=CYBERPUNK_THEME["bg_card"])
        lbl_header.pack(anchor="w", padx=15, pady=5)

        info_text = (
            f"● Packets Per Minute (PPM): {summary['ppm']}\n"
            f"● Total Bytes Transferred: {format_bytes(summary['total_bytes'])}\n"
            f"● Most Active IP Address: {summary['top_active_ip']}\n"
            f"● Most Used Protocol: {summary['most_used_protocol']}\n"
            f"● Active System Connections: {summary['active_connections']}\n"
            f"● Protocol Counts: {summary['protocol_distribution']}"
        )

        lbl_info = tk.Label(stats_frame, text=info_text, font=(CYBERPUNK_THEME["font_family_main"], 10),
                            fg=CYBERPUNK_THEME["text_primary"], bg=CYBERPUNK_THEME["bg_card"], justify="left")
        lbl_info.pack(anchor="w", padx=15, pady=10)

    # =========================================================================
    # TAB 6: SETTINGS VIEW
    # =========================================================================
    def _render_settings(self):
        parent = self.main_content

        set_frame = tk.Frame(parent, bg=CYBERPUNK_THEME["bg_card"], bd=1, relief="solid")
        set_frame.pack(fill="both", expand=True, pady=10, ipadx=15, ipady=15)

        tk.Label(set_frame, text="⚙️ APPLICATION SETTINGS & CONFIGURATION",
                 font=(CYBERPUNK_THEME["font_family_main"], 11, "bold"),
                 fg=CYBERPUNK_THEME["neon_cyan"], bg=CYBERPUNK_THEME["bg_card"]).pack(anchor="w", padx=15, pady=10)

        info_str = (
            f"App Version: {APP_VERSION}\n"
            f"Capture Mode: {self.engine.get_capture_mode()}\n"
            f"Database Location: {self.engine.db.db_path}\n"
            f"Log File Location: {self.engine.logger_system.log_file_path}\n"
            f"Administrator Status: {is_admin()}\n\n"
            "Firewall Protection is running automatically in background threads."
        )

        tk.Label(set_frame, text=info_str, font=(CYBERPUNK_THEME["font_family_main"], 10),
                 fg=CYBERPUNK_THEME["text_secondary"], bg=CYBERPUNK_THEME["bg_card"], justify="left").pack(anchor="w", padx=15, pady=10)

    # =========================================================================
    # EVENT CALLBACKS & TIMED REFRESH LOOPS
    # =========================================================================
    def _on_packet_received(self, packet_dict: dict):
        """Callback invoked whenever engine processes a packet."""
        if self.is_monitoring_paused:
            return

        # Insert row into Live Packet Monitor Treeview if tab is active
        if self.active_tab == "packets" and hasattr(self, 'packet_tree'):
            time_str = datetime.now().strftime("%H:%M:%S")
            action = packet_dict.get("action")
            if action in ["ALLOWED", "ALLOW"]:
                action_disp = "✔ ALLOW"
            elif action in ["BLOCKED", "BLOCK"]:
                action_disp = "❌ BLOCK"
            elif action == "DETECTED":
                action_disp = "⚠️ DETECTED"
            else:
                action_disp = str(action)

            self.packet_tree.insert("", 0, values=(
                time_str,
                packet_dict.get("src_ip"),
                packet_dict.get("dst_ip"),
                packet_dict.get("protocol"),
                packet_dict.get("src_port") if packet_dict.get("src_port") else packet_dict.get("dst_port"),
                f"{packet_dict.get('packet_size')} B",
                action_disp,
                packet_dict.get("reason")
            ))

            # Limit tree rows to 200 for performance
            children = self.packet_tree.get_children()
            if len(children) > 200:
                self.packet_tree.delete(children[-1])

    def _on_security_alert(self, title: str, message: str, severity: str = "HIGH"):
        """Display security popup notification toast."""
        def show_msg():
            if severity == "HIGH":
                messagebox.showerror(title, message)
            else:
                messagebox.showwarning(title, message)

        self.root.after(0, show_msg)

    def _schedule_gui_updates(self):
        """Periodic 1-second GUI polling timer updating metrics cards and live charts."""
        try:
            if self.active_tab == "dashboard" and hasattr(self, 'card_widgets'):
                summary = self.engine.stats.get_summary()

                self.card_widgets["incoming"].config(text=f"{summary['total_incoming']} Pkts")
                self.card_widgets["outgoing"].config(text=f"{summary['total_outgoing']} Pkts")
                self.card_widgets["conns"].config(text=str(summary['active_connections']))
                self.card_widgets["allowed"].config(text=str(summary['total_allowed']))
                self.card_widgets["blocked"].config(text=str(summary['total_blocked']))

                # Update Traffic Matplotlib Graph (Packets / Second Deltas)
                if TRY_MATPLOTLIB and hasattr(self, 'ax'):
                    now_str = datetime.now().strftime("%H:%M:%S")

                    allowed_delta = max(0, summary['total_allowed'] - self.last_allowed)
                    blocked_delta = max(0, summary['total_blocked'] - self.last_blocked)
                    self.last_allowed = summary['total_allowed']
                    self.last_blocked = summary['total_blocked']

                    self.time_series.append(now_str)
                    self.allowed_series.append(allowed_delta)
                    self.blocked_series.append(blocked_delta)

                    # Keep last 15 data points
                    if len(self.time_series) > 15:
                        self.time_series.pop(0)
                        self.allowed_series.pop(0)
                        self.blocked_series.pop(0)

                    self.ax.clear()
                    self.ax.plot(self.time_series, self.allowed_series, color=CYBERPUNK_THEME["neon_cyan"], label="Allowed/s", marker="o")
                    self.ax.plot(self.time_series, self.blocked_series, color=CYBERPUNK_THEME["neon_red"], label="Blocked/s", marker="x")
                    self.ax.set_facecolor(CYBERPUNK_THEME["bg_dark"])
                    self.ax.tick_params(colors=CYBERPUNK_THEME["text_secondary"], labelsize=7)
                    self.ax.legend(facecolor=CYBERPUNK_THEME["bg_card"], edgecolor=CYBERPUNK_THEME["border_color"],
                                   labelcolor=CYBERPUNK_THEME["text_primary"], loc="upper left")
                    self.canvas.draw_idle()

        except Exception as e:
            print(f"[GUI Update Error] {e}")

        finally:
            self.root.after(1000, self._schedule_gui_updates)

    def run(self):
        """Start GUI main loop."""
        try:
            self.root.mainloop()
        finally:
            self.engine.stop()
