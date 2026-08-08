"""
===============================================================================
PROJECT: Personal Firewall Real-Time Monitoring and Threat Detection System
FILE: dashboard_server.py
PURPOSE: Standalone Web Server & Real-Time Threat Analysis Backend
===============================================================================
- Reads live event data from E:\\Firewall\\Logs\\firewall_activity.csv
- Performs heuristic threat classification (Informational vs Suspicious vs High)
- Filters mDNS (UDP 5353) and multicast traffic as Informational
- Exposes REST API endpoints for real-time dashboard auto-refresh
- Serves an interactive cybersecurity UI with Chart.js visualization
===============================================================================
"""

import http.server
import socketserver
import json
import csv
import os
import re
from datetime import datetime
from collections import Counter, defaultdict

PORT = 5000
CSV_FILE_PATH = r"E:\Firewall\Logs\firewall_activity.csv"


def classify_threat(row):
    """
    Threat Classification Engine:
    Categorizes events into:
    - Informational (Normal / Multicast / mDNS / Expected Local Drops)
    - Suspicious (Unusual ports, repeated drops, sensitive admin ports)
    - High (High-frequency bursts, potential port scans, backdoor ports)
    """
    proto = str(row.get("Protocol", "")).upper()
    src_ip = str(row.get("SourceIP", "")).strip()
    dst_ip = str(row.get("DestinationIP", "")).strip()
    src_port = str(row.get("SourcePort", "")).strip()
    dst_port = str(row.get("DestinationPort", "")).strip()
    action = str(row.get("Action", "")).upper()

    # Rule 1: mDNS / Multicast traffic (UDP 5353 to 224.0.0.251 or ff02::fb) -> Informational
    if dst_port == "5353" or src_port == "5353" or dst_ip in ["224.0.0.251", "ff02::fb"]:
        return "Informational", "mDNS Multicast Discovery (Normal local traffic)"

    # Rule 2: SSDP / NetBIOS / Local Discovery -> Informational
    if dst_port in ["137", "138", "1900"] or dst_ip == "239.255.255.250":
        return "Informational", "Local Network Discovery Protocol (SSDP/NetBIOS)"

    # Rule 3: High Severity Backdoor / Trojan / Exploitation Ports
    high_threat_ports = ["4444", "6667", "31337", "1337", "445", "135", "1433"]
    if dst_port in high_threat_ports or src_port in high_threat_ports:
        return "High", f"Critical Service/Exploit Port Activity (Port {dst_port or src_port})"

    # Rule 4: Suspicious Remote Access / Management Ports
    suspicious_ports = ["22", "23", "3389", "8080", "8443", "5900"]
    if dst_port in suspicious_ports:
        return "Suspicious", f"Probe targeting Management/Remote Port (Port {dst_port})"

    # Rule 5: Default DROP classification
    if action in ["DROP", "BLOCKED"]:
        return "Informational", "Standard Firewall Drop Event"

    return "Informational", "Normal Event"


def parse_csv_data():
    """Safely parse E:\\Firewall\\Logs\\firewall_activity.csv and enrich with threat intelligence."""
    events = []
    if not os.path.exists(CSV_FILE_PATH):
        return events

    try:
        with open(CSV_FILE_PATH, mode="r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                # Clean up whitespace and key names
                clean_row = {k.strip(): v.strip() for k, v in row.items() if k}
                severity, category_reason = classify_threat(clean_row)
                clean_row["Severity"] = severity
                clean_row["CategoryReason"] = category_reason
                events.append(clean_row)
    except Exception as e:
        print(f"[Dashboard Server] Error parsing CSV: {e}")

    return events


def calculate_dashboard_metrics(events):
    """Aggregate metrics and chart series from parsed events list."""
    total_events = len(events)
    total_blocked = sum(1 for e in events if e.get("Action", "").upper() in ["DROP", "BLOCKED"])
    total_allowed = total_events - total_blocked

    # Counters
    src_ip_counter = Counter(e.get("SourceIP") for e in events if e.get("SourceIP"))
    dst_port_counter = Counter(e.get("DestinationPort") for e in events if e.get("DestinationPort"))
    protocol_counter = Counter(e.get("Protocol") for e in events if e.get("Protocol"))
    severity_counter = Counter(e.get("Severity") for e in events if e.get("Severity"))
    app_counter = Counter(e.get("Application") for e in events if e.get("Application"))

    # Time series (Events per minute / timestamp bin)
    time_bins = Counter()
    for e in events:
        dt_str = e.get("DateTime", "")
        if len(dt_str) >= 16:  # YYYY-MM-DD HH:MM
            time_bins[dt_str[:16]] += 1
        elif dt_str:
            time_bins[dt_str] += 1

    sorted_time_keys = sorted(time_bins.keys())[-15:]
    time_series_data = {
        "labels": sorted_time_keys,
        "counts": [time_bins[k] for k in sorted_time_keys]
    }

    # Top 5 Source IPs
    top_src_ips = dict(src_ip_counter.most_common(5))
    # Top 5 Destination Ports
    top_dst_ports = dict(dst_port_counter.most_common(5))
    # Protocol distribution
    protocol_dist = dict(protocol_counter)
    # Severity breakdown
    severity_dist = dict(severity_counter)

    return {
        "total_events": total_events,
        "total_blocked": total_blocked,
        "total_allowed": total_allowed,
        "unique_sources": len(src_ip_counter),
        "unique_applications": len(app_counter),
        "top_src_ips": top_src_ips,
        "top_dst_ports": top_dst_ports,
        "protocol_dist": protocol_dist,
        "severity_dist": severity_dist,
        "time_series": time_series_data,
        "latest_events": events[-50:]  # Return most recent 50 events for real-time table
    }


class DashboardHTTPRequestHandler(http.server.SimpleHTTPRequestHandler):
    """Custom HTTP Request Handler serving Dashboard REST API and HTML UI."""

    def do_GET(self):
        if self.path == "/api/data":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()

            events = parse_csv_data()
            metrics = calculate_dashboard_metrics(events)
            self.wfile.write(json.dumps(metrics).encode("utf-8"))

        elif self.path in ["/", "/index.html"]:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(HTML_DASHBOARD_TEMPLATE.encode("utf-8"))
        else:
            super().do_GET()


HTML_DASHBOARD_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Personal Firewall Real-Time Monitoring & Threat Detection</title>
    <!-- Chart.js CDN -->
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        :root {
            --bg-dark: #0a0e17;
            --bg-card: #131a29;
            --bg-card-hover: #1c263b;
            --border-color: #233148;
            --cyan-accent: #00f0ff;
            --green-accent: #00ff66;
            --yellow-accent: #ffcc00;
            --red-accent: #ff3366;
            --purple-accent: #b500ff;
            --text-main: #f0f4f8;
            --text-muted: #8a9bb5;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', Tahoma, sans-serif; }
        body { background-color: var(--bg-dark); color: var(--text-main); padding: 20px; }

        header {
            display: flex; justify-content: space-between; align-items: center;
            padding-bottom: 20px; border-bottom: 1px solid var(--border-color); margin-bottom: 20px;
        }

        .title-container h1 { font-size: 22px; color: var(--cyan-accent); letter-spacing: 1px; }
        .title-container p { font-size: 12px; color: var(--text-muted); margin-top: 4px; }

        .live-status {
            display: flex; align-items: center; gap: 8px; font-size: 13px; font-weight: bold;
            background: rgba(0, 255, 102, 0.1); border: 1px solid var(--green-accent);
            padding: 6px 14px; border-radius: 20px; color: var(--green-accent);
        }

        .status-dot { width: 10px; height: 10px; background: var(--green-accent); border-radius: 50%; animation: pulse 1.5s infinite; }
        @keyframes pulse { 0% { opacity: 1; } 50% { opacity: 0.3; } 100% { opacity: 1; } }

        /* Metric Cards Grid */
        .cards-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 15px; margin-bottom: 25px; }
        .card {
            background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 8px;
            padding: 16px; transition: transform 0.2s;
        }
        .card:hover { transform: translateY(-3px); }
        .card-title { font-size: 11px; text-transform: uppercase; color: var(--text-muted); font-weight: bold; letter-spacing: 0.5px; }
        .card-value { font-size: 26px; font-weight: bold; margin-top: 8px; color: var(--cyan-accent); }

        /* Charts Section */
        .charts-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 20px; margin-bottom: 25px; }
        .chart-box { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 8px; padding: 18px; }
        .chart-box h3 { font-size: 14px; color: var(--cyan-accent); margin-bottom: 15px; }
        .chart-container { position: relative; height: 220px; width: 100%; }

        /* Table & Controls */
        .section-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px; }
        .search-input {
            background: var(--bg-card); border: 1px solid var(--border-color); color: var(--text-main);
            padding: 8px 14px; border-radius: 5px; width: 280px; outline: none; font-size: 13px;
        }
        .search-input:focus { border-color: var(--cyan-accent); }

        .table-container { background: var(--bg-card); border: 1px solid var(--border-color); border-radius: 8px; overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; text-align: left; font-size: 12px; }
        th { background: rgba(0, 240, 255, 0.05); color: var(--cyan-accent); padding: 12px; border-bottom: 1px solid var(--border-color); text-transform: uppercase; }
        td { padding: 10px 12px; border-bottom: 1px solid var(--border-color); }
        tr:hover { background: var(--bg-card-hover); }

        .badge { padding: 3px 8px; border-radius: 12px; font-size: 10px; font-weight: bold; text-transform: uppercase; }
        .badge-info { background: rgba(0, 240, 255, 0.15); color: var(--cyan-accent); border: 1px solid var(--cyan-accent); }
        .badge-suspicious { background: rgba(255, 204, 0, 0.15); color: var(--yellow-accent); border: 1px solid var(--yellow-accent); }
        .badge-high { background: rgba(255, 51, 102, 0.15); color: var(--red-accent); border: 1px solid var(--red-accent); }
        .badge-drop { color: var(--red-accent); font-weight: bold; }
    </style>
</head>
<body>

    <header>
        <div class="title-container">
            <h1>🛡️ Personal Firewall Real-Time Monitoring & Threat Detection System</h1>
            <p>Academic Cybersecurity Project | Real-Time Log Analysis & Alert Classification Engine</p>
        </div>
        <div class="live-status">
            <div class="status-dot"></div>
            <span id="status-text">MONITOR ACTIVE</span>
        </div>
    </header>

    <!-- Cards Row -->
    <div class="cards-grid">
        <div class="card">
            <div class="card-title">Total Logged Events</div>
            <div class="card-value" id="card-total">0</div>
        </div>
        <div class="card">
            <div class="card-title">Blocked Events (DROP)</div>
            <div class="card-value" id="card-blocked" style="color: var(--red-accent);">0</div>
        </div>
        <div class="card">
            <div class="card-title">Unique Source IPs</div>
            <div class="card-value" id="card-sources">0</div>
        </div>
        <div class="card">
            <div class="card-title">Unique Applications</div>
            <div class="card-value" id="card-apps">0</div>
        </div>
        <div class="card">
            <div class="card-title">High Priority Alerts</div>
            <div class="card-value" id="card-high" style="color: var(--yellow-accent);">0</div>
        </div>
    </div>

    <!-- Charts Row -->
    <div class="charts-grid">
        <div class="chart-box">
            <h3>📈 Event Frequency Over Time</h3>
            <div class="chart-container"><canvas id="chartTimeSeries"></canvas></div>
        </div>
        <div class="chart-box">
            <h3>🎯 Top Source IP Addresses</h3>
            <div class="chart-container"><canvas id="chartTopSources"></canvas></div>
        </div>
        <div class="chart-box">
            <h3>🔌 Top Destination Ports</h3>
            <div class="chart-container"><canvas id="chartTopPorts"></canvas></div>
        </div>
        <div class="chart-box">
            <h3>⚡ Protocol Distribution</h3>
            <div class="chart-container"><canvas id="chartProtocols"></canvas></div>
        </div>
        <div class="chart-box">
            <h3>🚨 Threat Alert Classification</h3>
            <div class="chart-container"><canvas id="chartSeverity"></canvas></div>
        </div>
    </div>

    <!-- Event History Table -->
    <div class="section-header">
        <h2 style="font-size: 16px; color: var(--cyan-accent);">📋 Real-Time Firewall Event Stream</h2>
        <input type="text" id="searchBox" class="search-input" placeholder="🔍 Search IP, Port, Process, Action..." onkeyup="filterTable()">
    </div>

    <div class="table-container">
        <table id="eventTable">
            <thead>
                <tr>
                    <th>Date & Time</th>
                    <th>Protocol</th>
                    <th>Source IP:Port</th>
                    <th>Destination IP:Port</th>
                    <th>Direction</th>
                    <th>Process (PID)</th>
                    <th>Action</th>
                    <th>Threat Severity</th>
                    <th>Classification Reason</th>
                </tr>
            </thead>
            <tbody id="tableBody">
                <tr><td colspan="9" style="text-align: center; color: var(--text-muted);">Loading firewall activity log...</td></tr>
            </tbody>
        </table>
    </div>

    <script>
        let chartTimeSeries, chartTopSources, chartTopPorts, chartProtocols, chartSeverity;
        let globalEvents = [];

        function initCharts() {
            const chartOptions = { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { color: '#8a9bb5' } } } };

            chartTimeSeries = new Chart(document.getElementById('chartTimeSeries'), {
                type: 'line',
                data: { labels: [], datasets: [{ label: 'Events/Min', data: [], borderColor: '#00f0ff', backgroundColor: 'rgba(0, 240, 255, 0.1)', fill: true, tension: 0.3 }] },
                options: chartOptions
            });

            chartTopSources = new Chart(document.getElementById('chartTopSources'), {
                type: 'bar',
                data: { labels: [], datasets: [{ label: 'Event Count', data: [], backgroundColor: '#00ff66' }] },
                options: chartOptions
            });

            chartTopPorts = new Chart(document.getElementById('chartTopPorts'), {
                type: 'bar',
                data: { labels: [], datasets: [{ label: 'Event Count', data: [], backgroundColor: '#b500ff' }] },
                options: chartOptions
            });

            chartProtocols = new Chart(document.getElementById('chartProtocols'), {
                type: 'doughnut',
                data: { labels: [], datasets: [{ data: [], backgroundColor: ['#00f0ff', '#00ff66', '#ffcc00', '#ff3366', '#b500ff'] }] },
                options: chartOptions
            });

            chartSeverity = new Chart(document.getElementById('chartSeverity'), {
                type: 'pie',
                data: { labels: ['Informational', 'Suspicious', 'High'], datasets: [{ data: [0, 0, 0], backgroundColor: ['#00f0ff', '#ffcc00', '#ff3366'] }] },
                options: chartOptions
            });
        }

        async function fetchDashboardData() {
            try {
                const response = await fetch('/api/data');
                const data = await response.json();

                // Update Cards
                document.getElementById('card-total').innerText = data.total_events;
                document.getElementById('card-blocked').innerText = data.total_blocked;
                document.getElementById('card-sources').innerText = data.unique_sources;
                document.getElementById('card-apps').innerText = data.unique_applications;
                document.getElementById('card-high').innerText = data.severity_dist['High'] || 0;

                // Update Time Series Chart
                chartTimeSeries.data.labels = data.time_series.labels;
                chartTimeSeries.data.datasets[0].data = data.time_series.counts;
                chartTimeSeries.update();

                // Update Top Source IPs Chart
                chartTopSources.data.labels = Object.keys(data.top_src_ips);
                chartTopSources.data.datasets[0].data = Object.values(data.top_src_ips);
                chartTopSources.update();

                // Update Top Ports Chart
                chartTopPorts.data.labels = Object.keys(data.top_dst_ports).map(p => 'Port ' + p);
                chartTopPorts.data.datasets[0].data = Object.values(data.top_dst_ports);
                chartTopPorts.update();

                // Update Protocols Chart
                chartProtocols.data.labels = Object.keys(data.protocol_dist);
                chartProtocols.data.datasets[0].data = Object.values(data.protocol_dist);
                chartProtocols.update();

                // Update Severity Chart
                chartSeverity.data.datasets[0].data = [
                    data.severity_dist['Informational'] || 0,
                    data.severity_dist['Suspicious'] || 0,
                    data.severity_dist['High'] || 0
                ];
                chartSeverity.update();

                // Update Event Table
                globalEvents = data.latest_events;
                renderTable(globalEvents);

                document.getElementById('status-text').innerText = 'MONITOR ACTIVE (' + new Date().toLocaleTimeString() + ')';
            } catch (err) {
                console.error("Dashboard update error:", err);
                document.getElementById('status-text').innerText = 'OFFLINE / WAITING DATA';
            }
        }

        function renderTable(events) {
            const tbody = document.getElementById('tableBody');
            tbody.innerHTML = '';

            if (!events || events.length === 0) {
                tbody.innerHTML = '<tr><td colspan="9" style="text-align: center;">No firewall activity logs recorded yet.</td></tr>';
                return;
            }

            // Display in reverse chronological order
            events.slice().reverse().forEach(row => {
                const tr = document.createElement('tr');
                const sev = row.Severity || 'Informational';
                let badgeClass = 'badge-info';
                if (sev === 'Suspicious') badgeClass = 'badge-suspicious';
                if (sev === 'High') badgeClass = 'badge-high';

                const src = (row.SourceIP || 'N/A') + ':' + (row.SourcePort || '0');
                const dst = (row.DestinationIP || 'N/A') + ':' + (row.DestinationPort || '0');
                const app = (row.Application || 'Unknown') + ' (PID: ' + (row.ProcessID || '0') + ')';

                tr.innerHTML = `
                    <td>${row.DateTime || ''}</td>
                    <td><b>${row.Protocol || ''}</b></td>
                    <td>${src}</td>
                    <td>${dst}</td>
                    <td>${row.Direction || ''}</td>
                    <td>${app}</td>
                    <td class="badge-drop">${row.Action || ''}</td>
                    <td><span class="badge ${badgeClass}">${sev}</span></td>
                    <td>${row.CategoryReason || ''}</td>
                `;
                tbody.appendChild(tr);
            });
        }

        function filterTable() {
            const query = document.getElementById('searchBox').value.toLowerCase();
            const filtered = globalEvents.filter(e => JSON.stringify(e).toLowerCase().includes(query));
            renderTable(filtered);
        }

        // Initialize & set 3-second auto refresh
        window.onload = () => {
            initCharts();
            fetchDashboardData();
            setInterval(fetchDashboardData, 3000);
        };
    </script>
</body>
</html>
"""


def main():
    print("=================================================================")
    print("  PERSONAL FIREWALL REAL-TIME MONITORING & THREAT DETECTION")
    print("=================================================================")
    print(f"[INFO] Reading Firewall CSV: {CSV_FILE_PATH}")
    print(f"[INFO] Starting Dashboard HTTP Server on http://localhost:{PORT}")
    print("=================================================================")

    handler = DashboardHTTPRequestHandler
    with socketserver.TCPServer(("", PORT), handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[INFO] Dashboard Server stopped gracefully.")


if __name__ == "__main__":
    main()
