# PERSONAL FIREWALL REAL-TIME MONITORING AND THREAT DETECTION SYSTEM

**Academic Project Documentation & Submission Guide**  
**Directory:** `E:\Firewall`  
**Target Environment:** Windows 10 / Windows 11 (PowerShell & Python 3)

---

## 1. PROJECT TITLE & OVERVIEW

* **Project Title:** Personal Firewall Real-Time Monitoring and Threat Detection System
* **Project Location:** `E:\Firewall`
* **Log Storage Path:** `E:\Firewall\Logs\firewall_activity.csv`
* **Dashboard URL:** `http://localhost:5000`

---

## 2. PROBLEM STATEMENT

Windows Defender Firewall actively blocks unauthorized incoming and outgoing network connections. However, default Windows Firewall notifications are minimal, and raw log files (`pfirewall.log`) are stored as unstructured text with numerical field representations. Standard users and cybersecurity students cannot easily visualize active network drops, correlate Process IDs (PIDs) with active applications, or differentiate between normal background broadcast traffic (e.g., mDNS UDP 5353) and genuine security threats.

---

## 3. PROJECT OBJECTIVES

1. **Real-Time Firewall Event Interception:** Intercept live Windows Firewall `DROP` and `ALLOW` events from `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`.
2. **Process ID Resolution:** Dynamically map Process IDs (PIDs) to actual application names (e.g., Spotify, Chrome, VS Code) using Windows process tables.
3. **Structured Event Persistence:** Append normalized firewall records into `E:\Firewall\Logs\firewall_activity.csv`.
4. **Heuristic Threat Classification:** Classify events into three severity levels (**Informational**, **Suspicious**, **High**) without falsely categorizing routine local multicast/mDNS traffic (UDP 5353) as malicious attacks.
5. **Interactive Cyber Dashboard:** Provide a real-time web dashboard with 3-second auto-refresh, interactive Chart.js visualizations, metric cards, and searchable event history tables.

---

## 4. SYSTEM ARCHITECTURE & DATA FLOW

```
[ Windows Firewall Kernel Filter ]
              │
              ▼ (Writes native text log)
[ C:\Windows\System32\LogFiles\Firewall\pfirewall.log ]
              │
              ▼ (Intercepts & resolves PIDs)
[ PowerShell Real-Time Firewall Monitor ]
              │
              ▼ (Appends structured CSV records)
[ E:\Firewall\Logs\firewall_activity.csv ]
              │
              ▼ (Parses & classifies threats via REST API)
[ Python Dashboard Backend Server (dashboard_server.py) ]
              │
              ▼ (3-second auto-fetch UI updates)
[ Web Cyber Dashboard (http://localhost:5000) ]
```

---

## 5. TECHNOLOGIES USED

* **Windows PowerShell 5.1+ / 7.x:** Event log sniffing, `Get-Process` PID mapping, firewall rule creation (`New-NetFirewallRule`).
* **Python 3.x (Standard Library):** Built-in `http.server` backend, CSV parser, REST API JSON generator.
* **HTML5 / CSS3 (Cyber Dark Theme):** Custom responsive UI layout.
* **Chart.js (CDN):** Real-time interactive charts (Line, Bar, Doughnut, Pie).

---

## 6. THREAT CLASSIFICATION RULES

| Severity Level | Criteria / Filter Logic | Color Code |
| :--- | :--- | :--- |
| **Informational** | - UDP Port 5353 (mDNS multicast to `224.0.0.251` or `ff02::fb`)<br>- UDP 137/138 (NetBIOS) & UDP 1900 (SSDP)<br>- Standard local network drops (`10.x.x.x`, `fe80::`) | Cyan (`#00f0ff`) |
| **Suspicious** | - Inbound probes targeting Remote Admin Ports (SSH 22, Telnet 23, RDP 3389, HTTP-Alt 8080)<br>- Unknown processes attempting non-standard outbound connections | Yellow (`#ffcc00`) |
| **High Priority** | - Probes targeting vulnerability exploitation ports (SMB 445, MS-RPC 135, MS-SQL 1433)<br>- Known backdoor/Trojan ports (4444, 6667, 31337) | Red (`#ff3366`) |

---

## 7. STEP-BY-STEP INSTALLATION & EXECUTION INSTRUCTIONS

### Step 1: Enable Windows Firewall Logging (Run in Elevated PowerShell)
```powershell
Set-NetFirewallProfile -Profile Domain, Public, Private -LogBlocked Enabled -LogAllowed Enabled -LogFilePath "C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
```

### Step 2: Start the Dashboard Web Server
Open a PowerShell window in `E:\Firewall` and run:
```powershell
python dashboard_server.py
```
*(Or run `powershell -ExecutionPolicy Bypass -File E:\Firewall\Start-Dashboard.ps1` to launch the server and open the browser automatically).*

### Step 3: Open the Dashboard in your Browser
Navigate to:
`http://localhost:5000`

---

## 8. TESTING PROCEDURE & SCREENSHOT CAPTURE GUIDE

Capture the following 5 screenshots for your college submission report and presentation PPT:

1. **Screenshot 1: PowerShell Monitor Active Window**
   - Shows live firewall event tailing and PID resolution output in PowerShell.
2. **Screenshot 2: Dashboard Overview & Cards**
   - Captures the top metrics cards (Total Logged Events, Blocked Events, Unique Sources, Unique Apps, High Priority Alerts).
3. **Screenshot 3: Interactive Charts Panel**
   - Captures Event Frequency Line Chart, Top Source IPs Bar Chart, and Threat Alert Pie Chart.
4. **Screenshot 4: Real-Time Event Table & Informational mDNS Classification**
   - Displays rows showing UDP 5353 events accurately classified as `Informational` (Cyan badge).
5. **Screenshot 5: Live Search & Filtering Feature**
   - Shows typing `5353` or `Spotify` into the search bar, dynamically filtering the table.

---

## 9. COMPLETE END-TO-END DEMO WORKFLOW

1. **Generate Firewall Activity:** Open a web browser or network app (e.g. Spotify or ping an address).
2. **Kernel Event Capture:** Windows Firewall logs the raw packet event to `pfirewall.log`.
3. **PowerShell Processing:** The real-time monitor reads `pfirewall.log`, resolves the PID to application name, and writes a row to `firewall_activity.csv`.
4. **Backend Classification:** `dashboard_server.py` reads the new CSV row, runs the threat classification logic, and updates `/api/data`.
5. **UI Update:** The dashboard web page automatically refreshes charts, metric counters, and table rows every 3 seconds without a manual page reload.

---

## 10. COLLEGE SUBMISSION CHECKLIST

* [x] **Source Code:** `dashboard_server.py`, `Start-Dashboard.ps1`, `FirewallCore.ps1`.
* [x] **Log Storage:** `E:\Firewall\Logs\firewall_activity.csv`.
* [x] **Dashboard:** HTML5 + Chart.js web interface running at `http://localhost:5000`.
* [x] **Alert Classification:** Tested and verified (UDP 5353 classified as Informational).
* [x] **Screenshots:** 5 recommended screenshots captured.
* [x] **Documentation:** `README_PROJECT_SUBMISSION.md`.
