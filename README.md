# Personal Firewall Real-Time Monitoring and Threat Detection System

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue?logo=powershell)
![Python](https://img.shields.io/badge/Python-3.x-yellow?logo=python)
![Windows](https://img.shields.io/badge/OS-Windows%2010%2F11-0078D6?logo=windows)
![Firewall](https://img.shields.io/badge/Security-Windows%20Defender%20Firewall-red)
![Domain](https://img.shields.io/badge/Cybersecurity-Defensive%20Monitoring-green)

A defensive cybersecurity monitoring system that intercepts Windows Defender Firewall activity in real time, logs blocked events to CSV, performs process identification (PID mapping), applies heuristic alert classification, and presents real-time analytics through an interactive web dashboard.

---

## Table of Contents
- [Project Overview](#project-overview)
- [Problem Statement](#problem-statement)
- [Objectives](#objectives)
- [Key Features](#key-features)
- [System Architecture](#system-architecture)
- [Working Principle](#working-principle)
- [Technologies Used](#technologies-used)
- [Project Structure](#project-structure)
- [Installation and Setup](#installation-and-setup)
- [How to Run](#how-to-run)
- [Dashboard Features](#dashboard-features)
- [Event Classification Engine](#event-classification-engine)
- [Sample Event Record](#sample-event-record)
- [Testing and Validation](#testing-and-validation)
- [Screenshots](#screenshots)
- [Security Considerations](#security-considerations)
- [Limitations](#limitations)
- [Future Enhancements](#future-enhancements)
- [Use Cases](#use-cases)
- [Project Outcomes](#project-outcomes)
- [Disclaimer](#disclaimer)
- [License](#license)
- [Author](#author)

---

## Project Overview

The **Personal Firewall Real-Time Monitoring and Threat Detection System** is designed to bridge the gap between low-level operating system network logging and high-level cybersecurity visualization. While Windows Defender Firewall actively drops unauthorized network packets, its raw text logs (`pfirewall.log`) are difficult to analyze manually and lack process-level context.

This system uses a lightweight PowerShell monitor to tail Windows Firewall logs in real time, dynamically map Process IDs (PIDs) to running applications (e.g., Spotify, Chrome, VS Code), write structured records to a CSV log (`E:\Firewall\Logs\firewall_activity.csv`), and serve an interactive cyber dashboard (`http://localhost:5000`) with real-time Chart.js analytics and heuristic threat classification.

---

## Problem Statement

Standard Windows Defender Firewall logging generates plain text log files (`pfirewall.log`) containing raw IP addresses, port numbers, and numerical flags. This presents three significant challenges for system administrators and cybersecurity analysts:

1. **Lack of Application Context:** Raw firewall logs record Process IDs (PIDs) or IP headers without revealing which executable initiated or received the network traffic.
2. **Alert Fatigue and False Positives:** Default logging does not differentiate between routine local broadcast/multicast discovery (such as mDNS on UDP 5353) and actual malicious connection attempts.
3. **Absence of Real-Time Visualization:** Native Windows tools do not provide an immediate graphical dashboard for monitoring incoming and outgoing packet drop trends over time.

---

## Objectives

* **Real-Time Interception:** Continuously monitor `C:\Windows\System32\LogFiles\Firewall\pfirewall.log` for new `DROP` and `ALLOW` events.
* **Process Resolution:** Map active Process IDs (PIDs) to executable names dynamically using Windows process tables.
* **Structured Storage:** Maintain a persistent CSV activity log (`E:\Firewall\Logs\firewall_activity.csv`) containing detailed event fields.
* **Smart Alert Classification:** Categorize events into **Informational**, **Suspicious**, and **High** priority alerts without misclassifying routine multicast discovery (UDP 5353) as malicious.
* **Interactive Visualization:** Provide a local web dashboard featuring real-time metric cards, interactive charts, 3-second auto-refresh, and searchable event history tables.

---

## Key Features

- **Windows Firewall Log Tailing:** Real-time parsing of native `pfirewall.log` events.
- **Process ID & Application Mapping:** Resolves numerical PIDs to application executable names (e.g., PID 8576 mapped to `Spotify`).
- **Comprehensive Attribute Tracking:** Records `DateTime`, `Protocol`, `SourceIP`, `SourcePort`, `DestinationIP`, `DestinationPort`, `Direction`, `ProcessID`, `Application`, `Action`, and `Status`.
- **Structured CSV Logging:** Appends clean formatted records into `E:\Firewall\Logs\firewall_activity.csv`.
- **Cybersecurity Web Dashboard:** Served via Python HTTP server at `http://localhost:5000` with dark cyan cyber styling.
- **Automated 3-Second UI Refresh:** Updates dashboard metrics and tables via REST API (`/api/data`) without requiring manual browser page reloads.
- **Visual Analytics:** Includes Chart.js graphs for Event Frequency Over Time, Top Source IPs, Top Destination Ports, Protocol Distribution, and Threat Alert Breakdown.
- **Heuristic Threat Classifier:** Differentiates benign mDNS/SSDP local broadcasts from suspicious remote access probes and high-risk port activity.
- **Search and Filter Engine:** Instant client-side search across IP addresses, ports, processes, and severity levels.

---

## System Architecture

The end-to-end data flow of the project operates as follows:

```
[ Windows Firewall Kernel Filter ]
              │
              ▼ (Writes native text log)
[ C:\Windows\System32\LogFiles\Firewall\pfirewall.log ]
              │
              ▼ (Intercepts & resolves PIDs)
[ PowerShell Real-Time Monitor ]
              │
              ▼ (Appends structured CSV records)
[ E:\Firewall\Logs\firewall_activity.csv ]
              │
              ▼ (Parses & classifies threats via REST API)
[ Dashboard Server (dashboard_server.py) ]
              │
              ▼ (3-second auto-fetch UI updates)
[ Event Analysis & Alert Classification Dashboard (http://localhost:5000) ]
```

---

## Working Principle

1. **Kernel Packet Filtering & Logging:** Windows Defender Firewall inspects network packets against active rules. When a packet is dropped or allowed, a raw log line is written to `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`.
2. **PowerShell Log Tailing & PID Resolution:** The real-time PowerShell monitor continuously reads newly appended log lines, parses connection attributes (IPs, Ports, Protocol, Action), and queries system process tables to resolve the associated Process ID (PID) to an application name.
3. **CSV Log Persistence:** Formatted records are stored in `E:\Firewall\Logs\firewall_activity.csv`.
4. **Threat Classification & REST API:** The Python backend (`dashboard_server.py`) reads the CSV log, applies heuristic classification logic (e.g., marking UDP 5353 mDNS traffic to `224.0.0.251` or `ff02::fb` as Informational), and exposes JSON metrics via `/api/data`.
5. **Dashboard Rendering:** The web browser renders interactive Chart.js visualizations and updates the live event table automatically every 3 seconds.

---

## Technologies Used

| Category | Technology / Tool |
| :--- | :--- |
| **Operating System** | Windows 10 / Windows 11 |
| **Scripting & Automation** | Windows PowerShell 5.1+ / PowerShell 7 |
| **Backend & REST API** | Python 3.x (`http.server`, `json`, `csv`) |
| **Frontend & Visualization** | HTML5, CSS3 (Cyber Dark Theme), JavaScript (Fetch API), Chart.js |
| **Data Storage** | Structured CSV (`E:\Firewall\Logs\firewall_activity.csv`) |
| **Logging & Security Source**| Windows Defender Firewall Log (`pfirewall.log`), Windows Process API |

---

## Project Structure

```text
E:\Firewall\
├── dashboard_server.py        # Python HTTP Server & Threat Classification Backend
├── Start-Dashboard.ps1        # PowerShell Launcher script for Dashboard & Web Browser
├── README.md                  # Project documentation & GitHub repository guide
├── README_PROJECT_SUBMISSION.md # Academic submission guide & viva preparation
├── Logs/
│   ├── firewall_activity.csv  # Primary structured CSV activity log
│   └── firewall_activity_backup.csv # Backup activity log
└── PersonalFirewall/
    └── FirewallCore.ps1       # Rule management and administrator privilege module
```

---

## Installation and Setup

### Prerequisites
* Windows 10 or Windows 11
* Windows PowerShell 5.1 or higher (Run as Administrator)
* Python 3.x installed and added to System PATH

### Step 1: Enable Windows Firewall Logging
Open an **Elevated (Administrator) PowerShell** prompt and run:

```powershell
Set-NetFirewallProfile -Profile Domain, Public, Private -LogBlocked Enabled -LogAllowed Enabled -LogFilePath "C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
```

### Step 2: Verify Log File Creation
Ensure `pfirewall.log` has been initialized:
```powershell
Test-Path "C:\Windows\System32\LogFiles\Firewall\pfirewall.log"
```

---

## How to Run

### Step 1: Start the Dashboard Web Server
Open PowerShell, navigate to the project folder, and launch the server:

```powershell
cd E:\Firewall
python dashboard_server.py
```

*(Alternatively, run `powershell -ExecutionPolicy Bypass -File E:\Firewall\Start-Dashboard.ps1` to launch the server and open the browser automatically).*

### Step 2: Open the Dashboard Interface
Open your web browser and navigate to:
```text
http://localhost:5000
```

---

## Dashboard Features

The web dashboard (`http://localhost:5000`) provides a comprehensive view of system network security:

* **Header Status Indicator:** Displays `● MONITOR ACTIVE` with a timestamp of the latest data refresh.
* **Top Metric Cards:** Shows total logged events, blocked events (DROP), unique source IPs, unique applications, and high-priority alerts.
* **Line Chart:** Displays Event Frequency Over Time (Events per Minute).
* **Bar Charts:** Highlights Top Source IPs and Top Destination Ports.
* **Doughnut Chart:** Visualizes Protocol Distribution (UDP, TCP, ICMP).
* **Pie Chart:** Displays Threat Severity Breakdown (Informational vs Suspicious vs High).
* **Live Event History Table:** Shows Date/Time, Protocol, Source, Destination, Direction, Process (PID), Action, Severity Badge, and Classification Reason.
* **Instant Search Bar:** Filter event rows by IP address, port, process name, or action keyword.

---

## Event Classification Engine

The threat detection engine categorizes network events based on deterministic rules:

```
                                  [ Network Event ]
                                          │
                  ┌───────────────────────┴───────────────────────┐
                  ▼                                               ▼
     Is UDP 5353 / mDNS / SSDP?                      Is Port 4444 / 31337 / 445 / 135?
                  │                                               │
           YES ───┴───► [ Informational ]                  YES ───┴───► [ High Priority ]
                  │                                               │
           NO  ───┐                                        NO  ───┐
                  ▼                                               ▼
     Is Port 22 / 23 / 3389 / 8080?                  Standard DROP Event
                  │                                               │
           YES ───┴───► [ Suspicious ]                     YES ───┴───► [ Informational ]
```

* **Informational (Cyan):** Routine local network multicast/mDNS discovery (UDP 5353 to `224.0.0.251` or `ff02::fb`), SSDP (UDP 1900), NetBIOS (UDP 137/138), and standard local drops. **Routine UDP 5353 drops are explicitly classified as Informational and NOT treated as attacks.**
* **Suspicious (Yellow):** Probes targeting remote administration ports (SSH 22, Telnet 23, RDP 3389, HTTP-Alt 8080).
* **High Priority (Red):** Traffic targeting known backdoor ports (4444, 6667, 31337) or vulnerability exploitation ports (SMB 445, MS-RPC 135, MS-SQL 1433).

---

## Sample Event Record

Below is a representative sample event captured by the system when Spotify performed local mDNS device discovery:

| Attribute | Value |
| :--- | :--- |
| **DateTime** | `2026-08-08 11:08:58` |
| **Protocol** | `UDP` |
| **Source IP** | `10.175.253.70` |
| **Source Port** | `5353` |
| **Destination IP** | `224.0.0.251` |
| **Destination Port** | `5353` |
| **Direction** | `RECEIVE` |
| **Process ID (PID)**| `8576` |
| **Application** | `Spotify` |
| **Action** | `DROP` |
| **Status** | `Blocked` |
| **Threat Severity** | `Informational` |
| **Classification Reason** | `mDNS Multicast Discovery (Normal local traffic)` |

---

## Testing and Validation

The project was validated through the following procedures:

1. **Firewall Log Updates:** Verified that `pfirewall.log` updates continuously when network applications generate traffic.
2. **Real-Time Event Capture:** Verified that the PowerShell monitor reads newly appended lines without missing packet entries.
3. **CSV Logging Integrity:** Confirmed that `firewall_activity.csv` receives properly formatted CSV records.
4. **PID Resolution Verification:** Tested PID 8576 and verified successful mapping to `Spotify.exe`.
5. **Dashboard Data Display:** Verified that `dashboard_server.py` parses CSV data, calculates metrics, and responds to `/api/data` requests.
6. **Auto-Refresh Verification:** Confirmed that Chart.js graphs and event tables refresh automatically every 3 seconds.

---

## Screenshots

*(Placeholders for project documentation screenshots)*

* **PowerShell Monitor Active Session:** `docs/screenshots/powershell_monitor.png`
* **CSV Log File Format:** `docs/screenshots/csv_log_output.png`
* **Dashboard Overview & Cards:** `docs/screenshots/dashboard_overview.png`
* **Dashboard Analytics & Charts:** `docs/screenshots/dashboard_analytics.png`
* **Event History Table & Search:** `docs/screenshots/event_table_search.png`

---

## Security Considerations

* **Read-Only Inspection:** The monitoring system reads firewall logs without modifying system network parameters.
* **Privilege Separation:** The web dashboard runs as an unprivileged local process on `localhost:5000`.
* **Sanitized Inputs:** Search and CSV parsing handle malformed lines gracefully without crashing the HTTP server.

---

## Limitations

* **Log-Based Context:** Windows Firewall logs provide connection metadata but do not capture full packet payloads.
* **PID Ephemerality:** Process IDs (PIDs) change upon application restart, requiring live process table resolution.
* **Heuristic Classification:** Rule-based classification provides quick insights but is not a substitute for a full enterprise Intrusion Detection System (IDS).
* **Single DROP Interpretation:** A dropped packet alone does not conclusively indicate malicious intent; contextual analysis is required.

---

## Future Enhancements

* **Machine Learning Anomaly Detection:** Implement Isolation Forest models to detect abnormal traffic volume spikes.
* **SQLite / Database Persistence:** Migrate from flat CSV logs to an indexed SQLite database for higher log volumes.
* **Automated Alert Notifications:** Integrate desktop toast notifications or email webhooks for high-priority security alerts.
* **Enhanced Threat Intelligence:** Query external IP reputation feeds (e.g., VirusTotal or AbuseIPDB API) for public destination IPs.

---

## Use Cases

* **Defensive Security Education:** Demonstrates Windows network logging, process tracking, and security visualization for cybersecurity students.
* **Home Network Monitoring:** Identifies background application network activity and unexpected outbound connections.
* **Firewall Rule Verification:** Confirms whether newly added Windows Defender Firewall block rules are functioning as expected.

---

## Project Outcomes

* Developed a functional end-to-end Windows firewall monitoring pipeline.
* Reduced false-positive security alarms by correctly classifying routine mDNS/multicast discovery events.
* Created a clean, responsive cybersecurity dashboard suitable for academic demonstration and portfolio presentation.

---

## Disclaimer

This project is developed strictly for **educational, academic, and defensive cybersecurity monitoring purposes**. It is intended to help users inspect and visualize network activity on their own local systems. Do not use this software to interfere with unauthorized networks or systems.

---

## License

This project is released under the [MIT License](LICENSE) (Placeholder - add license file if applicable).

---

## Author

**GOKULAKANNAN P**  
*BE CSE – Cybersecurity*  
Department of Computer Science and Engineering
#   P e r s o n a l - F i r e w a l l  
 