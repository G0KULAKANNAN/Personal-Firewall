# 🛡️ Personal Firewall Real-Time Monitoring and Threat Detection System

A Windows-based cybersecurity monitoring system that captures **real-time firewall events**, records blocked network activity, identifies associated processes, stores security events in CSV format, and visualizes the collected data through a monitoring dashboard.

---

## 📌 Project Overview

The **Personal Firewall Real-Time Monitoring and Threat Detection System** is designed to provide visibility into network traffic blocked by Windows Firewall.

The system continuously monitors the Windows Firewall log, detects newly generated `DROP` events, extracts important network information, identifies the associated process using the Process ID, stores the events in a structured CSV file, and presents the collected information through a dashboard.

The project is intended for **educational and defensive cybersecurity monitoring**.

---

## 🎯 Objectives

* Monitor Windows Firewall activity in real time.
* Detect and record blocked network connections.
* Capture source and destination network information.
* Identify the protocol and port involved in an event.
* Capture firewall direction and action.
* Associate firewall events with Process IDs.
* Identify the application/process associated with an event.
* Maintain a structured security activity log.
* Analyze firewall events using statistics and patterns.
* Provide a centralized dashboard for monitoring.
* Support basic security-event classification.

---

## ✨ Key Features

* 🔥 Real-time Windows Firewall monitoring
* 🚫 Firewall `DROP` event detection
* 🌐 Source IP tracking
* 🌐 Destination IP tracking
* 🔌 Source and destination port tracking
* 📡 Protocol identification
* ↔️ Traffic direction detection
* 🆔 Process ID tracking
* 💻 Process/application identification
* 📄 CSV-based event logging
* 📊 Event statistics and analysis
* 🖥️ Web-based monitoring dashboard
* 🔄 Real-time dashboard data updates
* 📋 Event history
* ⚠️ Basic event/alert classification
* 📈 Security analytics and charts

---

## 🏗️ System Architecture

```text
┌─────────────────────────────┐
│      Windows Firewall       │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│       pfirewall.log         │
│ Windows Firewall Event Log  │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│ PowerShell Real-Time Monitor│
│                             │
│ • Detect DROP events        │
│ • Extract network details   │
│ • Capture Process ID        │
│ • Identify application      │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│    firewall_activity.csv    │
│      Event Storage           │
└──────────────┬──────────────┘
               │
               ▼
┌─────────────────────────────┐
│       Security Dashboard    │
│                             │
│ • Event statistics          │
│ • Source IPs                │
│ • Ports & protocols         │
│ • Event history             │
│ • Alerts                    │
│ • Charts                    │
└─────────────────────────────┘
```

---

## ⚙️ Working Principle

### 1. Windows Firewall Logging

Windows Firewall records network events in:

```text
C:\Windows\System32\LogFiles\Firewall\pfirewall.log
```

### 2. Real-Time Monitoring

The PowerShell monitoring component continuously checks the firewall log and reads newly added events.

### 3. Event Extraction

For each valid `DROP` event, the system extracts:

* Date and time
* Action
* Protocol
* Source IP
* Destination IP
* Source port
* Destination port
* Direction
* Process ID

### 4. Process Identification

The captured Process ID can be mapped to a running Windows process to provide additional application-level context.

### 5. CSV Logging

The processed event is stored in:

```text
E:\Firewall\Logs\firewall_activity.csv
```

### 6. Dashboard Monitoring

The dashboard reads the collected activity and presents the information using tables, statistics, charts, and event classification.

---

## 🛠️ Technologies Used

| Category               | Technology                        |
| ---------------------- | --------------------------------- |
| Operating System       | Windows                           |
| Firewall               | Windows Defender Firewall         |
| Monitoring             | PowerShell                        |
| Log Source             | Windows Firewall `pfirewall.log`  |
| Data Storage           | CSV                               |
| Dashboard              | Web-based Dashboard               |
| Security Monitoring    | Firewall Event Analysis           |
| Process Identification | Windows Process / PID Information |

---

## 📂 Project Structure

```text
Firewall/
│
├── Logs/
│   └── firewall_activity.csv
│
├── <dashboard-files>
│
└── <monitoring-files>
```

> Replace `<dashboard-files>` and `<monitoring-files>` with the actual filenames used in the project repository.

---

## 🚀 Setup

### Prerequisites

* Windows 10/11
* Administrator privileges
* Windows Defender Firewall logging enabled
* PowerShell
* Dashboard dependencies installed according to the dashboard implementation

Verify that the firewall log exists:

```powershell
Test-Path "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"
```

Expected result:

```text
True
```

---

## ▶️ Running the Firewall Monitor

Start PowerShell with the required permissions and run the monitoring function/script.

Example:

```powershell
Start-FirewallMonitor
```

The monitor displays newly detected blocked events in real time.

Example:

```text
[2026-08-08 11:17:48] DROP UDP
fe80::d496:e7ff:febd:2a61:5353
->
ff02::fb:5353
| RECEIVE | PID=8576
```

Press:

```text
CTRL+C
```

to stop the real-time monitor.

---

## 📊 Dashboard

The dashboard provides a centralized view of collected firewall activity.

It can display:

* Total blocked events
* Recent firewall events
* Source IP addresses
* Destination IP addresses
* Source and destination ports
* Protocol distribution
* Traffic direction
* Process/application information
* Event status
* Event history
* Security alerts
* Analytics and charts

---

## ⚠️ Event Classification

A firewall `DROP` event does **not automatically mean that an attack occurred**.

The system considers event context and traffic patterns when analyzing activity.

### Informational / Normal

Examples include common local-network discovery or multicast traffic that is blocked by firewall rules.

### Suspicious

Events may require further investigation when they show patterns such as:

* Repeated unusual connections
* Unexpected ports
* Abnormal traffic patterns
* Unexpected applications
* Multiple related blocked events

### High Priority

High-priority classification should be based on stronger evidence rather than a single firewall event.

---

## 🔎 Example Observed Event

During testing, the system recorded traffic similar to:

```text
Protocol        : UDP
Source Port     : 5353
Destination Port: 5353
Direction       : RECEIVE
Action          : DROP
Status          : Blocked
Process ID      : 8576
Application     : Spotify
```

The destination addresses included:

```text
224.0.0.251
ff02::fb
```

UDP port `5353` is commonly associated with **mDNS/multicast discovery**. Therefore, these events should not automatically be classified as malicious.

---

## 🧪 Testing and Validation

The system was tested using the following checks:

### Firewall Log Verification

```powershell
Get-Content "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log" |
    Where-Object { $_ -notmatch "^#" -and $_.Trim() -ne "" } |
    Select-Object -Last 3
```

### CSV Verification

```powershell
Import-Csv "E:\Firewall\Logs\firewall_activity.csv" |
    Select-Object -Last 10 |
    Format-Table -AutoSize
```

### Event Count

```powershell
Import-Csv "E:\Firewall\Logs\firewall_activity.csv" |
    Measure-Object
```

### Source IP Analysis

```powershell
Import-Csv "E:\Firewall\Logs\firewall_activity.csv" |
    Group-Object SourceIP |
    Sort-Object Count -Descending |
    Select-Object Count,Name
```

### Protocol Analysis

```powershell
Import-Csv "E:\Firewall\Logs\firewall_activity.csv" |
    Group-Object Protocol |
    Sort-Object Count -Descending |
    Select-Object Count,Name
```

### Process Identification

```powershell
Get-Process -Id 8576 -ErrorAction SilentlyContinue |
    Select-Object Id,ProcessName,Path
```

The testing confirmed that firewall events were being captured, stored, analyzed, and displayed successfully.

---

## 📸 Screenshots

Recommended screenshots for project documentation:

```text
docs/
└── screenshots/
    ├── firewall-monitor.png
    ├── csv-log.png
    ├── dashboard.png
    ├── dashboard-analytics.png
    └── event-history.png
```

Replace these filenames with the actual screenshots included in the repository.

---

## 🔐 Security Considerations

* Firewall events should be interpreted in context.
* A blocked connection alone does not prove malicious activity.
* Process identification provides additional context but does not guarantee that an application is malicious or safe.
* Firewall logs should be protected from unauthorized modification.
* The dashboard should be accessible only to authorized users.
* Detection rules should be validated before being used for automated security decisions.

---

## ⚠️ Limitations

* Windows Firewall logs provide limited application-level information.
* A `DROP` event alone cannot confirm an attack.
* Basic rule-based classification is not equivalent to a full enterprise IDS/IPS.
* Process IDs can change when applications restart.
* CSV storage is suitable for this project but is less scalable than a dedicated security database.
* Advanced threat intelligence is outside the current implementation.

---

## 🔮 Future Enhancements

* Advanced anomaly detection
* Machine-learning-based event classification
* Database-backed event storage
* Email and desktop notifications
* Advanced threat-intelligence integration
* Improved application identification
* Automated incident response
* User authentication for the dashboard
* Advanced historical analytics
* Network visualization
* Exportable security reports

---

## 💡 Use Cases

This project can be used for:

* Educational cybersecurity demonstrations
* Windows firewall monitoring
* Security event analysis
* Network activity observation
* Basic threat-detection research
* Cybersecurity laboratory environments
* Learning real-time security monitoring concepts

---

## 📈 Project Outcome

The project successfully demonstrates a complete monitoring pipeline:

```text
Firewall Event
      ↓
Real-Time Detection
      ↓
Event Extraction
      ↓
Process Identification
      ↓
CSV Logging
      ↓
Event Analysis
      ↓
Dashboard Visualization
```

The system provides a practical foundation for understanding how firewall logs can be collected, analyzed, and visualized as part of a defensive cybersecurity monitoring solution.

---

## 👨‍💻 Author

**GOKULAKANNAN P**

**BE CSE – Cybersecurity**

---

## ⚖️ Disclaimer

This project is developed for **educational and defensive cybersecurity monitoring purposes only**.

Use the system only on computers, networks, and systems for which you have proper authorization. Do not use it to interfere with, monitor, or modify systems without permission.

---

## 📄 License

No open-source license has been selected for this project yet.

If this project is intended to be publicly distributed, choose an appropriate license and add the corresponding `LICENSE` file.
