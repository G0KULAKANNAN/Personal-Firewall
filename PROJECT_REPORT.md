# ACADEMIC PROJECT REPORT

## PROJECT TITLE: Personal Firewall - Real-Time Traffic Monitoring and Control System

---

### Executive Summary
The **Personal Firewall** project is a comprehensive Python-based desktop cybersecurity application engineered to monitor, filter, analyze, and log host network traffic in real time. Designed with a modern Cyberpunk user interface aesthetic, the application provides host-based intrusion prevention and security policy enforcement through deep packet inspection (DPI), dynamic rule matching, statistical analytics, automated alerts, and structured audit reporting.

---

## 1. Introduction & Objectives

### 1.1 Problem Statement
Modern personal computers are constantly exposed to network threats, including port scanning, malware command-and-control (C2) communication, unauthorized data exfiltration, and suspicious background telemetry. Standard built-in operating system firewalls often lack user-friendly visualization, fine-grained protocol analytics, and instant alert notification systems for non-technical users.

### 1.2 Project Objectives
1. **Real-Time Packet Capture**: Intercept IPv4 network packets at the kernel level using PyDivert/WinDivert with fallback to Scapy.
2. **Dynamic Security Rules Engine**: Allow users to configure permanent and temporary (TTL-based) Allow/Block rules based on IP address, TCP/UDP port, or protocol type (ICMP, TCP, UDP, DNS, HTTP, HTTPS).
3. **Cyberpunk Desktop Interface**: Provide a high-contrast dark theme GUI (`customtkinter`) featuring real-time stream charts, live packet tables, and instant alert popups.
4. **Audit Logging & Analytics**: Store all security events in a multi-indexed SQLite database and provide CSV/PDF report generation for forensic analysis.

---

## 2. System Architecture & ASCII Diagram

```
                       +-----------------------------------+
                       |      Cyberpunk GUI (gui.py)       |
                       |  (CustomTkinter / Matplotlib UI)  |
                       +-----------------+-----------------+
                                         |
                                         v
                       +-----------------------------------+
                       |   Firewall Engine Orchestrator    |
                       |       (firewall_engine.py)        |
                       +--------+------------------+-------+
                                |                  |
                +---------------+                  +---------------+
                |                                                  |
                v                                                  v
  +---------------------------+                      +---------------------------+
  |    Packet Capture         |                      |    Rules Engine           |
  | (packet_capture.py)       |                      |    (rules.py)             |
  | (PyDivert / Scapy Worker) |                      +-------------+-------------+
  +-------------+-------------+                                    |
                |                                                  |
                +-----------------------+  +-----------------------+
                                        |  |
                                        v  v
                             +------------------------+
                             |     Packet Filter      |
                             |   (packet_filter.py)   |
                             +-----------+------------+
                                         |
                         +---------------+---------------+
                         |                               |
                         v                               v
           +---------------------------+   +---------------------------+
           |     Logger & Exporter     |   |    Statistics Engine      |
           | (logger.py / exporter.py) |   |    (statistics.py)        |
           +-------------+-------------+   +-------------+-------------+
                         |                               |
                         +---------------+---------------+
                                         |
                                         v
                           +---------------------------+
                           | SQLite DB (database.py)   |
                           |  (database/firewall.db)   |
                           +---------------------------+
```

---

## 3. Packet Flowchart

```
                 [ Network Packet Arrives ]
                             |
                             v
              +------------------------------+
              | Is PyDivert / WinDivert      |
              | Available & Admin Privileged?|
              +--------------+---------------+
                             |
                   +---------+---------+
                   |                   |
                ( Yes )              ( No )
                   |                   |
                   v                   v
      [ Active WinDivert Intercept ]   [ Passive Scapy / Socket Sniff ]
                   |                   |
                   +---------+---------+
                             |
                             v
               [ Extract Packet Headers ]
          (Src IP, Dst IP, Ports, Protocol, Size)
                             |
                             v
              [ Deep Packet Inspection ]
         (Detect DNS, HTTP, HTTPS Layer 7)
                             |
                             v
             [ Evaluate Rules Engine ]
      (Check IP, Port, & Protocol Rule Cache)
                             |
                +------------+------------+
                |                         |
            ( ALLOW )                 ( BLOCK )
                |                         |
                v                         v
     [ Forward Packet to OS ]    [ Drop Packet (Active) ]
                |                         |
                +------------+------------+
                             |
                             v
                [ Update Stats & DB Logs ]
                             |
                             v
                [ Trigger UI Alert Popup ]
```

---

## 4. Database Schema Design

The SQLite database (`firewall.db`) comprises 5 normalized, thread-safe tables:

1. **`Rules`**: Stores active security rules.
   - `id` (INTEGER PRIMARY KEY AUTOINCREMENT)
   - `rule_type` (TEXT: 'ALLOW' / 'BLOCK')
   - `target_type` (TEXT: 'IP' / 'PORT' / 'PROTOCOL')
   - `target_value` (TEXT)
   - `direction` (TEXT: 'IN' / 'OUT' / 'BOTH')
   - `is_temporary` (INTEGER: 0/1)
   - `duration_seconds` (INTEGER)
   - `created_at` (TIMESTAMP)

2. **`Logs`**: Stores audit records.
   - `id`, `timestamp`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `packet_size`, `action`, `reason`, `direction`

3. **`Blocked_IPs`**: Tracks blocked IP addresses.
4. **`Allowed_IPs`**: Tracks explicitly whitelisted IP addresses.
5. **`Statistics`**: Stores periodic snapshot analytics (PPM, total allowed/blocked, top active IP).

---

## 5. Key Modules Explanation

| File | Purpose | Key Classes / Functions |
|------|---------|-------------------------|
| `config.py` | Configuration & Design Tokens | `CYBERPUNK_THEME`, `PROTOCOL_MAP` |
| `utils.py` | Network Diagnostics & Validation | `is_valid_ip()`, `is_valid_port()`, `is_admin()` |
| `database.py` | SQLite Persistence Manager | `DatabaseManager` |
| `rules.py` | Rules Engine & Cache | `RuleEngine` |
| `packet_filter.py` | Layer 4 & Layer 7 Packet Inspector | `PacketFilter` |
| `packet_capture.py` | Multi-threaded Capture Engine | `PacketCaptureThread` |
| `logger.py` | Async Audit Logger | `LoggerSystem` |
| `statistics.py` | Metrics & PPM Engine | `StatisticsEngine` |
| `exporter.py` | CSV / PDF Generator | `LogExporter` |
| `firewall_engine.py`| Central Controller & Alerts | `FirewallEngine` |
| `gui.py` | CustomTkinter Cyberpunk Interface | `CyberpunkFirewallGUI` |
| `main.py` | Application Entry Point & UAC | `main()` |

---

## 6. Future Enhancements

1. **Stateful Connection Tracking**: Implement TCP state table tracking (SYN, SYN-ACK, ESTABLISHED, FIN) to prevent TCP SYN flood attacks.
2. **Deep Content Inspection (DCI)**: Add regular expression payload matching for malware signatures and SQL injection patterns.
3. **GeoIP Location Resolution**: Integrate MaxMind GeoIP offline database to display geographic country flags for destination IPs.
4. **Machine Learning Anomaly Detection**: Incorporate Isolation Forest / Random Forest models to detect zero-day traffic spikes.
5. **Cross-Platform eBPF Support**: Integrate eBPF (Extended Berkeley Packet Filter) for Linux kernel packet filtering.

---

## 7. Comprehensive Viva Voce Questions & Answers

**Q1: What is a Personal Firewall?**
*Answer*: A personal firewall is a host-based security application that inspects network traffic entering and leaving a single computer system, protecting it from unauthorized access and cyber threats according to defined security policies.

**Q2: What is the role of WinDivert in your application?**
*Answer*: WinDivert (Windows Packet Divert) is a kernel-level driver that intercepts network packets before the operating system processes them. It gives our Python application the capability to inspect packets and either forward them (`w.send()`) or drop them silently (`w.drop()`), achieving true active packet blocking.

**Q3: How does your system handle high packet volume without freezing the GUI?**
*Answer*: The application uses multi-threading and asynchronous queue buffering (`queue.Queue`). Packet capture runs in a dedicated thread (`PacketCaptureThread`), logging runs in a separate thread (`LoggerSystem`), and GUI updates occur on a non-blocking 1000ms timer loop.

**Q4: How do you identify protocol types like DNS, HTTP, and HTTPS?**
*Answer*: Protocol identification uses a hybrid approach: inspecting transport protocol numbers (TCP=6, UDP=17, ICMP=1), port numbers (53=DNS, 80=HTTP, 443=HTTPS), and inspecting packet payload headers (looking for HTTP methods or TLS Client Hello signatures).

**Q5: What is the difference between Temporary and Permanent Rules in your firewall?**
*Answer*: Permanent rules remain in the SQLite database until explicitly deleted by the user. Temporary rules have a Time-To-Live (TTL) duration in seconds; the `RuleEngine` automatically purges expired temporary rules during periodic rule reloads.
