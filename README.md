## Objective

A console-based Network Monitoring & Log Analysis System built in C++11 that parses network logs, detects security threats, and generates detailed reports using Object-Oriented Programming and multi-threaded processing.

---

## Features

### 1. Log Parsing

- Load and parse CSV or space-delimited log files
- Multi-threaded parsing (auto-scales to CPU cores)
- Handles malformed/invalid entries gracefully
- Auto-sorts logs by timestamp after parsing

### 2. Activity Analysis

- Total request count, unique IP count, error record count
- Top 10 most active source IPs
- Event type distribution breakdown
- Hourly activity heatmap
- Status code distribution

### 3. Threat Detection

Five detection modules run in parallel:

- **Excessive Requests** — flags IPs exceeding request limit within a time window (default: 100 req / 300s) → severity: HIGH
- **Failed Logins** — flags IPs with repeated failed LOGIN events (default: 5 attempts / 300s) → severity: CRITICAL
- **Blocked IPs** — flags any access from pre-configured blocked IP list → severity: CRITICAL
- **Traffic Spikes** — detects per-minute request bursts above threshold (default: 1000 req/min) → severity: MEDIUM
- **Custom Rules** — keyword-based rule matching on event type or message → severity: MEDIUM

Alerts are sorted by severity: `CRITICAL > HIGH > MEDIUM > LOW`

### 4. Search & Filter

- Search by IP address or wildcard pattern (e.g., `192.168.1.*`)
- Search by date/time range (`YYYY-MM-DD HH:MM:SS` format)
- Search by event type (`LOGIN`, `ACCESS`, `DOWNLOAD`, etc.)
- Filter: suspicious activities (blocked IPs + failed logins)
- Filter: error records (status codes 400+ or 0)

### 5. Report Export

- **Full Text Report** → `report.txt` — executive summary, top sources, findings, recommendations
- **Logs CSV** → `logs_export.csv` — all parsed log records
- **Alerts CSV** → `alerts_export.csv` — all generated security alerts

### 6. Configuration

- Load custom settings from `.ini` file at runtime
- Configurable: max requests per IP, failed login threshold, traffic spike threshold, time window
- Add/remove blocked IPs dynamically
- Define custom keyword rules

### 7. Sample Data Generator

- Generates realistic synthetic log data
- Embeds pre-seeded attack patterns (brute-force, blocked IP access, traffic spikes)
- Configurable record count

---

## Project Structure

```
NetworkLogMonitor/
├── network_monitor.cpp     # Main source code (all classes in one file)
├── sample_logs.csv         # Auto-generated sample log data
├── config.ini              # Optional configuration file
├── report.txt              # Generated full text report
├── logs_export.csv         # Exported logs
├── alerts_export.csv       # Exported alerts
└── README.md               # This file
```

---

## How to Compile & Run

### Requirements

- A C++11 compatible compiler (g++ recommended)
- Works on Windows, Linux, and macOS

### Compile

```bash
g++ -std=c++11 -pthread network_monitor.cpp -o network_monitor
```

### Run (Interactive Dashboard)

```bash
# Linux / macOS
./network_monitor

# Windows
network_monitor.exe
```

### Run (Command-Line Mode)

```bash
# Generate sample data
./network_monitor --generate sample_logs.csv 5000

# Auto-analyze a log file (outputs report.txt, logs_export.csv, alerts_export.csv)
./network_monitor --analyze sample_logs.csv
```

---

## How to Test Each Feature

### Generate Sample Data

```
Main Menu → 2 (Generate Sample Dataset)
Enter filename: sample_logs.csv
Enter count: 5000
Output: 5000 records with seeded attack patterns
```

### Load & Parse Log File

```
Main Menu → 1 (Load Log File)
Enter path: sample_logs.csv
Output: record count, parse time (ms), valid/invalid split, alert count
```

### View Statistics

```
Main Menu → 3 (View Statistics)
Shows: total requests, unique IPs, error count
       Top 10 active IPs, event type distribution
```

### View Security Alerts

```
Main Menu → 4 (View Security Alerts)
Shows: all alerts sorted by severity
       Each alert displays: severity, type, description, source IP
```

### Search by IP (Wildcard)

```
Main Menu → 5 (Search Records) → 1 (IP Address)
Enter: 192.168.1.*
Output: all logs matching that subnet
```

### Search by Time Range

```
Main Menu → 5 (Search Records) → 2 (Date/Time Range)
Enter start: 2024-01-01 00:00:00
Enter end:   2024-01-01 23:59:59
Output: all records in that window
```

### Filter Suspicious Activity

```
Main Menu → 6 (Filter Records) → 1 (Suspicious Activities)
Output: blocked IP accesses + failed login attempts
```

### Export Full Report

```
Main Menu → 7 (Export Reports) → 1 (Full Text Report)
Output: report.txt with executive summary and recommendations
```

### Load Custom Config

```
Main Menu → 8 (Load Configuration)
Enter path: config.ini
Output: applied thresholds and blocked IP count
```

### Test Brute-Force Detection

```
In sample data: IP 192.168.1.10 has 20 failed LOGIN attempts (entries 100–120)
Expected alert: [CRITICAL] FailedLogin — "IP 192.168.1.10 had X failed login attempts..."
```

### Test Blocked IP Detection

```
In sample data: IP 192.168.255.255 appears at entry 300
Expected alert: [CRITICAL] BlockedIP — "Access attempt from blocked IP: 192.168.255.255"
```

---

## Sample `config.ini`

```ini
# Network Monitor Configuration
maxRequestsPerIP=100
failedLoginThreshold=5
trafficSpikeThreshold=1000
timeWindowSeconds=300

# Additional blocked IPs
blockedIP=203.0.113.50
blockedIP=198.51.100.1

# Custom keyword rules
customRule=Malformed request
customRule=Permission denied
```

---

## Log File Format

Logs must be **comma-delimited** with exactly 6 fields:

```
YYYY-MM-DD HH:MM:SS, SourceIP, DestIP, EventType, StatusCode, Message
```

**Example:**

```
2024-06-01 10:23:45,192.168.1.10,10.0.0.1,LOGIN,401,Invalid credentials
2024-06-01 10:23:47,192.168.1.11,10.0.0.1,ACCESS,200,Resource accessed
2024-06-01 10:23:50,10.0.0.99,10.0.0.1,DOWNLOAD,200,File downloaded
```

**Supported Event Types:** `LOGIN`, `LOGOUT`, `ACCESS`, `DOWNLOAD`, `UPLOAD`

**Status Codes:** Standard HTTP codes — 200 (success), 401/403 (auth errors), 500 (server error)

---

## Sample Output Screenshots

### Main Menu

![Main Menu](screenshots/01_main_menu.png)

### Generate Sample Data

![Generate Sample Data](screenshots/02_generate_sample_data.png)

### Load Log File

![Load Log File](screenshots/03_load_log_file.png)

### Activity Statistics

![Activity Statistics](screenshots/04_activity_statistics.png)

### Security Alerts

![Security Alerts](screenshots/05_security_alerts.png)

### Search by IP (Wildcard)

![Search by IP](screenshots/06_search_by_ip.png)

### Search by Time Range

![Search by Time Range](screenshots/07_search_by_time_range.png)

### Filter Suspicious Activity

![Filter Suspicious](screenshots/08_filter_suspicious.png)

### Exported Full Report

![Full Report](screenshots/09_full_report.png)

### Customizable Threat Thresholds

![Customizable Threat Thresholds](screenshots/10_customizable_threat_thresholds.png)

---

## OOP Design

| Class                 | Responsibility                                              |
| --------------------- | ----------------------------------------------------------- |
| `NetworkLog`          | Data struct for a single log entry                          |
| `Alert`               | Data struct for a generated security alert                  |
| `AnalysisStats`       | Data struct for aggregated analysis results                 |
| `Config`              | Loads and stores all configurable thresholds and rules      |
| `Utils`               | Static helpers: string split/trim, timestamp parse, ID gen  |
| `LogParser`           | Parses log files (single or multi-threaded)                 |
| `Analyzer`            | Computes statistics and distributions from parsed logs      |
| `ThreatDetector`      | Runs 5 parallel detection modules, returns sorted alerts    |
| `SearchEngine`        | IP/time/event search and suspicious/error filtering         |
| `ReportGenerator`     | Exports text reports and CSV files                          |
| `SampleDataGenerator` | Creates synthetic log data with embedded attack scenarios   |
| `Dashboard`           | CLI menu loop — orchestrates all components                 |

**Principles used:** Encapsulation, single-responsibility classes, STL (`vector`, `map`, `unordered_map`, `set`), multi-threading (`std::thread`, `std::mutex`)

---

## Evaluation Criteria Mapping

| Criteria            | Weight | Implementation                                                        |
| ------------------- | ------ | --------------------------------------------------------------------- |
| OOP Design          | 30%    | 12 classes with encapsulation, constructors, static utilities         |
| Functionality       | 25%    | All 7 feature modules fully implemented                               |
| Multi-threading     | 20%    | Parallel log parsing + 5 concurrent threat detection threads          |
| Code Clarity        | 10%    | Modular classes, consistent naming, section comments                  |
| Error Handling      | 10%    | Try/catch on all file ops, invalid log entries marked and counted     |
| Reporting System    | 5%     | 3 export formats: full text report, logs CSV, alerts CSV              |

---

## Author

**Name:** Faizan Ahmad  
**Internship Program:** Teyzix Core — June Batch  
**Task:** CPP-INT-2 — Network Monitoring & Log Analysis System (CLI + Multi-threading)
