# SIEM Log Analyzer

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)

A Python-based SIEM log analysis tool that parses, correlates, and analyzes security logs from multiple sources to detect threats. Identifies brute-force attacks, privilege escalation, port scanning, and anomalous after-hours access patterns.

---

## Features

- **Multi-Format Log Parsing** - Supports Syslog, Windows Event Log (XML), and CSV firewall logs with auto-detection
- **Brute-Force Detection** - Identifies repeated failed authentication from the same source within a sliding time window
- **Privilege Escalation Monitoring** - Flags sudo, new accounts, group changes, and service installations
- **Port Scan Detection** - Detects sequential and distributed port scanning by unique destination ports per source
- **After-Hours Access Alerts** - Identifies logins outside business hours, including weekends
- **Severity-Based Color Output** - Color-coded CRITICAL, HIGH, MEDIUM, LOW, INFO levels
- **Correlation Engine** - Cross-references events across sources to surface attack patterns
- **Summary Reporting** - Tabular summaries with breakdowns by severity and detection rule

---

## Project Structure

```
siem-log-analyzer/
|-- analyzer.py                  # Main entry point
|-- requirements.txt             # Python dependencies
|-- parsers/
|   |-- __init__.py
|   |-- syslog_parser.py         # Syslog format parser
|   |-- windows_event_parser.py  # Windows Event XML parser
|   |-- firewall_parser.py       # CSV firewall log parser
|-- detectors/
|   |-- __init__.py
|   |-- brute_force.py           # Brute-force login detection
|   |-- privilege_escalation.py  # Privilege escalation detection
|   |-- port_scan.py             # Port scan detection
|   |-- after_hours.py           # After-hours access detection
|-- utils/
|   |-- __init__.py
|   |-- formatter.py             # Colored terminal output and tables
|-- sample_logs/
|   |-- auth.log                 # Sample syslog with SSH activity
|   |-- windows_security.xml     # Sample Windows security events
|   |-- firewall.csv             # Sample firewall connection logs
```

---

## Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Setup

```bash
# Clone the repository
git clone https://github.com/seanibeziako/siem-log-analyzer.git
cd siem-log-analyzer

# Install dependencies
pip install -r requirements.txt
```

---

## Usage

### Quick Demo

Run the analyzer against the included sample log files:

```bash
python analyzer.py --demo
```

### Analyze Custom Log Files

```bash
# Single file (auto-detects format)
python analyzer.py /var/log/auth.log

# Multiple files of different types
python analyzer.py auth.log events.xml firewall.csv

# Force a specific log type
python analyzer.py --type syslog custom_auth.log

# Adjust detection thresholds
python analyzer.py --brute-threshold 3 --scan-threshold 15 auth.log

# Custom business hours (24h format)
python analyzer.py --business-start 8 --business-end 18 auth.log
```

### Command-Line Options

| Option              | Description                                      | Default |
|---------------------|--------------------------------------------------|---------|
| `--demo`            | Run with included sample log files               | -       |
| `--type`            | Force log type (syslog, windows_event, firewall) | Auto    |
| `--brute-threshold` | Failed login count to trigger brute-force alert  | 5       |
| `--scan-threshold`  | Unique ports to trigger port scan alert           | 10      |
| `--business-start`  | Business hours start (24h)                       | 7       |
| `--business-end`    | Business hours end (24h)                         | 19      |
| `--no-color`        | Disable colored terminal output                  | Off     |

---

## Sample Output

```
[*] Parsing Log Files
--------------------
  [+] Parsed 30 entries from sample_logs/auth.log (syslog)
  [+] Parsed 12 entries from sample_logs/windows_security.xml (windows_event)
  [+] Parsed 29 entries from sample_logs/firewall.csv (firewall)

  [+] Total entries collected: 71

[*] Running Detection Rules
---------------------------
  [*] Checking for brute-force attacks...
      Found 3 alert(s)
  [*] Checking for privilege escalation...
      Found 6 alert(s)
  [*] Checking for port scanning activity...
      Found 1 alert(s)
  [*] Checking for after-hours access...
      Found 3 alert(s)

[*] Alerts
----------
  [HIGH] Brute Force Attempt
    Source:      192.168.1.100:root
    Description: 8 failed login attempts from 192.168.1.100:root within 10 minutes
    Time Range:  2026-01-15 08:45:12 --> 2026-01-15 08:45:33

  [HIGH] Port Scan Detected
    Source:      172.16.50.100
    Description: Distributed port scan from 172.16.50.100 - 20 unique ports targeted in 5 minutes

  [HIGH] Privilege Escalation
    Source:      DC01.corp.local
    Description: New user account created - Subject: compromised_admin, Target: backdoor_user

  [MEDIUM] After-Hours Access
    Source:      webserver01
    Description: After-hours (22:15:44) login - User: admin on webserver01

[*] Analysis Summary
--------------------
  +-----------------------+---------+
  | Metric                |   Value |
  +-----------------------+---------+
  | Log files processed   |       3 |
  | Total log entries     |      71 |
  | Total alerts          |      13 |
  +-----------------------+---------+
```

---

## Detection Rules

### Brute Force
Monitors for multiple failed authentication attempts from the same source IP or username within a sliding time window. Triggers on both SSH (syslog) and Windows logon failures (Event ID 4625).

### Privilege Escalation
Tracks privilege-related events including:
- Windows Event ID 4672 (special privileges assigned)
- Event ID 4720 (user account creation)
- Event IDs 4728, 4732, 4756 (group membership changes)
- Event ID 7045 (new service installation)
- Syslog sudo and su usage

### Port Scanning
Analyzes firewall logs for a single source IP connecting to an unusually high number of distinct destination ports. Distinguishes between sequential scans (higher severity) and distributed scans.

### After-Hours Access
Flags successful authentication events occurring outside configurable business hours (default 07:00-19:00). Weekend logins receive elevated severity.

---

## Technologies Used

- **Python 3** - Core language
- **colorama** - Cross-platform colored terminal output
- **tabulate** - Formatted summary tables
- **python-dateutil** - Flexible date/time parsing
- **xml.etree.ElementTree** - Windows Event Log XML parsing
- **csv** - Firewall log parsing
- **re** - Regular expression-based syslog parsing

---

## About the Author

**Sean Ibeziako** - Cybersecurity student with a 3.8 GPA, currently pursuing CompTIA A+ and Security+ certifications. With hands-on IT support experience and a passion for defensive security, Sean is building a portfolio of practical security tools while working toward a career as a SOC Analyst. This project demonstrates core SIEM concepts including log ingestion, parsing, normalization, correlation, and alerting - the same workflows used in enterprise security operations centers.

- GitHub: [github.com/seanibeziako](https://github.com/seanibeziako)

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
