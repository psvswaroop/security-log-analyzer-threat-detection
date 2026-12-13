
# Security Log Analyzer & Threat Detection Dashboard

## 1. Project Overview

The Security Log Analyzer & Threat Detection Dashboard is a Python-based cybersecurity project designed to analyze authentication logs, identify suspicious login activity, detect potential SSH brute-force patterns, and generate security alerts.

The project uses Python to process log files, validate source IP addresses, count failed authentication attempts, and generate structured JSON and CSV reports.

It is developed and tested in Kali Linux.

## 2. Project Objectives

- Analyze authentication-related system logs.
- Identify repeated SSH login failures.
- Detect potential brute-force activity based on a configurable threshold.
- Validate IPv4 addresses before processing events.
- Generate HIGH severity alerts for suspicious patterns.
- Export analysis results into JSON and CSV formats.
- Perform automated testing to verify detection logic.

## 3. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3 | Log analysis and detection |
| Kali Linux | Development environment |
| Regular Expressions | Log pattern extraction |
| ipaddress | IPv4 validation |
| JSON | Structured security reports |
| CSV | Security alert exports |
| unittest | Automated testing |
| Git | Version control |

## 4. Project Architecture

```text
Security Log Analyzer
        |
        v
   Log Collection
        |
        +----------------------+
        |                      |
        v                      v
 Real System Logs       Synthetic Test Logs
        |                      |
        v                      v
 Authentication         SSH Failure
 Log Analysis            Detection
        |                      |
        |                IP Validation
        |                      |
        |                Attempt Counting
        |                      |
        |                Threshold Check
        |                      |
        |                Alert Generation
        |                      |
        +----------+-----------+
                   |
                   v
             Report Generation
                   |
             +-----+-----+
             |           |
             v           v
          JSON         CSV
          Report       Report
```

## 5. Project Structure

```text
codomax-module-06-security-log-analyzer/
│
├── data/
│   ├── auth.log
│   └── test_auth.log
│
├── docs/
│
├── reports/
│   ├── security_report.json
│   └── security_alerts.csv
│
├── screenshots/
│
├── src/
│   ├── log_analyzer.py
│   └── test_log_analyzer.py
│
└── README.md
```

## 6. Key Features

### Authentication Log Analysis

Processes locally collected authentication-related journal records and identifies password-check failures, PAM failures, and explicit sudo failed-attempt counts.

### SSH Brute-Force Detection

Identifies repeated SSH authentication failures originating from the same source IP address.

### IP Address Validation

Uses Python's built-in `ipaddress` module to reject invalid IPv4 addresses before counting events.

### Alert Generation

Generates a HIGH severity alert when the number of failed SSH login attempts from an IP address reaches the configured threshold.

Default threshold: 5 attempts.

### JSON Report

Generates a structured report containing analysis results and a UTC timestamp.

Output: `reports/security_report.json`

### CSV Report

Exports detected alerts into a CSV file for further analysis.

Output: `reports/security_alerts.csv`

## 7. Installation and Execution

### Requirements

- Kali Linux
- Python 3
- Git

No external Python packages are required for the current implementation.

### Clone the Repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd codomax-module-06-security-log-analyzer
```

### Run the Analyzer

```bash
python3 src/log_analyzer.py
```

### Run Automated Tests

```bash
python3 -m unittest discover -s src -v
```

## 8. Testing Report

The project includes five automated unit tests.

| Test Case | Expected Result |
|---|---|
| Five failed SSH attempts | HIGH alert |
| Four failed SSH attempts | No alert |
| No failed attempts | No alert |
| Multiple source IP addresses | Separate IP analysis |
| Invalid IPv4 address | Rejected |

Latest test execution:

**5 tests passed successfully.**

## 9. Sample Detection Result

Synthetic test data:

```text
Source IP: 192.168.1.50
Failed Attempts: 5
Severity: HIGH
Alert: Possible SSH brute-force activity
```

This is a controlled test scenario using synthetic log entries. It does not represent a confirmed real-world attack.

## 10. Security Considerations

- Real system logs and synthetic test logs are analyzed separately.
- Invalid IPv4 addresses are excluded from detection.
- Alerts indicate suspicious patterns and do not prove compromise.
- Log files may contain sensitive information and should be handled securely.
- Testing should only be performed on systems and data for which authorization exists.

## 11. Current Limitations

- The current implementation analyzes static log files rather than monitoring logs continuously.
- SSH brute-force detection uses a configurable fixed threshold.
- The current analyzer does not integrate with a SIEM platform.
- No automated IP reputation or threat-intelligence lookup is implemented.
- The dashboard visualization interface is not yet implemented.
- Detection accuracy depends on the format and completeness of the input logs.

## 12. Future Enhancements

- Develop a web-based security dashboard.
- Add real-time log monitoring.
- Integrate IP reputation and threat-intelligence sources.
- Add configurable detection thresholds.
- Introduce additional authentication anomaly detection rules.
- Improve alert visualization and filtering.

## 13. Project Deliverables

- Python source code
- Security architecture
- Automated testing module
- JSON security report
- CSV alert report
- Project documentation
- Demonstration video
- LinkedIn project post

## 14. Author

**PALAVALLI SAI VENKATA SWAROOP**

Cybersecurity | Network Security | VAPT | Application Security | Threat Intelligence | IAM
