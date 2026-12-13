
# Security Architecture
## Security Log Analyzer & Threat Detection Dashboard

### 1. Introduction

The Security Log Analyzer is a Python-based defensive security tool that processes authentication logs and identifies suspicious SSH login patterns.

The architecture separates real system log analysis from synthetic test log analysis to avoid confusing controlled test events with actual system activity.

### 2. Architecture Components

**Log Input Layer**
- `data/auth.log`: Locally collected authentication-related system records.
- `data/test_auth.log`: Synthetic SSH authentication failure records used for controlled testing.

**Log Processing Layer**
- Reads log files.
- Extracts relevant authentication events.
- Identifies SSH failed-password patterns.

**Validation Layer**
- Extracts source IPv4 addresses.
- Validates addresses using Python's `ipaddress` module.
- Excludes invalid addresses from detection.

**Detection Layer**
- Counts failed SSH attempts for each valid source IP.
- Compares the count against a configurable threshold.
- Generates a HIGH severity alert when the threshold is reached.

**Reporting Layer**
- Generates a JSON analysis report.
- Exports detected alerts to CSV.
- Records the report generation timestamp in UTC.

### 3. Data Flow

1. The analyzer reads the configured log files.
2. Real system records are processed separately.
3. Synthetic test records are examined for SSH authentication failures.
4. Source IP addresses are extracted and validated.
5. Failed attempts are grouped by source IP.
6. Attempt counts are compared with the threshold.
7. Matching events generate alerts.
8. Analysis results are exported into JSON and CSV files.

### 4. Detection Configuration

| Parameter | Configuration |
|---|---|
| Detection method | Failed SSH password pattern |
| IP validation | IPv4 validation |
| Default threshold | 5 failed attempts |
| Alert severity | HIGH |
| Output formats | JSON and CSV |

### 5. Security Controls

- Input validation before event counting.
- Separation of real and synthetic data.
- Configurable detection threshold.
- Structured reporting.
- Explicit warning that alerts do not confirm compromise.

### 6. Trust Boundaries

The input log files are treated as untrusted data.

The analyzer does not execute commands or interact with source IP addresses. It only reads log records and generates local reports.

### 7. Limitations

- Static file analysis rather than continuous monitoring.
- Fixed threshold-based detection.
- No external threat-intelligence integration.
- No SIEM integration.
- No automated incident response.
- No web dashboard interface implemented yet.

### 8. Future Architecture Improvements

- Real-time log ingestion.
- Web dashboard and alert visualization.
- Threat-intelligence integration.
- Additional anomaly detection rules.
- Centralized log collection.
- Role-based access control for dashboard users.

### 9. Conclusion

The architecture provides a modular foundation for authentication log analysis and basic SSH brute-force pattern detection. It demonstrates log processing, IP validation, alert generation, and structured security reporting.
