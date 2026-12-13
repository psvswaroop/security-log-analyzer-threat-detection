
# Testing Report
## Security Log Analyzer & Threat Detection Dashboard

### 1. Introduction

This document describes the testing performed on the Security Log Analyzer project.

The objective is to verify SSH authentication failure detection, IP address validation, alert generation, and handling of different log input scenarios.

### 2. Testing Environment

| Component | Details |
|---|---|
| Operating System | Kali Linux |
| Programming Language | Python 3 |
| Testing Framework | unittest |
| Test File | src/test_log_analyzer.py |
| Analyzer File | src/log_analyzer.py |

### 3. Test Cases

#### Test Case 1: Five Failed SSH Attempts

- Input: Five failed SSH login attempts from 192.168.1.50.
- Expected Result: HIGH severity alert.
- Actual Result: HIGH alert generated successfully.
- Status: PASS.

#### Test Case 2: Four Failed SSH Attempts

- Input: Four failed SSH login attempts from one IP address.
- Expected Result: No alert.
- Actual Result: No alert generated.
- Status: PASS.

#### Test Case 3: No Failed Attempts

- Input: Empty test log.
- Expected Result: No alert.
- Actual Result: No alert generated.
- Status: PASS.

#### Test Case 4: Multiple Source IP Addresses

- Input:
  - 192.168.1.50: Five failed attempts.
  - 10.0.0.25: Two failed attempts.
- Expected Result: IP addresses analyzed separately, with an alert only for the first IP.
- Actual Result: Both IP addresses counted separately and one HIGH alert generated.
- Status: PASS.

#### Test Case 5: Invalid IPv4 Address

- Input: 999.999.999.999 with five failed attempts.
- Expected Result: Invalid address rejected and no alert generated.
- Actual Result: Invalid address excluded from analysis.
- Status: PASS.

### 4. Test Execution

Command:

```bash
python3 -m unittest discover -s src -v
```

Verified execution summary:

```text
Ran 5 tests in 0.004s

OK
```

### 5. Test Summary

| Metric | Result |
|---|---:|
| Total test cases | 5 |
| Passed | 5 |
| Failed | 0 |
| Success rate | 100% |

### 6. Report Generation Verification

The analyzer successfully generated:

- reports/security_report.json
- reports/security_alerts.csv

Both output files were verified through terminal commands.

### 7. Observations

- The detection threshold works as configured.
- Multiple source IP addresses are analyzed independently.
- Invalid IPv4 addresses are rejected.
- JSON and CSV reporting functions operate successfully.
- Synthetic test data is kept separate from real system logs.

### 8. Limitations

- Testing uses static log files.
- The test suite does not perform live SSH attack simulations.
- Detection is based on a fixed threshold.
- No real-time monitoring or SIEM integration has been tested.
- The HIGH alert from synthetic data does not confirm an actual security incident.

### 9. Conclusion

All five implemented automated test cases passed successfully.

The results demonstrate that the current analyzer can identify configured SSH failure patterns, validate IPv4 addresses, generate alerts, and produce structured reports under the tested conditions.

## Automated Unit Test Results

The automated test suite was executed using Python's unittest framework.

Command:
`python3 -m unittest discover -s src -p 'test_*.py' -v`

### Test cases

| Test case | Expected result | Status |
|---|---|---|
| Five failed attempts generate HIGH alert | HIGH alert generated | PASS |
| Four failed attempts generate no alert | No alert generated | PASS |
| Invalid IP is not counted | Invalid IP ignored | PASS |
| Multiple IPs analyzed separately | IPs analyzed independently | PASS |
| No failed attempts generate no alert | No alert generated | PASS |

**Total tests:** 5  
**Passed:** 5  
**Failed:** 0  

All five automated tests passed.

