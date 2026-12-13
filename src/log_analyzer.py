
import csv
import json
import re
import ipaddress

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

BASE_DIR = Path(__file__).resolve().parent.parent

REAL_LOG = BASE_DIR / "data" / "auth.log"
TEST_LOG = BASE_DIR / "data" / "test_auth.log"
REPORT_DIR = BASE_DIR / "reports"

SSH_FAILURE_PATTERN = re.compile(
    r"Failed password for .* from (\d{1,3}(?:\.\d{1,3}){3})"
)

THRESHOLD = 5


def read_log(file_path):
    if not file_path.exists():
        print(f"[WARNING] Log file not found: {file_path}")
        return []

    with file_path.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:
        return file.readlines()


def analyze_real_logs():
    lines = read_log(REAL_LOG)

    password_failures = sum(
        "password check failed" in line.lower()
        for line in lines
    )

    pam_failures = sum(
        "pam:" in line.lower()
        and "authentication failure" in line.lower()
        for line in lines
    )

    sudo_failed_attempts = sum(
        int(match.group(1))
        for line in lines
        if (match := re.search(
            r"(\d+) incorrect password attempts",
            line,
            re.I
        ))
    )

    return {
        "total_log_lines": len(lines),
        "password_failures": password_failures,
        "pam_failures": pam_failures,
        "explicit_sudo_failed_attempts": sudo_failed_attempts,
        "note": "Records may describe overlapping events."
    }


def analyze_test_logs():
    lines = read_log(TEST_LOG)
    ip_counter = Counter()

    for line in lines:
        match = SSH_FAILURE_PATTERN.search(line)

        if not match:
            continue

        source_ip = match.group(1)

        try:
            ipaddress.IPv4Address(source_ip)
        except ipaddress.AddressValueError:
            continue

        ip_counter[source_ip] += 1

    alerts = []

    for source_ip, attempts in ip_counter.items():
        if attempts >= THRESHOLD:
            alerts.append({
                "source_ip": source_ip,
                "failed_attempts": attempts,
                "severity": "HIGH",
                "message": "Possible SSH brute-force activity"
            })

    return {
        "total_test_log_lines": len(lines),
        "unique_source_ips": len(ip_counter),
        "alerts": alerts,
        "note": (
            "This analysis uses synthetic test data. "
            "An alert does not confirm compromise."
        )
    }


def save_report(real_results, test_results):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report = {
        "project": "Security Log Analyzer and Threat Detection Dashboard",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "real_system_log_analysis": real_results,
        "synthetic_test_log_analysis": test_results
    }

    report_path = REPORT_DIR / "security_report.json"

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print(f"[SUCCESS] JSON report saved: {report_path}")


def save_csv_report(test_results):
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    csv_path = REPORT_DIR / "security_alerts.csv"

    with csv_path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        fieldnames = [
            "source_ip",
            "failed_attempts",
            "severity",
            "message",
            "data_type"
        ]

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()

        for alert in test_results["alerts"]:
            writer.writerow({
                "source_ip": alert["source_ip"],
                "failed_attempts": alert["failed_attempts"],
                "severity": alert["severity"],
                "message": alert["message"],
                "data_type": "Synthetic test data"
            })

    print(f"[SUCCESS] CSV report saved: {csv_path}")


def main():
    print("\n=== SECURITY LOG ANALYZER ===")

    real_results = analyze_real_logs()
    test_results = analyze_test_logs()

    print("\nREAL SYSTEM LOG ANALYSIS:")
    print(json.dumps(real_results, indent=4))

    print("\nSYNTHETIC TEST LOG ANALYSIS:")
    print(json.dumps(test_results, indent=4))

    save_report(real_results, test_results)
    save_csv_report(test_results)


if __name__ == "__main__":
    main()
