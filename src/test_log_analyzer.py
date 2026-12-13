
import tempfile
import unittest
from pathlib import Path

import log_analyzer


class TestSecurityLogAnalyzer(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_log = Path(self.temp_dir.name) / "test_auth.log"

        self.original_test_log = log_analyzer.TEST_LOG
        log_analyzer.TEST_LOG = self.test_log

    def tearDown(self):
        log_analyzer.TEST_LOG = self.original_test_log
        self.temp_dir.cleanup()

    def run_analysis(self, log_entries):
        self.test_log.write_text(
            "\n".join(log_entries),
            encoding="utf-8"
        )

        return log_analyzer.analyze_test_logs()

    def create_log_entries(self, ip, count):
        return [
            f"Dec 13 15:00:{i:02d} kali sshd[410{i}]: "
            f"Failed password for root from {ip} port 50101 ssh2"
            for i in range(count)
        ]

    def test_five_failed_attempts_generate_high_alert(self):
        entries = self.create_log_entries("192.168.1.50", 5)
        result = self.run_analysis(entries)

        self.assertEqual(result["unique_source_ips"], 1)
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(result["alerts"][0]["severity"], "HIGH")
        self.assertEqual(result["alerts"][0]["failed_attempts"], 5)

    def test_four_failed_attempts_generate_no_alert(self):
        entries = self.create_log_entries("192.168.1.50", 4)
        result = self.run_analysis(entries)

        self.assertEqual(len(result["alerts"]), 0)

    def test_no_failed_attempts_generate_no_alert(self):
        result = self.run_analysis([])

        self.assertEqual(result["unique_source_ips"], 0)
        self.assertEqual(len(result["alerts"]), 0)

    def test_multiple_ips_are_analyzed_separately(self):
        entries = (
            self.create_log_entries("192.168.1.50", 5)
            + self.create_log_entries("10.0.0.25", 2)
        )

        result = self.run_analysis(entries)

        self.assertEqual(result["unique_source_ips"], 2)
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(
            result["alerts"][0]["source_ip"],
            "192.168.1.50"
        )

    def test_invalid_ip_is_not_counted(self):
        entries = self.create_log_entries("999.999.999.999", 5)
        result = self.run_analysis(entries)

        self.assertEqual(result["unique_source_ips"], 0)
        self.assertEqual(len(result["alerts"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
