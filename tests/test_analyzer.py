from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from soc_log_analyzer.cli import analyze_file, main
from soc_log_analyzer.models import Severity
from soc_log_analyzer.parsers import detect_log_type, parse_auth_log, parse_ebpf_log, parse_http_log


class TestLogParsersAndDetectors(unittest.TestCase):
    def test_auth_bruteforce_and_post_failure_login(self) -> None:
        sample = Path(__file__).resolve().parents[1] / "samples" / "auth_sample.log"
        report = analyze_file(sample, log_type="auto", threshold=5, window_seconds=120, default_year=2026)

        self.assertEqual(report.log_type, "auth")
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("AUTH-001", rule_ids)
        self.assertIn("AUTH-002", rule_ids)
        self.assertIn("AUTH-003", rule_ids)
        self.assertIn("185.220.101.45", report.iocs["suspicious_ips"])

        crit = [f for f in report.findings if f.rule_id == "AUTH-002"][0]
        self.assertEqual(crit.severity, Severity.CRITICAL)
        self.assertEqual(crit.mitre_technique, "T1078")

    def test_auth_sliding_window_respects_time_gap(self) -> None:
        lines = [
            "Dec 25 01:00:00 host sshd[1]: Failed password for root from 203.0.113.10 port 1000 ssh2",
            "Dec 25 01:00:10 host sshd[2]: Failed password for root from 203.0.113.10 port 1001 ssh2",
            "Dec 25 01:10:00 host sshd[3]: Failed password for root from 203.0.113.10 port 1002 ssh2",
            "Dec 25 01:10:10 host sshd[4]: Failed password for root from 203.0.113.10 port 1003 ssh2",
        ]
        _, events = parse_auth_log(lines, default_year=2026)
        self.assertEqual(len(events), 4)

        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as tf:
            tf.write("\n".join(lines))
            tmp_path = Path(tf.name)

        try:
            report = analyze_file(tmp_path, log_type="auth", threshold=3, window_seconds=60, default_year=2026)
            self.assertEqual(report.findings, [])
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_http_sqli_xss_traversal_and_scanners(self) -> None:
        sample = Path(__file__).resolve().parents[1] / "samples" / "http_access_sample.log"
        report = analyze_file(sample, log_type="auto")

        self.assertEqual(report.log_type, "http")
        rule_ids = {f.rule_id for f in report.findings}
        self.assertTrue({"WEB-001", "WEB-002", "WEB-003", "WEB-004", "WEB-005"}.issubset(rule_ids))
        self.assertIn("198.51.100.42", report.iocs["suspicious_ips"])
        self.assertIn("198.51.100.77", report.iocs["suspicious_ips"])

    def test_http_4xx_burst_rule(self) -> None:
        lines = [
            f'192.0.2.99 - - [25/Dec/2026:11:00:{i:02d} +0000] "GET /page{i} HTTP/1.1" 404 128 "-" "Mozilla/5.0"'
            for i in range(16)
        ]
        _, events = parse_http_log(lines)
        self.assertEqual(len(events), 16)

        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as tf:
            tf.write("\n".join(lines))
            tmp_path = Path(tf.name)

        try:
            report = analyze_file(tmp_path, log_type="http", http_burst_threshold=15, http_window_seconds=60)
            self.assertIn("WEB-006", {f.rule_id for f in report.findings})
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_ebpf_telemetry_detection(self) -> None:
        sample = Path(__file__).resolve().parents[1] / "samples" / "ebpf_monitor_sample.log"
        report = analyze_file(sample, log_type="auto")

        self.assertEqual(report.log_type, "ebpf")
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("EBPF-001", rule_ids)
        self.assertIn("EBPF-002", rule_ids)
        self.assertIn("/etc/shadow", report.iocs["flagged_paths"])
        self.assertIn("/tmp/payload.bin", report.iocs["flagged_paths"])

    def test_cli_json_and_markdown_output(self) -> None:
        sample = Path(__file__).resolve().parents[1] / "samples" / "ebpf_monitor_sample.log"
        with tempfile.TemporaryDirectory() as td:
            json_out = Path(td) / "report.json"
            md_out = Path(td) / "report.md"

            rc1 = main(["analyze", str(sample), "--format", "json", "--out", str(json_out)])
            rc2 = main(["analyze", str(sample), "--format", "md", "--out", str(md_out)])

            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)

            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["log_type"], "ebpf")
            self.assertGreaterEqual(parsed["severity_counts"]["CRITICAL"], 1)
            self.assertIn("# SOC Log Triage Report", md_out.read_text(encoding="utf-8"))

    def test_detect_log_type_raises_on_unknown(self) -> None:
        with self.assertRaises(ValueError):
            detect_log_type(["random unformatted text line", ""])


if __name__ == "__main__":
    unittest.main()
