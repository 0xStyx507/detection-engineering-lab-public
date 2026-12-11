import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

from detection_lab.detection import RuleSettings, detect
from detection_lab.events import AuthEvent, EventError, read_events

ROOT = Path(__file__).resolve().parents[1]
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def event(number, seconds, outcome="failure", scope="lab-a", account="demo-a"):
    return AuthEvent(str(number), START + timedelta(seconds=seconds), scope, account, outcome)


def record(**changes):
    return {
        "event_id": "example",
        "timestamp": "2026-01-01T00:00:00Z",
        "scope": "lab-a",
        "account": "demo-a",
        "outcome": "failure",
        "synthetic": True,
    } | changes


class DetectionTests(unittest.TestCase):
    def test_correlates_in_any_input_order_and_reports_evidence(self):
        events = [event(4, 140, "success"), event(2, 60), event(1, 10), event(3, 100)]
        alert, = detect(events)
        self.assertEqual(alert["failure_count"], 3)
        self.assertEqual(alert["success_event_id"], "4")
        self.assertEqual([item["event_id"] for item in alert["evidence"]], ["1", "2", "3", "4"])

    def test_normal_retry_does_not_alert(self):
        self.assertEqual(detect([event(1, 40), event(2, 50, "success")]), [])

    def test_failures_without_success_do_not_alert(self):
        self.assertEqual(detect([event(1, 40), event(2, 50), event(3, 60)]), [])

    def test_window_is_inclusive_and_older_failures_expire(self):
        failures = [event(1, 0), event(2, 5), event(3, 10)]
        self.assertEqual(len(detect(failures + [event(4, 600, "success")])), 1)
        self.assertEqual(detect(failures + [event(4, 601, "success")]), [])

    def test_scope_and_account_do_not_mix(self):
        items = [event(1, 1), event(2, 2, scope="lab-b"), event(3, 3, account="demo-b")]
        self.assertEqual(detect(items + [event(4, 25, "success")]), [])

    def test_success_consumes_the_streak(self):
        failures = [event(1, 1), event(2, 2), event(3, 3)]
        self.assertEqual(len(detect(failures + [event(4, 4, "success"), event(5, 5, "success")])), 1)

    def test_same_timestamp_does_not_prove_order(self):
        items = [event(1, 1), event(2, 1), event(3, 1), event(4, 1, "success")]
        self.assertEqual(detect(items), [])

    def test_positive_settings_are_required(self):
        for values in [(0, 600), (3, 0), (True, 30), (3, 86_401)]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                RuleSettings(*values)


class NormalizationTests(unittest.TestCase):
    def test_repeated_telemetry_is_counted_once(self):
        raw = json.dumps(record())
        self.assertEqual(len(read_events(StringIO(raw + "\n" + raw))), 1)

    def test_id_conflict_rejected_with_line_number(self):
        first = json.dumps(record())
        second = json.dumps(record(outcome="success"))
        with self.assertRaisesRegex(EventError, r"Línea 2"):
            read_events(StringIO(first + "\n" + second))

    def test_requires_synthetic_flag_timezone_and_no_unknown_fields(self):
        for bad in [record(synthetic=False), record(timestamp="2026-01-01T00:00:00"), record(secret="test")]:
            with self.subTest(bad=bad), self.assertRaises(EventError):
                read_events(StringIO(json.dumps(bad)))

    def test_input_is_normalized_to_utc(self):
        rows = read_events(StringIO(json.dumps(record(timestamp="2025-12-31T19:00:00-05:00"))))
        self.assertEqual(rows[0].timestamp, START)

    def test_malformed_json_and_long_lines_are_rejected(self):
        for bad in ['{"account":', "x" * 4097, '{"event_id":"a","event_id":"b"}']:
            with self.subTest(length=len(bad)), self.assertRaisesRegex(EventError, "Línea 1"):
                read_events(StringIO(bad))


class CliTests(unittest.TestCase):
    def test_demo_has_one_alert_and_one_normal_account(self):
        run = subprocess.run(
            [sys.executable, "-m", "detection_lab", "fixtures/authentication.jsonl"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        result = json.loads(run.stdout)
        self.assertEqual(result["events_processed"], 6)
        alert, = result["alerts"]
        self.assertEqual(alert["account"], "demo-ana")
        self.assertEqual(alert["success_event_id"], "sample-004")

    def test_cli_rejects_an_unsuitable_file_without_printing_its_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.jsonl"
            marker = "contenido-privado-ficticio"
            path.write_text(marker, encoding="utf-8")
            run = subprocess.run(
                [sys.executable, "-m", "detection_lab", str(path)],
                cwd=ROOT, capture_output=True, text=True,
            )
        self.assertEqual(run.returncode, 2)
        self.assertEqual(run.stdout, "")
        self.assertNotIn(marker, run.stderr)


if __name__ == "__main__":
    unittest.main()
