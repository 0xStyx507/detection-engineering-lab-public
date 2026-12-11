import json
import subprocess
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path

from detection_lab.events import EventError, read_events
from detection_lab.rules import RULES, detect_observations
from detection_lab.telemetry import read_observations
from detection_lab.triage import build_report, markdown

ROOT = Path(__file__).resolve().parents[1]
AUTH = ROOT / "fixtures/authentication.jsonl"
TELEMETRY = ROOT / "fixtures/telemetry.jsonl"
KINDS = {rule.rule_id: rule.kind for rule in RULES}


def rows():
    return [json.loads(line) for line in TELEMETRY.read_text(encoding="utf-8").splitlines()]


def batch(records):
    return read_observations(StringIO("\n".join(map(json.dumps, records))))


class RulesTests(unittest.TestCase):
    def test_each_positive_and_paired_negative(self):
        examples = rows()
        for index, (code, kind) in enumerate(KINDS.items()):
            fire, quiet = examples[index * 2:index * 2 + 2]
            with self.subTest(rule=code):
                self.assertEqual(fire["kind"], kind)
                self.assertEqual(quiet["kind"], kind)
                alert, = detect_observations(batch([fire, quiet]))
                self.assertEqual(alert["rule_id"], code)
                self.assertEqual(alert["evidence"][0]["event_id"], fire["event_id"])
                self.assertEqual(detect_observations(batch([quiet])), [])

    def test_unknown_parent_is_not_mislabeled(self):
        x = rows()[2]
        x["attributes"]["parent"] = "outside-demo"
        self.assertEqual(detect_observations(batch([x])), [])

    def test_blocked_connection_is_not_an_allowed_connection(self):
        x = rows()[6]
        x["attributes"]["outcome"] = "blocked"
        self.assertEqual(detect_observations(batch([x])), [])

    def test_order_is_deterministic_and_duplicates_do_not_realert(self):
        records = rows()
        expected = detect_observations(batch(records))
        self.assertEqual(detect_observations(batch(records[::-1] + [records[0]])), expected)

    def test_evidence_rejects_unknown_or_wrongly_typed_fields(self):
        for delta in [{"unexpected": "fake-secret"}, {"ticket_present": "false"}, {"group": "line\nbreak"}]:
            x = rows()[0]
            x["attributes"].update(delta)
            with self.subTest(delta=delta), self.assertRaisesRegex(EventError, "Línea 1"):
                batch([x])

    def test_synthetic_flag_is_mandatory(self):
        x = rows()[0]
        x["synthetic"] = False
        with self.assertRaisesRegex(EventError, "ficticias"):
            batch([x])

    def test_conflicting_observation_id_is_rejected(self):
        x, y = rows()[:2]
        y["event_id"] = x["event_id"]
        with self.assertRaisesRegex(EventError, r"Línea 2"):
            batch([x, y])


class ReportTests(unittest.TestCase):
    def test_report_includes_all_rules_and_evidence(self):
        with AUTH.open(encoding="utf-8") as source:
            auth = read_events(source)
        result = build_report(auth, batch(rows()))
        self.assertEqual(result["authentication_events"], 6)
        self.assertEqual(result["observation_events"], 10)
        self.assertEqual(result["alerts_by_rule"], dict.fromkeys(["AUTH-001", *KINDS], 1))
        self.assertEqual(len(result["alerts"]), 6)
        self.assertTrue(all(x["evidence"] and x["triage"] for x in result["alerts"]))
        self.assertIn("sample-004", markdown(result))
        self.assertIn("obs-009", markdown(result))

    def test_empty_report_keeps_all_rule_counts_at_zero(self):
        r = build_report([], [])
        self.assertEqual(r["alerts_by_rule"], dict.fromkeys(["AUTH-001", *KINDS], 0))
        self.assertEqual(r["alerts"], [])
        self.assertIn("Alertas: 0", markdown(r))

    def test_markdown_cli_is_reproducible(self):
        cmd = [sys.executable, "-m", "detection_lab.triage", "--auth", str(AUTH),
               "--telemetry", str(TELEMETRY), "--format", "markdown"]
        first = subprocess.check_output(cmd, cwd=ROOT)
        self.assertEqual(first, subprocess.check_output(cmd, cwd=ROOT))
        self.assertIn(b"Alertas: 6", first)

    def test_combined_cli_rejects_invalid_batch_without_partial_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            invalid = Path(tmp) / "invalid.jsonl"
            invalid.write_text("not-json-private-marker", encoding="utf-8")
            r = subprocess.run(
                [sys.executable, "-m", "detection_lab.triage", "--auth", str(AUTH),
                 "--telemetry", str(invalid)], cwd=ROOT, capture_output=True, text=True,
            )
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, "")
        self.assertNotIn("not-json-private-marker", r.stderr)


if __name__ == "__main__":
    unittest.main()
