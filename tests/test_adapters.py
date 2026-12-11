import json
import subprocess
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path

from detection_lab.adapters import adapt
from detection_lab.events import EventError
from detection_lab.rules import detect_observations
from detection_lab.telemetry import read_observations

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures"


def rows(name):
    return [json.loads(line) for line in (FIX / name).read_text(encoding="utf-8").splitlines()]


def convert(records, format_name):
    return adapt(StringIO("\n".join(map(json.dumps, records))), format_name)


def evaluate_lab_selection(rule, row):
    """Tiny parity matcher for this draft's exact and startswith selectors only."""
    def matches(selection):
        for key, expected in selection.items():
            field, _, modifier = key.partition("|")
            if modifier not in ("", "startswith"):
                raise AssertionError("Unexpected modifier in this draft.")
            options = [expected] if isinstance(expected, str) else expected
            actual = row.get(field, "").casefold()
            if modifier:
                hit = any(actual.startswith(option.casefold()) for option in options)
            else:
                hit = any(actual == option.casefold() for option in options)
            if not hit:
                return False
        return True
    selectors = rule["detection"]
    if selectors["condition"] != "selection and not filter_approved":
        raise AssertionError("Unexpected condition in this draft.")
    return matches(selectors["selection"]) and not matches(selectors["filter_approved"])


class AdaptersTests(unittest.TestCase):
    def test_both_formats_produce_one_positive_and_one_negative(self):
        for file, style, positive in [
            ("wazuh-sysmon.jsonl", "wazuh-sysmon", "PROC-001"),
            ("suricata-eve.jsonl", "suricata-eve", "NET-001"),
        ]:
            with self.subTest(format=style):
                data = convert(rows(file), style)
                self.assertEqual(len(data), 2)
                for normalized in data:
                    values = json.dumps(normalized)
                    self.assertNotIn("C:\\\\", values)
                    self.assertNotIn("203.0.113.30", values)
                first, second = data
                alert, = detect_observations(read_observations(StringIO(json.dumps(first))))
                self.assertEqual(alert["rule_id"], positive)
                self.assertEqual(detect_observations(read_observations(StringIO(json.dumps(second)))), [])

    def test_suricata_flow_does_not_claim_firewall_allowed_disposition(self):
        data = convert(rows("suricata-eve.jsonl"), "suricata-eve")
        self.assertEqual(data[0]["attributes"]["outcome"], "observed")
        self.assertEqual(data[0]["timestamp"], "2026-01-01T12:17:00Z")

    def test_wrong_sysmon_type_and_non_lab_path_are_rejected(self):
        for field, value in [("eventID", True), ("eventID", "5")]:
            x = rows("wazuh-sysmon.jsonl")[0]
            x["record"]["data"]["win"]["system"][field] = value
            with self.subTest(value=value), self.assertRaises(EventError):
                convert([x], "wazuh-sysmon")
        x = rows("wazuh-sysmon.jsonl")[0]
        x["record"]["data"]["win"]["eventdata"]["image"] = r"C:\Other\preview-demo.exe"
        with self.assertRaises(EventError):
            convert([x], "wazuh-sysmon")

    def test_unlabeled_nonlab_or_oneway_flow_is_rejected(self):
        for kind in ("flag", "address", "oneway"):
            x = rows("suricata-eve.jsonl")[0]
            if kind == "flag":
                x["synthetic"] = False
            elif kind == "address":
                x["record"]["src_ip"] = "10.0.0.1"
            else:
                x["record"]["flow"]["pkts_toclient"] = 0
            with self.subTest(case=kind), self.assertRaises(EventError):
                convert([x], "suricata-eve")

    def test_nested_values_and_conflicting_duplicate_id_do_not_crash(self):
        x, y = rows("suricata-eve.jsonl")
        y["event_id"] = x["event_id"]
        with self.assertRaisesRegex(EventError, "Línea 2"):
            convert([x, y], "suricata-eve")
        x["record"]["flow"] = []
        with self.assertRaisesRegex(EventError, "Línea 1"):
            convert([x], "suricata-eve")

    def test_cli_does_not_write_partial_output_on_bad_line(self):
        example = (FIX / "wazuh-sysmon.jsonl").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            invalid = Path(tmp) / "invalid.jsonl"
            invalid.write_text(example + "{invalid-private-marker", encoding="utf-8")
            run = subprocess.run([sys.executable, "-m", "detection_lab.adapters", "wazuh-sysmon", str(invalid)],
                                 cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(run.stdout, "")
        self.assertNotIn("private-marker", run.stderr)

    def test_sigma_draft_matches_python_on_the_same_sysmon_fixtures(self):
        rule = json.loads((ROOT / "sigma/proc-001.yml").read_text(encoding="utf-8"))
        self.assertEqual(rule["status"], "experimental")
        results = []
        records = rows("wazuh-sysmon.jsonl")
        for record in records:
            raw = record["record"]["data"]["win"]["eventdata"]
            results.append(evaluate_lab_selection(rule, {"Image": raw["image"], "ParentImage": raw["parentImage"]}))
        normal = convert(records, "wazuh-sysmon")
        observed = read_observations(StringIO("\n".join(map(json.dumps, normal))))
        alert_ids = {x["evidence"][0]["event_id"] for x in detect_observations(observed)}
        self.assertEqual(results, [True, False])
        self.assertEqual(results, [record["event_id"] in alert_ids for record in records])


if __name__ == "__main__":
    unittest.main()
