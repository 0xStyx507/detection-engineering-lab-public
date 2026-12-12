import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from detection_lab.demo import demo_payload, export_demo


class DemoTests(unittest.TestCase):
    def test_export_uses_only_expected_synthetic_summaries(self):
        data = demo_payload()
        self.assertIs(data["synthetic"], True)
        self.assertEqual(set(data), {"synthetic", "base", "adapted"})
        self.assertEqual(data["base"]["events"], 16)
        self.assertEqual(len(data["base"]["alerts"]), 6)
        self.assertEqual(data["adapted"]["events"], 10)
        self.assertEqual([a["rule"] for a in data["adapted"]["alerts"]], ["AUTH-001", "PROC-001", "NET-001"])
        for cases in (data["base"], data["adapted"]):
            for alert in cases["alerts"]:
                self.assertEqual(set(alert), {"rule", "title", "why", "review", "evidence"})
                for evidence in alert["evidence"]:
                    self.assertEqual(set(evidence), {"id", "time", "type"})

    def test_static_build_is_reproducible_and_exposes_no_operational_details(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            export_demo(path)
            first = {p.name: p.read_bytes() for p in path.iterdir()}
            export_demo(path)
            again = {p.name: p.read_bytes() for p in path.iterdir()}
        self.assertEqual(first, again)
        self.assertEqual(set(first), {"index.html", "demo.css", "demo.js", "portal-hellheim.svg"})
        html = first["index.html"].decode("utf-8")
        self.assertIn("Resultados generados con datos ficticios", html)
        self.assertIn('href="./portal-hellheim.svg"', html)
        self.assertIn(b"<svg", first["portal-hellheim.svg"])
        self.assertIn("connect-src 'none'", html)
        self.assertNotIn("DEMO_DATA", html)
        self.assertNotIn("192.0.2.10", html)
        self.assertNotIn("demo-ana", html)
        payload = html.split('<script id="demo-data" type="application/json">', 1)[1].split("</script>", 1)[0]
        self.assertEqual(json.loads(payload), demo_payload())
