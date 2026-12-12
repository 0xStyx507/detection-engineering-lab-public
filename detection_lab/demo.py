"""Export a static demo from checked-in synthetic fixtures only."""

import argparse
import json
import shutil
from pathlib import Path

from .adapters import adapt
from .events import read_events
from .telemetry import Observation, read_observations
from .triage import build_report

ROOT = Path(__file__).resolve().parents[1]


def _publishable(report: dict) -> dict:
    if report["synthetic"] is not True:
        raise ValueError("Solo se publican resultados de la demo sintética.")
    cards = []
    for alert in report["alerts"]:
        if alert["synthetic"] is not True:
            raise ValueError("Se rechazó una alerta que no es de demostración.")
        evidence = [
            {"id": event["event_id"], "time": event["timestamp"], "type": event.get("outcome") or event["kind"]}
            for event in alert["evidence"]
        ]
        cards.append({
            "rule": alert["rule_id"],
            "title": alert["title"],
            "why": alert["hypothesis"],
            "review": alert["triage"],
            "evidence": evidence,
        })
    return {
        "events": report["authentication_events"] + report["observation_events"],
        "alerts": cards,
    }


def demo_payload() -> dict:
    with (ROOT / "fixtures/authentication.jsonl").open(encoding="utf-8") as source:
        auth = read_events(source)
    with (ROOT / "fixtures/telemetry.jsonl").open(encoding="utf-8") as source:
        base = read_observations(source)
    extra = []
    for mode, filename in (("wazuh-sysmon", "wazuh-sysmon.jsonl"), ("suricata-eve", "suricata-eve.jsonl")):
        with (ROOT / "fixtures" / filename).open(encoding="utf-8") as source:
            extra.extend(Observation.from_record(row) for row in adapt(source, mode))
    return {
        "synthetic": True,
        "base": _publishable(build_report(auth, base)),
        "adapted": _publishable(build_report(auth, extra)),
    }


def export_demo(target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    source = ROOT / "demo"
    data = json.dumps(demo_payload(), ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    layout = (source / "index.template.html").read_text(encoding="utf-8")
    marker = "<!-- DEMO_DATA -->"
    if layout.count(marker) != 1:
        raise ValueError("La plantilla debe tener un único marcador de datos.")
    (target / "index.html").write_text(layout.replace(marker, data), encoding="utf-8")
    for name in ("demo.css", "demo.js", "portal-hellheim.svg"):
        shutil.copyfile(source / name, target / name)


def main() -> None:
    parser = argparse.ArgumentParser(description="Exporta la demo estática de resultados ficticios.")
    parser.add_argument("output", type=Path)
    export_demo(parser.parse_args().output)


if __name__ == "__main__":
    main()
