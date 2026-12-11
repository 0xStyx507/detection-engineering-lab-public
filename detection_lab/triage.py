"""Generate a local report from two synthetic fixture batches."""

import argparse
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from .detection import detect
from .events import EventError, read_events
from .rules import RULES, detect_observations
from .telemetry import read_observations


def _auth_card(alert: dict) -> dict:
    return {
        "rule_id": alert["rule_id"],
        "synthetic": True,
        "title": "Fallos de autenticación seguidos de éxito",
        "scope": alert["scope"],
        "subject": alert["account"],
        "triggered_at": alert["triggered_at"],
        "hypothesis": "Un acceso exitoso siguió a varios fallos de la misma cuenta.",
        "triage": "Revisar secuencia, ventana y si el acceso es coherente con la actividad esperada.",
        "evidence": alert["evidence"],
    }


def build_report(authentication: list, observations: list) -> dict:
    alerts = [_auth_card(alert) for alert in detect(authentication)] + detect_observations(observations)
    alerts.sort(key=lambda a: (
        datetime.fromisoformat(a["triggered_at"]), a["rule_id"], a["scope"], a["evidence"][-1]["event_id"],
    ))
    counts = Counter(alert["rule_id"] for alert in alerts)
    return {
        "synthetic": True,
        "status": "experimental",
        "authentication_events": len(authentication),
        "observation_events": len(observations),
        "alerts_by_rule": {rule: counts[rule] for rule in ("AUTH-001", *(r.rule_id for r in RULES))},
        "alerts": alerts,
    }


def markdown(report: dict) -> str:
    lines = [
        "# Reporte de triage",
        "",
        "**Datos ficticios.** Las coincidencias no confirman incidentes.",
        "",
        f"- Eventos de autenticación: {report['authentication_events']}",
        f"- Observaciones: {report['observation_events']}",
        f"- Alertas: {len(report['alerts'])}",
        "",
        "| Regla | Coincidencias |",
        "|---|---:|",
    ]
    lines.extend(f"| {rule} | {count} |" for rule, count in report["alerts_by_rule"].items())
    for alert in report["alerts"]:
        lines.extend([
            "",
            f"## {alert['rule_id']} · {alert['title']}",
            f"- Hora UTC: {alert['triggered_at']}",
            f"- Identidad / ámbito: {alert['subject']} / {alert['scope']}",
            f"- Hipótesis: {alert['hypothesis']}",
            f"- Revisar: {alert['triage']}",
            "- Eventos de evidencia:",
        ])
        for event in alert["evidence"]:
            detail = event.get("outcome") or event["kind"]
            lines.append(f"  - {event['event_id']} · {event['timestamp']} · {detail}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reporte defensivo de triage con dos lotes ficticios.")
    parser.add_argument("--auth", required=True, type=Path)
    parser.add_argument("--telemetry", required=True, type=Path)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    batches = {}
    for name, path, parser_fn in (("auth", args.auth, read_events), ("telemetry", args.telemetry, read_observations)):
        try:
            with path.open(encoding="utf-8") as source:
                batches[name] = parser_fn(source)
        except EventError as error:
            print(f"Entrada {name} rechazada: {error}", file=sys.stderr)
            return 2
        except (OSError, UnicodeError):
            print(f"No se pudo leer el lote local {name} como UTF-8.", file=sys.stderr)
            return 2
    result = build_report(batches["auth"], batches["telemetry"])
    print(markdown(result) if args.format == "markdown" else json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
