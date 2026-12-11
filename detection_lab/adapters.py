"""Normalize controlled, synthetic examples without connecting to a collector."""

import argparse
import json
import re
import sys
from pathlib import Path, PureWindowsPath
from typing import TextIO

from .events import EventError, is_lab_identifier, read_json_records
from .telemetry import Observation

_ENVELOPE = {"synthetic", "scope", "event_id", "record"}
# These IDs represent hosts in documentation-only networks, not operational addresses.
_SERVICES = {"192.0.2.10": "reportes-demo"}
_DESTINATIONS = {"198.51.100.20": "archive-demo", "203.0.113.30": "other-demo"}
_SUBMICROSECOND = re.compile(r"(\.\d{6})\d+(?=Z|[+-]\d{2}:?\d{2}$)")
_OFFSET = re.compile(r"([+-]\d{2})(\d{2})$")


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise EventError("Estructura de origen incompleta o inválida.")
    return value


def _timestamp(value: object) -> str:
    if not isinstance(value, str):
        raise EventError("Falta la fecha del evento de origen.")
    return _OFFSET.sub(r"\1:\2", _SUBMICROSECOND.sub(r"\1", value))


def _demo_image(value: object) -> str:
    if not isinstance(value, str):
        raise EventError("Falta el nombre de la imagen de proceso.")
    path = PureWindowsPath(value)
    if (len(path.parts) != 3 or path.drive.casefold() != "c:" or not path.is_absolute()
            or path.parts[1].casefold() != "lab" or path.suffix.casefold() != ".exe"):
        raise EventError("Solo se admite la ruta ficticia del laboratorio.")
    label = path.stem.casefold()
    if not is_lab_identifier(label) or not label.endswith("-demo"):
        raise EventError("Imagen fuera del inventario ficticio.")
    return label


def _sysmon(record: dict) -> dict:
    agent = _object(record.get("agent"))
    win = _object(_object(record.get("data")).get("win"))
    system = _object(win.get("system"))
    eventdata = _object(win.get("eventdata"))
    if system.get("providerName") != "Microsoft-Windows-Sysmon" or system.get("eventID") not in ("1", 1):
        raise EventError("El adaptador solo admite Sysmon Process Create (1).")
    if type(system.get("eventID")) is bool:
        raise EventError("ID de evento Sysmon inválido.")
    subject = agent.get("name")
    if not is_lab_identifier(subject) or not subject.startswith("demo-"):
        raise EventError("Agente de laboratorio no admitido.")
    return {
        "timestamp": _timestamp(system.get("systemTime")),
        "subject": subject,
        "kind": "process.start",
        "attributes": {
            "parent": _demo_image(eventdata.get("parentImage")),
            "image": _demo_image(eventdata.get("image")),
        },
    }


def _suricata(record: dict) -> dict:
    if record.get("event_type") != "flow":
        raise EventError("El adaptador solo admite registros EVE de flujo.")
    source, target = record.get("src_ip"), record.get("dest_ip")
    if (not isinstance(source, str) or not isinstance(target, str)
            or source not in _SERVICES or target not in _DESTINATIONS):
        raise EventError("El origen o destino no pertenece al ejemplo de laboratorio.")
    flow = _object(record.get("flow"))
    # State and bidirectional packet counts support observation, not a firewall
    # disposition. This batch contract does not classify one-way traffic.
    if flow.get("state") != "established" or any(
        type(flow.get(key)) is not int or flow[key] <= 0 for key in ("pkts_toserver", "pkts_toclient")
    ):
        raise EventError("El ejemplo requiere un flujo establecido y bidireccional.")
    return {
        "timestamp": _timestamp(record.get("timestamp")),
        "subject": _SERVICES[source],
        "kind": "network.connection",
        "attributes": {"service": _SERVICES[source], "destination": _DESTINATIONS[target], "outcome": "observed"},
    }


def adapt(source: TextIO, format_name: str) -> list[dict]:
    adapters = {"wazuh-sysmon": _sysmon, "suricata-eve": _suricata}
    converter = adapters[format_name]
    normalized: dict[tuple[str, str], dict] = {}
    for number, raw in read_json_records(source):
        try:
            if not isinstance(raw, dict) or set(raw) != _ENVELOPE or raw["synthetic"] is not True:
                raise EventError("Se requiere un envoltorio de laboratorio con synthetic: true.")
            row = {
                "synthetic": True,
                "event_id": raw["event_id"],
                "scope": raw["scope"],
                **converter(_object(raw["record"])),
            }
            event = Observation.from_record(row)
            row["timestamp"] = event.timestamp.isoformat().replace("+00:00", "Z")
            key = (event.scope, event.event_id)
            if key in normalized and normalized[key] != row:
                raise EventError("El ID de origen ya existe con otros datos.")
            normalized[key] = row
        except EventError as error:
            raise EventError(f"Línea {number}: {error}") from None
    return list(normalized.values())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normaliza ejemplos Wazuh/Sysmon y Suricata sin red.")
    parser.add_argument("format", choices=("wazuh-sysmon", "suricata-eve"))
    parser.add_argument("input", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.input.open(encoding="utf-8") as source:
            records = adapt(source, args.format)
    except EventError as error:
        print(f"Entrada rechazada: {error}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print("No se pudo leer el archivo local como UTF-8.", file=sys.stderr)
        return 2
    for row in records:
        print(json.dumps(row, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
