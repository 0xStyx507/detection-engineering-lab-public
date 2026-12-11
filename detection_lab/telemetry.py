"""Normalize fictional observations; this module never collects system data."""

from dataclasses import dataclass
from datetime import datetime
from typing import TextIO

from .events import EventError, is_lab_identifier, parse_timestamp, read_json_records

_FIELDS = {"event_id", "timestamp", "scope", "subject", "kind", "synthetic", "attributes"}
_SCHEMA = {
    "identity.group_change": {"group": "identifier", "action": ("added", "removed"), "ticket_present": "boolean"},
    "process.start": {"parent": "identifier", "image": "identifier"},
    "file.change": {"resource": "identifier", "action": ("modified", "created", "deleted"), "ticket_present": "boolean"},
    "network.connection": {"service": "identifier", "destination": "identifier", "outcome": ("allowed", "blocked", "observed")},
    "privilege.session_change": {"previous": ("user", "admin"), "current": ("user", "admin"), "approved": "boolean"},
}


def _valid_attribute(value: object, kind: str | tuple[str, ...]) -> bool:
    if kind == "identifier":
        return is_lab_identifier(value)
    if kind == "boolean":
        return type(value) is bool
    return isinstance(value, str) and value in kind


@dataclass(frozen=True)
class Observation:
    event_id: str
    timestamp: datetime
    scope: str
    subject: str
    kind: str
    attributes: tuple[tuple[str, str | bool], ...]

    @classmethod
    def from_record(cls, record: object) -> "Observation":
        if not isinstance(record, dict) or set(record) != _FIELDS:
            raise EventError("El registro no cumple el esquema de observaciones.")
        if record["synthetic"] is not True:
            raise EventError("Solo se aceptan observaciones ficticias.")
        for key in ("event_id", "scope", "subject"):
            if not is_lab_identifier(record[key]):
                raise EventError(f"Identificador de laboratorio inválido: {key}.")
        kind, attributes = record["kind"], record["attributes"]
        if not isinstance(kind, str) or kind not in _SCHEMA:
            raise EventError("Tipo de observación no admitido.")
        schema = _SCHEMA[kind]
        if not isinstance(attributes, dict) or set(attributes) != set(schema):
            raise EventError("Campos de evidencia no admitidos para ese tipo de observación.")
        if not all(_valid_attribute(attributes[key], spec) for key, spec in schema.items()):
            raise EventError("Atributos de evidencia inválidos.")
        return cls(
            record["event_id"], parse_timestamp(record["timestamp"]), record["scope"],
            record["subject"], kind, tuple(sorted(attributes.items())),
        )


def read_observations(source: TextIO) -> list[Observation]:
    events: dict[tuple[str, str], Observation] = {}
    for number, raw in read_json_records(source):
        try:
            event = Observation.from_record(raw)
            key = event.scope, event.event_id
            if key in events and events[key] != event:
                raise EventError("El ID de observación ya existe con otros datos.")
            events[key] = event
        except EventError as error:
            raise EventError(f"Línea {number}: {error}") from None
    return list(events.values())
