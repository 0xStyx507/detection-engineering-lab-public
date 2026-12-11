"""Read normalized synthetic authentication events."""

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator, TextIO

MAX_RECORDS = 10_000
MAX_LINE = 4_096
_FIELDS = {"event_id", "timestamp", "scope", "account", "outcome", "synthetic"}
_IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})")


class EventError(ValueError):
    """The input cannot be used by this synthetic-data lab."""


@dataclass(frozen=True)
class AuthEvent:
    event_id: str
    timestamp: datetime
    scope: str
    account: str
    outcome: str

    @classmethod
    def from_record(cls, record: object) -> "AuthEvent":
        if not isinstance(record, dict) or set(record) != _FIELDS:
            raise EventError("Se esperaban los campos del esquema de autenticación.")
        if record["synthetic"] is not True:
            raise EventError("Solo se aceptan ejemplos marcados como sintéticos.")
        for key in ("event_id", "scope", "account"):
            value = record[key]
            if not is_lab_identifier(value):
                raise EventError(f"Identificador de laboratorio inválido: {key}.")
        if record["outcome"] not in ("failure", "success"):
            raise EventError("Resultado esperado: failure o success.")
        instant = parse_timestamp(record["timestamp"])
        return cls(record["event_id"], instant, record["scope"], record["account"], record["outcome"])


def parse_timestamp(raw: object) -> datetime:
    if not isinstance(raw, str) or not _TIMESTAMP.fullmatch(raw):
        raise EventError("Fecha inválida: usa ISO 8601 con zona horaria.")
    try:
        return datetime.fromisoformat(raw).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise EventError("Fecha fuera del rango válido.") from None


def is_lab_identifier(value: object) -> bool:
    return isinstance(value, str) and _IDENTIFIER.fullmatch(value) is not None



def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise EventError("Hay un campo repetido en el objeto JSON.")
        result[key] = value
    return result


def read_json_records(source: TextIO) -> Iterator[tuple[int, object]]:
    for number in range(1, MAX_RECORDS + 2):
        line = source.readline(MAX_LINE + 1)
        if not line:
            return
        if number > MAX_RECORDS:
            raise EventError(f"El archivo supera {MAX_RECORDS} líneas.")
        if len(line) > MAX_LINE:
            raise EventError(f"Línea {number}: longitud máxima excedida.")
        if not line.strip():
            continue
        try:
            record = json.loads(line, object_pairs_hook=_unique_keys)
        except (json.JSONDecodeError, RecursionError):
            raise EventError(f"Línea {number}: JSON inválido.") from None
        except EventError as error:
            raise EventError(f"Línea {number}: {error}") from None
        yield number, record


def read_events(source: TextIO) -> list[AuthEvent]:
    events: dict[tuple[str, str], AuthEvent] = {}
    for number, record in read_json_records(source):
        try:
            event = AuthEvent.from_record(record)
            key = (event.scope, event.event_id)
            if key in events and events[key] != event:
                raise EventError("El ID de evento ya existe con otros datos.")
            events[key] = event
        except EventError as error:
            raise EventError(f"Línea {number}: {error}") from None
    return list(events.values())
