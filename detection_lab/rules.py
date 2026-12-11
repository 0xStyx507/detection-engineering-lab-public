"""Review observations against a small, explicit baseline for the fictional lab."""

from dataclasses import dataclass
from typing import Callable, Iterable

from .telemetry import Observation

Attributes = dict[str, str | bool]
_APPROVED_CHILDREN = {"launcher-demo": frozenset({"editor-demo", "viewer-demo"})}
_APPROVED_DESTINATIONS = {"reportes-demo": frozenset({"archive-demo"})}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    kind: str
    title: str
    hypothesis: str
    review: str
    matches: Callable[[Attributes], bool]


RULES = (
    Rule("IAM-001", "identity.group_change", "Alta en grupo privilegiado sin solicitud",
         "Se añadió una identidad al grupo sensible sin una solicitud registrada.",
         "Contrastar la membresía con el registro de cambios del laboratorio.",
         lambda a: a["group"] == "role-admin" and a["action"] == "added" and not a["ticket_present"]),
    Rule("PROC-001", "process.start", "Proceso fuera de la línea base",
         "Un iniciador conocido registró un proceso hijo fuera de su lista aprobada.",
         "Confirmar el inventario del iniciador y si la línea base cambió.",
         lambda a: a["parent"] in _APPROVED_CHILDREN and a["image"] not in _APPROVED_CHILDREN[a["parent"]]),
    Rule("FILE-001", "file.change", "Cambio en recurso crítico sin solicitud",
         "Se creó, modificó o eliminó un recurso crítico sin una solicitud registrada.",
         "Verificar el historial de cambios de ese recurso identificable.",
         lambda a: a["resource"] == "config-critical" and not a["ticket_present"]),
    Rule("NET-001", "network.connection", "Destino fuera de la línea base",
         "Un servicio conocido registró una conexión observada o permitida hacia un destino no previsto.",
         "Comparar el destino con el alcance documentado para el servicio.",
         lambda a: (
             a["outcome"] in ("allowed", "observed") and a["service"] in _APPROVED_DESTINATIONS
             and a["destination"] not in _APPROVED_DESTINATIONS[a["service"]]
         )),
    Rule("PRIV-001", "privilege.session_change", "Cambio de privilegio de sesión sin aprobación",
         "Una sesión pasó del nivel usuario a administrador sin aprobación registrada.",
         "Contrastar la sesión con el registro de autorizaciones del laboratorio.",
         lambda a: a["previous"] == "user" and a["current"] == "admin" and not a["approved"]),
)

_RULE_BY_KIND = {rule.kind: rule for rule in RULES}


def detect_observations(events: Iterable[Observation]) -> list[dict]:
    alerts = []
    for event in sorted(events, key=lambda item: (item.timestamp, item.scope, item.event_id)):
        rule = _RULE_BY_KIND[event.kind]
        attributes = dict(event.attributes)
        if not rule.matches(attributes):
            continue
        timestamp = event.timestamp.isoformat().replace("+00:00", "Z")
        alerts.append({
            "rule_id": rule.rule_id,
            "synthetic": True,
            "title": rule.title,
            "scope": event.scope,
            "subject": event.subject,
            "triggered_at": timestamp,
            "hypothesis": rule.hypothesis,
            "triage": rule.review,
            "evidence": [{
                "event_id": event.event_id,
                "timestamp": timestamp,
                "kind": event.kind,
                "attributes": attributes,
            }],
        })
    return alerts
