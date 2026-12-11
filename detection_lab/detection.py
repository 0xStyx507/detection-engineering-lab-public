"""Correlate observations without executing authentication requests."""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable

from .events import AuthEvent

RULE_ID = "AUTH-001"


@dataclass(frozen=True)
class RuleSettings:
    min_failures: int = 3
    window_seconds: int = 600

    def __post_init__(self) -> None:
        if type(self.min_failures) is not int or not 1 <= self.min_failures <= 10_000:
            raise ValueError("min-failures debe estar entre 1 y 10000.")
        if type(self.window_seconds) is not int or not 1 <= self.window_seconds <= 86_400:
            raise ValueError("window-seconds debe estar entre 1 y 86400.")


def _utc(timestamp: datetime) -> str:
    return timestamp.isoformat().replace("+00:00", "Z")


def detect(events: Iterable[AuthEvent], settings: RuleSettings = RuleSettings()) -> list[dict]:
    # Ties don't establish that a failure preceded a success.
    ordered = sorted(events, key=lambda e: (e.timestamp, e.outcome == "failure", e.scope, e.event_id))
    recent: dict[tuple[str, str], deque[AuthEvent]] = defaultdict(deque)
    alerts = []
    span = timedelta(seconds=settings.window_seconds)
    for event in ordered:
        key = (event.scope, event.account)
        prior = recent[key]
        while prior and event.timestamp - prior[0].timestamp > span:
            prior.popleft()
        if event.outcome == "failure":
            prior.append(event)
            continue
        if len(prior) >= settings.min_failures:
            evidence = [
                {"event_id": item.event_id, "timestamp": _utc(item.timestamp), "outcome": item.outcome}
                for item in (*prior, event)
            ]
            alerts.append({
                "rule_id": RULE_ID,
                "synthetic": True,
                "scope": event.scope,
                "account": event.account,
                "triggered_at": _utc(event.timestamp),
                "success_event_id": event.event_id,
                "failure_count": len(prior),
                "window_seconds": settings.window_seconds,
                "evidence": evidence,
            })
        # Any success ends the streak and prevents re-alerting on the same failures.
        del recent[key]
    return alerts
