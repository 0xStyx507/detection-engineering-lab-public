"""Run the offline lab on a local JSONL fixture."""

import argparse
import json
import sys
from pathlib import Path

from .detection import RuleSettings, detect
from .events import EventError, read_events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detecta fallos seguidos de un éxito en eventos sintéticos.")
    parser.add_argument("input", type=Path, help="Archivo JSONL sintético (local).")
    parser.add_argument("--min-failures", type=int, default=3)
    parser.add_argument("--window-seconds", type=int, default=600)
    args = parser.parse_args(argv)
    try:
        settings = RuleSettings(args.min_failures, args.window_seconds)
    except ValueError as error:
        parser.error(str(error))
    try:
        with args.input.open(encoding="utf-8") as source:
            events = read_events(source)
    except EventError as error:
        print(f"Entrada rechazada: {error}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print("No se pudo leer el archivo local como UTF-8.", file=sys.stderr)
        return 2
    report = {"synthetic": True, "events_processed": len(events), "alerts": detect(events, settings)}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
