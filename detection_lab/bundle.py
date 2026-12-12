"""Build a reproducible archive of the checked synthetic demo."""

import argparse
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from .demo import export_demo

ASSETS = ("demo.css", "demo.js", "index.html", "portal-hellheim.svg")
ARCHIVE = "demo.zip"
MANIFEST = "SHA256SUMS"


def build_bundle(output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    archive = output / ARCHIVE
    with TemporaryDirectory() as stage:
        stage_path = Path(stage)
        export_demo(stage_path)
        with ZipFile(archive, "w", compression=ZIP_STORED) as bundle:
            for name in ASSETS:
                metadata = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                metadata.create_system = 3
                metadata.external_attr = 0o100644 << 16
                bundle.writestr(metadata, (stage_path / name).read_bytes())
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (output / MANIFEST).write_bytes(f"{digest}  {ARCHIVE}\n".encode("ascii"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Empaqueta la demo sintética y genera su manifiesto SHA-256.")
    parser.add_argument("output", type=Path)
    build_bundle(parser.parse_args().output)


if __name__ == "__main__":
    main()
