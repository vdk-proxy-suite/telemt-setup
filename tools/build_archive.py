#!/usr/bin/env python3
"""Build a deterministic standalone ZIP with Unix executable modes."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import zipfile


EXECUTABLE_NAMES = {"setuptelemt.sh", "cleantelemt.sh"}
EXCLUDED_NAMES = {"AGENTS.md", "__pycache__", ".git", ".agents", "tests", "venv", ".venv", "tmp", ".test-work", "dist", ".pytest_cache", "reports", ".telemt-setup-instance.json"}


def excluded(path: Path) -> bool:
    if any(part in EXCLUDED_NAMES for part in path.parts) or path.suffix in {".pyc", ".pcap", ".pcapng", ".zip", ".sha256", ".log"}:
        return True
    if len(path.parts) == 1:
        return path.name not in EXECUTABLE_NAMES | {
            "README.md", "VERSION", "config.example.yaml", "config.dualstack.example.yaml",
            "THIRD_PARTY_NOTICES.md", ".gitignore", ".gitattributes",
        }
    return len(path.parts) != 2 or {"tools": ".py", "lib": ".sh", "steps": ".sh",
                                    "docs": ".md"}.get(path.parts[0]) != path.suffix


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve()
    root_name = source.name
    files = sorted(path for path in source.rglob("*") if path.is_file() and not excluded(path.relative_to(source)))
    if any(path.is_symlink() for path in files):
        raise ValueError("release inputs must not be symlinks")
    with zipfile.ZipFile(args.output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in files:
            relative = path.relative_to(source)
            name = (Path(root_name) / relative).as_posix()
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            executable = path.name in EXECUTABLE_NAMES or "steps" in relative.parts or ("tools" in relative.parts and path.suffix == ".py")
            info.external_attr = ((0o755 if executable else 0o644) & 0xFFFF) << 16
            archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    digest = hashlib.sha256(args.output.read_bytes()).hexdigest()
    print(f"{args.output} sha256={digest} files={len(files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
