#!/usr/bin/env python3
"""Private, exclusive file export. Never send credentials to stdout."""
import argparse
import csv
import json
import os
from pathlib import Path
import tempfile
import healthcheck
import links


def write_private(rows, path):
    if not rows:
        raise ValueError("no matching links")
    root = Path(__file__).resolve().parents[1]
    if root in path.resolve().parents:
        raise ValueError("use a private directory outside the installer")
    fmt = path.suffix.lower()
    if fmt not in (".json", ".txt", ".csv", ".md"):
        raise ValueError("choose a supported extension")
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, encoding="utf-8",
                                     newline="", delete=False) as out:
        try:
            if fmt == ".json":
                json.dump(rows, out, indent=2)
            elif fmt == ".csv":
                writer = csv.DictWriter(out, fieldnames=list(rows[0]))
                writer.writeheader()
                for row in rows:
                    writer.writerow({k: ("'" + str(v) if str(v).startswith(("=", "+", "-", "@")) else v)
                                     for k, v in row.items()})
            elif fmt == ".md":
                for row in rows:
                    print("- " + " · ".join(f"{k} `{v}`" for k, v in row.items()
                                            if k not in ("url", "https_url")), file=out)
            else:
                for row in rows:
                    print(row["url"], file=out)
            out.close()
            if os.name == "nt":
                os.rename(out.name, path)  # Windows refuses existing destinations.
            else:
                os.link(out.name, path)
        finally:
            out.close()
            Path(out.name).unlink(missing_ok=True)


def catalogue(configs, user, mode="tls", endpoint=None, metadata_only=False):
    rows = []
    seen = set()
    for data in configs:
        if user not in data["users"] or not data["proxy"]["modes"].get(mode):
            raise ValueError("missing user or mode")
        if metadata_only:
            import addressing
            items = [dict(endpoint_id=e["id"], host=e["host"], port=e["port"], mode=mode)
                     for e in addressing.endpoints(data) if not endpoint or e["id"] == endpoint]
        else:
            active = links.catalogue(data, healthcheck.api_users(data), endpoint)
            items = [v for u in active["users"] if u["username"] == user
                     for v in u["links"] if v["mode"] == mode]
        if not items:
            raise ValueError("empty instance")
        for item in items:
            key = (item["host"], item["port"])
            if key in seen:
                raise ValueError("duplicate proxy")
            seen.add(key)
            row = dict(instance=data.get("instance", {}).get("id", "default"),
                       endpoint=item["endpoint_id"], host=item["host"], port=item["port"], mode=mode)
            if not metadata_only:
                row.update(url=item["tg_url"], https_url=item["https_url"])
            rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--mode", choices=["tls", "secure", "classic"], default="tls")
    parser.add_argument("--endpoint")
    args = parser.parse_args()
    try:
        configs = [healthcheck.load(p) for p in args.config]
        rows = catalogue(configs, args.user, args.mode, args.endpoint, args.output.suffix.lower() == ".md")
        write_private(rows, args.output)
        print(f"Exported {len(rows)} entries")
    except Exception:
        parser.error("check instance configs, active local APIs, filters and unused output path")


if __name__ == "__main__":
    main()
