#!/usr/bin/env python3
"""Offline conversion for named instances. No service changes, no overwrites."""
import argparse
import copy
import ipaddress
import os
from pathlib import Path

import yaml
import config


def catalog(names):
    if not names or len(set(names)) != 3:
        raise ValueError("specify three distinct DNS names")
    return {key: dict(host=host, families=families)
            for key, host, families in zip(("dual", "v4", "v6"), names,
                                           (["ipv4", "ipv6"], ["ipv4"], ["ipv6"]))}


def save(data, path):
    if Path(__file__).resolve().parents[1] in path.resolve().parents:
        raise ValueError("choose a private output outside the installer")
    content = yaml.safe_dump(data, sort_keys=False)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as f:
        f.write(content)


def migrate(source, names, dual_stack=False):
    data = copy.deepcopy(source)
    if not data.get("instance", {}).get("id") or data.get("schema_version", 2) != 2:
        raise ValueError("expected named legacy or v2 profile")
    server = data["server"]
    if "schema_version" not in data:
        data["schema_version"] = 2
        server["listen_ips"] = [server.pop("listen_ip")]
    if dual_stack:
        if not all(ipaddress.ip_address(ip).is_unspecified for ip in server["listen_ips"]):
            raise ValueError("cannot widen specific binds")
        server["listen_ips"] = ["0.0.0.0", "::"]
    if {ipaddress.ip_address(ip).version for ip in server["listen_ips"]} != {4, 6}:
        raise ValueError("both listener families required")
    if any(ipaddress.ip_address(ip).is_loopback for ip in server["listen_ips"]):
        raise ValueError("loopback listener")
    if any(ep["port"] != server["port"] for ep in data["links"].get("endpoints", [])):
        raise ValueError("custom forwarding port requires manual migration")
    if data["links"].get("public_port", server["port"]) != server["port"]:
        raise ValueError("custom forwarding port requires manual migration")
    pin = config.load_yaml(Path(__file__).resolve().parents[1] / "config.example.yaml")["install"]
    if any(data["install"][key] != pin[key] for key in ("architecture", "libc")):
        raise ValueError("unsupported release platform for automatic migration")
    for key in ("version", "sha256"):
        data["install"][key] = pin[key]
    data["links"] = dict(primary="dual")
    data["endpoints"] = catalog(names)
    config.deployment(copy.deepcopy(data))
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dns", required=True, nargs=3, metavar=("DUAL", "V4", "V6"))
    parser.add_argument("--dual-stack", action="store_true", help="explicitly enable both wildcard binds")
    args = parser.parse_args()
    try:
        save(migrate(config.load_yaml(args.config), args.dns, args.dual_stack), args.output)
    except Exception:
        parser.error("migration failed; check instance, platform, binds, ports, DNS names and output path")


if __name__ == "__main__":
    main()
