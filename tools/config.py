#!/usr/bin/env python3
"""Validate the standalone YAML and render a strict Telemt TOML config."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tomllib

import yaml
import addressing


REQUIRED_TOP_KEYS = {"install", "server", "links", "proxy", "users", "probes"}
TOP_KEYS = REQUIRED_TOP_KEYS | {"upstreams", "instance", "schema_version", "outbound"}
SCHEMA = {
    "install": {
        "version", "architecture", "libc", "sha256", "service_name", "user",
        "group", "binary_path", "config_path", "work_dir", "backup_root",
        "state_root", "manage_ufw",
    },
    "server": {"listen_ip", "port", "max_connections", "api_listen", "metrics_listen"},
    "links": {"public_host", "public_port"},
    "proxy": {"use_middle_proxy", "log_level", "modes", "tls_domain", "mask", "tls_emulation"},
    "probes": {"timeout_seconds"},
}
MODE_KEYS = {"classic", "secure", "tls"}
USER_KEYS = {"secret", "ad_tag", "max_unique_ips"}
UPSTREAM_KEYS = {"type", "address", "username", "password", "weight", "enabled"}
NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,30}$")
SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$")
HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
USER_KEY_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
# Keep underscores: Telemt client-provided scope hints allow alphanumerics and hyphens only.
TLS_FETCH_DIRECT_SCOPE = "telemt_setup_tls_front_direct"


class ConfigError(ValueError):
    pass


INSTANCE_RE = re.compile(r"^[a-z][a-z0-9-]{0,19}$")


def instance_paths(instance_id: str) -> dict[str, str]:
    if not isinstance(instance_id, str) or not INSTANCE_RE.fullmatch(instance_id):
        raise ConfigError("instance.id must match [a-z][a-z0-9-]{0,19}")
    name = "telemt-" + instance_id
    return {
        "service_name": name, "user": name, "group": name,
        "binary_path": f"/opt/telemt-setup/instances/{instance_id}/bin/telemt",
        "config_path": f"/etc/telemt-setup/instances/{instance_id}/telemt.toml",
        "work_dir": f"/var/lib/telemt/instances/{instance_id}",
        "backup_root": f"/var/lib/telemt-setup/instances/{instance_id}/backups",
        "state_root": f"/var/lib/telemt-setup/instances/{instance_id}",
    }


def load_yaml(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("top-level YAML value must be a mapping")
    return data


def require_mapping(data: dict, key: str) -> dict:
    value = data.get(key)
    if not isinstance(value, dict):
        raise ConfigError(f"{key} must be a mapping")
    return value


def reject_unknown(mapping: dict, allowed: set[str], where: str) -> None:
    unknown = set(mapping) - allowed
    if unknown:
        raise ConfigError(f"unknown keys in {where}: {', '.join(sorted(unknown))}")


def require_bool(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be true or false")
    return value


def require_int(value: object, where: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ConfigError(f"{where} must be an integer in {minimum}..{maximum}")
    return value


def split_endpoint(value: object, where: str) -> tuple[str, int]:
    if not isinstance(value, str) or ":" not in value:
        raise ConfigError(f"{where} must have HOST:PORT form")
    host, raw_port = value.rsplit(":", 1)
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        port = int(raw_port)
    except ValueError as exc:
        raise ConfigError(f"{where} must contain a literal IP and numeric port") from exc
    require_int(port, where + " port", 1, 65535)
    return host, port


def split_host_endpoint(value: object, where: str) -> tuple[str, int]:
    if not isinstance(value, str) or not value or value != value.strip() or "\x00" in value:
        raise ConfigError(f"{where} must have HOST:PORT form")

    if value.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\]:([0-9]{1,5})", value)
        if match is None:
            raise ConfigError(f"{where} must contain a bracketed IPv6 address and numeric port")
        host, raw_port = match.groups()
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ConfigError(f"{where} contains an invalid IPv6 address") from exc
    else:
        if value.count(":") != 1:
            raise ConfigError(f"{where} must have HOST:PORT form; bracket IPv6 addresses")
        host, raw_port = value.rsplit(":", 1)
        if not host or not re.fullmatch(r"[0-9]{1,5}", raw_port):
            raise ConfigError(f"{where} must contain a host and numeric port")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not HOST_RE.fullmatch(host):
                raise ConfigError(f"{where} contains an invalid host")

    port = int(raw_port)
    require_int(port, where + " port", 1, 65535)
    return host, port


def require_socks_credential(value: object, where: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ConfigError(f"{where} must be a non-empty string")
    if len(value.encode("utf-8")) > 255:
        raise ConfigError(f"{where} must be at most 255 UTF-8 bytes")
    return value


def require_abs_path(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.startswith("/") or value == "/" or "\x00" in value:
        raise ConfigError(f"{where} must be a safe absolute path other than /")
    if any(part in {".", ".."} for part in Path(value).parts):
        raise ConfigError(f"{where} may not contain . or ..")
    return value


def validate_addresses_v2(data: dict) -> None:
    server, links = data["server"], data["links"]
    binds = server.get("listen_ips")
    if not isinstance(binds, list) or not 1 <= len(binds) <= 16:
        raise ConfigError("server.listen_ips must contain 1..16 addresses")
    normalized = []
    for value in binds:
        try:
            ip = addressing.literal(value)
        except (ValueError, TypeError) as exc:
            raise ConfigError("invalid server.listen_ips address") from exc
        if any(addressing.overlaps(ip, other) for other in normalized):
            raise ConfigError("overlapping server.listen_ips")
        normalized.append(ip)
    server["listen_ips"] = normalized
    items = links.get("endpoints")
    if not isinstance(items, list) or not 1 <= len(items) <= 16:
        raise ConfigError("links.endpoints must contain 1..16 entries")
    ids, pairs = set(), set()
    for item in items:
        if not isinstance(item, dict):
            raise ConfigError("link endpoint must be a mapping")
        reject_unknown(item, {"id", "host", "port", "families", "strict_dns"}, "link endpoint")
        if not isinstance(item.get("strict_dns", False), bool):
            raise ConfigError("strict_dns must be boolean")
        name = item.get("id")
        if not isinstance(name, str) or not INSTANCE_RE.fullmatch(name) or name in ids:
            raise ConfigError("invalid or duplicate endpoint id")
        ids.add(name)
        try:
            item["host"] = addressing.host(item.get("host"))
        except (ValueError, UnicodeError) as exc:
            raise ConfigError("invalid endpoint host") from exc
        require_int(item.get("port"), "endpoint.port", 1, 65535)
        pair = (item["host"], item["port"])
        if pair in pairs:
            raise ConfigError("duplicate public endpoint")
        pairs.add(pair)
        families = item.get("families")
        if (not isinstance(families, list) or not families
                or any(not isinstance(f, str) or f not in addressing.FAMILIES for f in families)
                or len(set(families)) != len(families)):
            raise ConfigError("endpoint.families must contain unique ipv4/ipv6 entries")
        try:
            actual = addressing.family(item["host"])
        except ValueError:
            pass
        else:
            if item.get("strict_dns"):
                raise ConfigError("strict_dns requires a DNS name")
            if families != [actual]:
                raise ConfigError("endpoint family conflicts with literal host")
    if not isinstance(links.get("primary"), str) or links["primary"] not in ids:
        raise ConfigError("links.primary must name an endpoint")
    outbound = data.setdefault("outbound", {"families": ["ipv4"], "prefer": "ipv4"})
    if not isinstance(outbound, dict):
        raise ConfigError("outbound must be a mapping")
    reject_unknown(outbound, {"families", "prefer"}, "outbound")
    families = outbound.get("families")
    if (not isinstance(families, list) or not families
            or any(not isinstance(f, str) or f not in addressing.FAMILIES for f in families)
            or len(set(families)) != len(families)):
        raise ConfigError("outbound.families must contain unique ipv4/ipv6 entries")
    if outbound.get("prefer") not in families:
        raise ConfigError("outbound.prefer must be an enabled family")


def deployment(data: dict, path: Path | None = None) -> dict:
    if data.get("schema_version") != 2:
        raise ConfigError("schema_version: 2 required; run tools/migrate_v2.py first")
    return validate(data, path)


def validate(data: dict, yaml_path: Path | None = None) -> dict:
    if "endpoints" in data:
        catalog = data.pop("endpoints")
        if data.get("schema_version") != 2 or not isinstance(catalog, dict):
            raise ConfigError("endpoints requires schema v2 and a mapping")
        links = require_mapping(data, "links")
        if "endpoints" in links:
            raise ConfigError("choose a single endpoint catalogue")
        port = require_mapping(data, "server").get("port")
        entries = []
        for key, entry in catalog.items():
            if not isinstance(entry, dict) or set(entry) != {"host", "families"}:
                raise ConfigError("endpoint requires host and families")
            entries.append(dict(entry, id=key, port=port, strict_dns=True))
        links["endpoints"] = entries
    reject_unknown(data, TOP_KEYS, "root")
    v2 = data.get("schema_version") == 2 and type(data.get("schema_version")) is int
    if "schema_version" in data and not v2:
        raise ConfigError("unsupported schema_version; omit for legacy or use 2")
    if not v2 and "outbound" in data:
        raise ConfigError("outbound requires schema_version: 2")
    if v2 and "instance" not in data:
        raise ConfigError("schema_version 2 requires a named instance")
    for section in REQUIRED_TOP_KEYS:
        if section not in data:
            raise ConfigError(f"missing section: {section}")

    install = require_mapping(data, "install")
    isolated = "instance" in data
    if isolated:
        instance = require_mapping(data, "instance")
        reject_unknown(instance, {"id"}, "instance")
        for key, expected in instance_paths(instance.get("id")).items():
            if key in install and install[key] != expected:
                raise ConfigError(f"install.{key} is derived from instance.id; remove the override")
            install[key] = expected
    server = require_mapping(data, "server")
    links = require_mapping(data, "links")
    proxy = require_mapping(data, "proxy")
    users = require_mapping(data, "users")
    probes = require_mapping(data, "probes")
    upstreams = data.get("upstreams", [])
    if not isinstance(upstreams, list):
        raise ConfigError("upstreams must be a list")
    for name, mapping in (("install", install), ("server", server), ("links", links), ("proxy", proxy), ("probes", probes)):
        allowed = SCHEMA[name]
        if v2 and name == "server":
            allowed = (allowed - {"listen_ip"}) | {"listen_ips"}
        if v2 and name == "links":
            allowed = {"primary", "endpoints"}
        reject_unknown(mapping, allowed, name)

    for key in SCHEMA["install"]:
        if key not in install:
            raise ConfigError(f"missing install.{key}")
    if not isinstance(install["version"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", install["version"]):
        raise ConfigError("install.version must be X.Y.Z")
    if install["architecture"] not in {"x86_64", "aarch64"}:
        raise ConfigError("install.architecture must be x86_64 or aarch64")
    if install["libc"] not in {"gnu", "musl"}:
        raise ConfigError("install.libc must be gnu or musl")
    if not isinstance(install["sha256"], str) or not re.fullmatch(r"[0-9a-fA-F]{64}", install["sha256"]):
        raise ConfigError("install.sha256 must be 64 hex characters")
    if not SERVICE_RE.fullmatch(str(install["service_name"])):
        raise ConfigError("install.service_name is invalid")
    for key in ("user", "group"):
        if not NAME_RE.fullmatch(str(install[key])):
            raise ConfigError(f"install.{key} is invalid")
    for key in ("binary_path", "config_path", "work_dir", "backup_root", "state_root"):
        require_abs_path(install[key], "install." + key)
    if not isolated and not (install["binary_path"].startswith("/bin/") or install["binary_path"].startswith("/usr/local/")):
        raise ConfigError("install.binary_path must be under /bin or /usr/local")
    if not install["config_path"].startswith("/etc/"):
        raise ConfigError("install.config_path must be under /etc")
    if not isolated and not install["work_dir"].startswith("/opt/"):
        raise ConfigError("install.work_dir must be under /opt")
    if not isolated and not install["backup_root"].startswith("/var/backups/") and install["backup_root"] != "/var/backups/telemt-setup":
        raise ConfigError("install.backup_root must be under /var/backups")
    if not install["state_root"].startswith("/var/lib/"):
        raise ConfigError("install.state_root must be under /var/lib")
    require_bool(install["manage_ufw"], "install.manage_ufw")

    if v2:
        validate_addresses_v2(data)
    else:
        try:
            ipaddress.ip_address(server["listen_ip"])
        except (ValueError, TypeError) as exc:
            raise ConfigError("server.listen_ip must be a literal IP") from exc
    require_int(server["port"], "server.port", 1, 65535)
    require_int(server["max_connections"], "server.max_connections", 1, 1_000_000)
    api_host, api_port = split_endpoint(server["api_listen"], "server.api_listen")
    metrics_host, metrics_port = split_endpoint(server["metrics_listen"], "server.metrics_listen")
    if not all(ipaddress.ip_address(host).is_loopback for host in (api_host, metrics_host)):
        raise ConfigError("API and metrics must bind to loopback addresses")
    if len({server["port"], api_port, metrics_port}) != 3:
        raise ConfigError("proxy, API and metrics ports must be distinct")

    public = addressing.primary(data) if v2 else {"host": links.get("public_host"), "port": links.get("public_port")}
    public_host = public["host"]
    if not isinstance(public_host, str) or public_host in {"", "CHANGE_ME"}:
        raise ConfigError("links.public_host must be replaced with a public IP or DNS name")
    try:
        ipaddress.ip_address(public_host)
    except ValueError:
        if not HOST_RE.fullmatch(public_host):
            raise ConfigError("links.public_host is not a valid IP or DNS name")
    require_int(public["port"], "links public port", 1, 65535)

    for key in ("use_middle_proxy", "mask", "tls_emulation"):
        require_bool(proxy.get(key), "proxy." + key)
    if proxy.get("log_level") not in {"debug", "verbose", "normal", "silent"}:
        raise ConfigError("proxy.log_level is invalid")
    modes = proxy.get("modes")
    if not isinstance(modes, dict):
        raise ConfigError("proxy.modes must be a mapping")
    reject_unknown(modes, MODE_KEYS, "proxy.modes")
    if set(modes) != MODE_KEYS or not all(isinstance(v, bool) for v in modes.values()):
        raise ConfigError("proxy.modes must define boolean classic, secure and tls")
    if not any(modes.values()):
        raise ConfigError("at least one proxy mode must be enabled")
    if modes["tls"] and (not isinstance(proxy.get("tls_domain"), str) or not HOST_RE.fullmatch(proxy["tls_domain"])):
        raise ConfigError("proxy.tls_domain must be a DNS name when TLS mode is enabled")

    has_sensitive_data = False
    has_enabled_upstream = False
    for index, upstream in enumerate(upstreams):
        where = f"upstreams[{index}]"
        if not isinstance(upstream, dict):
            raise ConfigError(f"{where} must be a mapping")
        reject_unknown(upstream, UPSTREAM_KEYS, where)
        if upstream.get("type") != "socks5":
            raise ConfigError(f"{where}.type must be socks5")
        if "address" not in upstream:
            raise ConfigError(f"missing {where}.address")
        split_host_endpoint(upstream["address"], f"{where}.address")
        require_int(upstream.get("weight", 1), f"{where}.weight", 1, 65535)
        enabled = require_bool(upstream.get("enabled", True), f"{where}.enabled")
        has_enabled_upstream |= enabled

        username = upstream.get("username")
        password = upstream.get("password")
        if (username is None) != (password is None):
            raise ConfigError(f"{where}.username and {where}.password must be set together")
        if username is not None:
            require_socks_credential(username, f"{where}.username")
            require_socks_credential(password, f"{where}.password")
            has_sensitive_data = True
    if upstreams and not has_enabled_upstream:
        raise ConfigError("upstreams must contain at least one enabled entry")

    if not users:
        raise ConfigError("users must contain at least one entry")
    for username, user in users.items():
        if not isinstance(username, str) or not USER_KEY_RE.fullmatch(username):
            raise ConfigError(f"invalid user key: {username!r}")
        if not isinstance(user, dict):
            raise ConfigError(f"users.{username} must be a mapping")
        reject_unknown(user, USER_KEYS, f"users.{username}")
        if set(user) != USER_KEYS:
            raise ConfigError(f"users.{username} must define secret, ad_tag and max_unique_ips")
        secret = user["secret"]
        if secret != "GENERATE" and (not isinstance(secret, str) or not HEX32_RE.fullmatch(secret)):
            raise ConfigError(f"users.{username}.secret must be GENERATE or 32 hex characters")
        has_sensitive_data |= secret != "GENERATE"
        tag = user["ad_tag"]
        if tag is not None and (not isinstance(tag, str) or not HEX32_RE.fullmatch(tag)):
            raise ConfigError(f"users.{username}.ad_tag must be null or 32 hex characters")
        has_sensitive_data |= tag is not None
        limit = user["max_unique_ips"]
        if limit is not None:
            require_int(limit, f"users.{username}.max_unique_ips", 1, 1_000_000)

    require_int(probes.get("timeout_seconds"), "probes.timeout_seconds", 1, 120)
    if has_sensitive_data and yaml_path is not None and os.name == "posix":
        mode = stat.S_IMODE(yaml_path.stat().st_mode)
        if mode & 0o077:
            raise ConfigError(f"{yaml_path} contains sensitive values and must be chmod 600")
    return data


def toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def existing_secrets(path: Path | None) -> dict[str, str]:
    if path is None or not path.is_file():
        return {}
    try:
        with path.open("rb") as handle:
            parsed = tomllib.load(handle)
        users = parsed.get("access", {}).get("users", {})
        return {str(k): str(v) for k, v in users.items() if isinstance(v, str) and HEX32_RE.fullmatch(v)}
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def render(data: dict, old_secrets: dict[str, str]) -> str:
    install, server, links, proxy, users = (data[k] for k in ("install", "server", "links", "proxy", "users"))
    upstreams = data.get("upstreams", [])
    public = addressing.primary(data)
    v2 = data.get("schema_version") == 2
    tls_domain = proxy.get("tls_domain") or ""
    tls_fetch_direct = proxy["tls_emulation"] and (v2 or any(
        upstream.get("enabled", True) for upstream in upstreams
    ))
    resolved: dict[str, str] = {}
    for username, user in users.items():
        configured = user["secret"]
        resolved[username] = old_secrets.get(username, secrets.token_hex(16)) if configured == "GENERATE" else configured.lower()

    loopback_v4 = "127.0.0.1/32"
    loopback_v6 = "::1/128"
    lines = [
        "# Generated by telemt-setup. Edit the YAML source, not this file.",
        "[general]",
        f"use_middle_proxy = {str(proxy['use_middle_proxy']).lower()}",
        f"log_level = {toml_string(proxy['log_level'])}",
        "config_strict = true",
        "",
        "[general.modes]",
        f"classic = {str(proxy['modes']['classic']).lower()}",
        f"secure = {str(proxy['modes']['secure']).lower()}",
        f"tls = {str(proxy['modes']['tls']).lower()}",
        "",
        "[general.links]",
        "show = []",
        f"public_host = {toml_string(public['host'])}",
        f"public_port = {public['port']}",
        "",
        "[server]",
        f"port = {server['port']}",
        f"max_connections = {server['max_connections']}",
        f"metrics_listen = {toml_string(server['metrics_listen'])}",
        f"metrics_whitelist = [{toml_string(loopback_v4)}, {toml_string(loopback_v6)}]",
        "",
        "[server.api]",
        "enabled = true",
        f"listen = {toml_string(server['api_listen'])}",
        f"whitelist = [{toml_string(loopback_v4)}, {toml_string(loopback_v6)}]",
        "minimal_runtime_enabled = false",
        "minimal_runtime_cache_ttl_ms = 1000",
        "",
    ]
    for ip in addressing.listen_ips(data):
        lines.extend(["[[server.listeners]]", f"ip = {toml_string(ip)}", ""])
    if v2:
        # Global families permit inbound sockets; route flags below constrain egress.
        enabled = {addressing.family(ip) for ip in addressing.listen_ips(data)} | set(data["outbound"]["families"])
        if proxy["tls_emulation"] or proxy["mask"]:
            enabled.add("ipv4")  # TLS-front remains independent of Telegram egress.
        lines.extend(["[network]", f"ipv4 = {str('ipv4' in enabled).lower()}",
                      f"ipv6 = {str('ipv6' in enabled).lower()}",
                      f"prefer = {4 if data['outbound']['prefer'] == 'ipv4' else 6}", ""])
    lines.append("[censorship]")
    if tls_domain:
        lines.append(f"tls_domain = {toml_string(tls_domain)}")
    lines.extend([
        f"mask = {str(proxy['mask']).lower()}",
        f"tls_emulation = {str(proxy['tls_emulation']).lower()}",
        'tls_front_dir = "tlsfront"',
    ])
    if tls_fetch_direct:
        lines.extend([
            f"tls_fetch_scope = {toml_string(TLS_FETCH_DIRECT_SCOPE)}",
            "",
            "[censorship.tls_fetch]",
            "strict_route = true",
        ])
    lines.append("")
    for upstream in upstreams:
        lines.extend([
            "[[upstreams]]",
            'type = "socks5"',
            f"address = {toml_string(upstream['address'])}",
        ])
        if upstream.get("username") is not None:
            lines.extend([
                f"username = {toml_string(upstream['username'])}",
                f"password = {toml_string(upstream['password'])}",
            ])
        if v2:
            lines.extend(outbound_toml(data))
        lines.extend([
            f"weight = {upstream.get('weight', 1)}",
            f"enabled = {str(upstream.get('enabled', True)).lower()}",
            "",
        ])
    if v2 and not any(upstream.get("enabled", True) for upstream in upstreams):
        lines.extend(['[[upstreams]]', 'type = "direct"', 'weight = 1', 'enabled = true', *outbound_toml(data), ""])
    if tls_fetch_direct:
        lines.extend([
            "# Internal route: TLS-front metadata must bypass Telegram SOCKS5 upstreams.",
            "[[upstreams]]",
            'type = "direct"',
            f"scopes = {toml_string(TLS_FETCH_DIRECT_SCOPE)}",
            "weight = 1",
            "enabled = true",
            *(["ipv4 = true", "ipv6 = false"] if v2 else []),
            "",
        ])
    lines.append("[access.users]")
    lines.extend(f"{toml_string(name)} = {toml_string(secret)}" for name, secret in resolved.items())
    tags = {name: user["ad_tag"].lower() for name, user in users.items() if user["ad_tag"] is not None}
    limits = {name: user["max_unique_ips"] for name, user in users.items() if user["max_unique_ips"] is not None}
    if tags:
        lines.extend(["", "[access.user_ad_tags]"])
        lines.extend(f"{toml_string(name)} = {toml_string(tag)}" for name, tag in tags.items())
    if limits:
        lines.extend(["", "[access.user_max_unique_ips]"])
        lines.extend(f"{toml_string(name)} = {limit}" for name, limit in limits.items())
    lines.append("")
    return "\n".join(lines)


def outbound_toml(data: dict) -> list[str]:
    policy = data["outbound"]
    # 3.5.16 strict config rejects per-upstream prefer; use network.prefer.
    return [f"{family} = {str(family in policy['families']).lower()}" for family in ("ipv4", "ipv6")]


def lookup(data: dict, key: str) -> object:
    if key in {"users", "upstreams"} or key.startswith(("users.", "upstreams.")):
        raise ConfigError(f"config key is sensitive and cannot be printed: {key}")
    if key == "server.api_listen_port":
        return split_endpoint(data["server"]["api_listen"], key)[1]
    if key == "server.metrics_listen_port":
        return split_endpoint(data["server"]["metrics_listen"], key)[1]
    value: object = data
    for part in key.split("."):
        if not isinstance(value, dict) or part not in value:
            raise ConfigError(f"unknown config key: {key}")
        value = value[part]
    return value


def guard_legacy_neighbors(data: dict) -> None:
    """Explicit legacy mode never owns any named instance's parent or identity."""
    from pathlib import PurePosixPath
    legacy = data["install"]
    candidates = [PurePosixPath(legacy[k]) for k in ("binary_path", "config_path", "work_dir", "backup_root")]
    # Legacy state is state_root/service_name, not the common state_root itself.
    candidates.append(PurePosixPath(legacy["state_root"]) / legacy["service_name"])
    for file in Path("/var/lib/telemt-setup/instances").glob("*/manifest.json"):
        try:
            manifest = json.loads(file.read_text())
        except (OSError, ValueError) as exc:
            raise ConfigError("cannot prove legacy isolation: unreadable instance manifest") from exc
        owned = manifest.get("paths")
        if not isinstance(owned, dict):
            raise ConfigError("cannot prove legacy isolation: malformed instance manifest")
        if any(legacy[key] == owned.get(key) for key in ("service_name", "user", "group")):
            raise ConfigError("legacy identity is owned by a named instance")
        for value in owned.values():
            if not isinstance(value, str) or not value.startswith("/"):
                continue
            path = PurePosixPath(value)
            if any(path == item or path in item.parents or item in path.parents for item in candidates):
                raise ConfigError("legacy paths overlap a named instance; use dedicated legacy paths or migrate manually")


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("validate", "get", "render"):
        item = sub.add_parser(command)
        item.add_argument("--config", type=Path, required=True)
        if command == "get":
            item.add_argument("--key", required=True)
        if command == "render":
            item.add_argument("--output", type=Path, required=True)
            item.add_argument("--existing-toml", type=Path)
    args = parser.parse_args()
    try:
        data = deployment(load_yaml(args.config), args.config)
        if args.command == "validate":
            print("configuration is valid")
        elif args.command == "get":
            value = lookup(data, args.key)
            print(str(value).lower() if isinstance(value, bool) else value)
        else:
            output = render(data, existing_secrets(args.existing_toml))
            args.output.write_text(output, encoding="utf-8")
            os.chmod(args.output, 0o600)
            with args.output.open("rb") as handle:
                tomllib.load(handle)
            print(f"rendered valid TOML sha256={hashlib.sha256(output.encode()).hexdigest()}")
        return 0
    except (ConfigError, OSError, tomllib.TOMLDecodeError) as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
