import copy
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import addressing
import export_links
import migrate_v2


class ExportTests(unittest.TestCase):
    def test_private_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            for ext in (".csv", ".txt", ".json", ".md"):
                path = Path(tmp) / ("result" + ext)
                export_links.write_private([dict(url="private", port=1234)], path)
                self.assertEqual("private" in path.read_text(), ext != ".md")
                if os.name == "posix":
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                with self.assertRaises(FileExistsError):
                    export_links.write_private([dict(url="changed")], path)
            with self.assertRaises(ValueError):
                export_links.write_private([dict(url="private")], ROOT / "never.txt")

    def test_five_instances(self):
        configs = []
        for i in range(5):
            data = export_links.healthcheck.load(ROOT / "config.example.yaml")
            for ep in data["links"]["endpoints"]:
                ep["port"] += i
            configs.append(data)
        user = next(iter(data["users"]))
        secret = "ee" + "ab"*16 + data["proxy"]["tls_domain"].encode().hex()
        payload = {"ok": True, "data": [{"username": user, "links": {
            "tls": ["tg://proxy?secret=" + secret]}}]}
        with patch.object(export_links.healthcheck, "api_users", return_value=payload) as api:
            metadata = export_links.catalogue(configs, user, metadata_only=True)
            api.assert_not_called()
            self.assertNotIn("url", metadata[0])
            rows = export_links.catalogue(configs, user)
            self.assertEqual(len({r["url"] for r in rows}), 15)
            self.assertTrue(all(r["https_url"].endswith(secret) for r in rows))
            with self.assertRaises(ValueError):
                export_links.catalogue(configs * 2, user)

    def test_strict_dns(self):
        check = lambda: addressing.check_dns_families("proxy.example.org", 443, ["ipv4"], 1)
        with patch.object(addressing, "resolve_bounded", return_value=["2001:db8::1"]):
            with self.assertRaises(ValueError):
                check()
        for code in (socket.EAI_NONAME, socket.EAI_AGAIN):
            with patch.object(addressing, "resolve_bounded", side_effect=socket.gaierror(code, "test")):
                if code == socket.EAI_NONAME:
                    self.assertTrue(check())
                else:
                    with self.assertRaises(socket.gaierror):
                        check()

    def test_migration(self):
        source = migrate_v2.config.load_yaml(ROOT / "tests/legacy.yaml")
        original = copy.deepcopy(source)
        names = ["dual.example.org", "v4.example.org", "v6.example.org"]
        with self.assertRaises(ValueError):
            migrate_v2.migrate(source, names[:1] * 3, True)
        result = migrate_v2.migrate(source, names, True)
        self.assertEqual(source, original)
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(list(result["endpoints"]), ["dual", "v4", "v6"])
        for key in ("users", "proxy"):
            self.assertEqual(result[key], original[key])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "new.yaml"
            migrate_v2.save(result, path)
            with self.assertRaises(FileExistsError):
                migrate_v2.save({}, path)
            self.assertEqual(migrate_v2.yaml.safe_load(path.read_text()), result)
