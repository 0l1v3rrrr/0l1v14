from __future__ import annotations

import ipaddress
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import config
import runner
from app import build_server


class LocalConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.user = self.root / "user" / "SQLMapCTFRunner"
        self.user.mkdir(parents=True)
        # Isolate app configuration while preserving Windows subprocess essentials
        # such as SystemRoot and the Python installation's environment.
        isolated_environment = {
            key: value for key, value in os.environ.items()
            if key not in config.CONFIG_KEYS and key != "LOCALAPPDATA"
        }
        isolated_environment["LOCALAPPDATA"] = str(self.user.parent)
        environment = patch.dict(os.environ, isolated_environment, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def settings(self) -> runner.Settings:
        # Prevent tests from reading the developer's actual project/user files.
        with patch("runner.load_local_config", side_effect=lambda: config.load_local_config(self.project)):
            return runner.load_settings()

    def public_url(self, settings: runner.Settings) -> str:
        with patch("runner._resolve_host", return_value=[ipaddress.ip_address("93.184.216.34")]):
            return runner.validate_target_url("https://authorized.ctf.example/?id=1", settings)

    def test_absent_config_keeps_public_disabled(self) -> None:
        settings = self.settings()
        self.assertFalse(settings.allow_public_targets)
        self.assertEqual(settings.host, "127.0.0.1")
        with self.assertRaises(runner.ScopeError):
            self.public_url(settings)

    def test_example_does_not_load_automatically(self) -> None:
        (self.project / "local.env.example").write_text("ALLOW_PUBLIC_TARGETS=1\n", encoding="utf-8")
        self.assertFalse(self.settings().allow_public_targets)

    def test_project_file_enables_public(self) -> None:
        (self.project / "local.env").write_text("ALLOW_PUBLIC_TARGETS=1\n", encoding="utf-8")
        settings = self.settings()
        self.assertTrue(settings.allow_public_targets)
        self.assertTrue(self.public_url(settings))
        self.assertEqual(settings.host, "127.0.0.1")

    def test_user_file_overrides_project_file(self) -> None:
        (self.project / "local.env").write_text("ALLOW_PUBLIC_TARGETS=0\n", encoding="utf-8")
        (self.user / "local.env").write_text("ALLOW_PUBLIC_TARGETS=1\n", encoding="utf-8")
        self.assertTrue(self.settings().allow_public_targets)

    def test_environment_overrides_user_file(self) -> None:
        (self.user / "local.env").write_text("ALLOW_PUBLIC_TARGETS=1\n", encoding="utf-8")
        os.environ["ALLOW_PUBLIC_TARGETS"] = "0"
        self.assertFalse(self.settings().allow_public_targets)
        os.environ["ALLOW_PUBLIC_TARGETS"] = ""
        self.assertFalse(self.settings().allow_public_targets)

    def test_invalid_boolean_does_not_enable_public(self) -> None:
        os.environ["ALLOW_PUBLIC_TARGETS"] = "typo"
        self.assertFalse(self.settings().allow_public_targets)

    def test_boolean_forms(self) -> None:
        for value in ("1", "true", "TRUE", "yes", "on"):
            with self.subTest(value=value):
                os.environ["ALLOW_PUBLIC_TARGETS"] = value
                self.assertTrue(self.settings().allow_public_targets)
        for value in ("0", "false", "no", "off", ""):
            with self.subTest(value=value):
                os.environ["ALLOW_PUBLIC_TARGETS"] = value
                self.assertFalse(self.settings().allow_public_targets)

    def test_comments_quotes_bom_crlf_and_windows_paths(self) -> None:
        (self.user / "local.env").write_bytes(
            b'\xef\xbb\xbf# optional\r\n\r\n ALLOW_PUBLIC_TARGETS = "1" \r\n'
            b"SQLMAP_PATH='D:\\tools with spaces\\sqlmap.py'\r\n"
        )
        settings = self.settings()
        self.assertTrue(settings.allow_public_targets)
        self.assertEqual(str(settings.sqlmap_path), str(Path(r"D:\tools with spaces\sqlmap.py")))

    def test_command_line_has_highest_priority_and_environment_is_not_mutated(self) -> None:
        (self.user / "local.env").write_text("PORT=8888\n", encoding="utf-8")
        with patch("runner.load_local_config", side_effect=lambda: config.load_local_config(self.project)):
            self.assertEqual(runner.load_settings(port=9999).port, 9999)
        self.assertNotIn("PORT", os.environ)

    def test_malformed_config_fails_without_echoing_values(self) -> None:
        for line in ("no separator", "UNKNOWN=secret", 'ALLOW_PUBLIC_TARGETS="secret'):
            with self.subTest(line=line):
                (self.user / "local.env").write_text(line, encoding="utf-8")
                with self.assertRaises(ValueError) as caught:
                    self.settings()
                self.assertNotIn("secret", str(caught.exception))

    def test_values_are_not_executed_or_expanded(self) -> None:
        (self.user / "local.env").write_text("SQLMAP_PATH=$(echo nope)\n", encoding="utf-8")
        self.assertEqual(str(self.settings().sqlmap_path), "$(echo nope)")

    def test_public_setting_preserves_blocked_addresses(self) -> None:
        os.environ["ALLOW_PUBLIC_TARGETS"] = "1"
        settings = self.settings()
        for address in ("169.254.169.254", "224.0.0.1", "0.0.0.0", "[fe80::1]", "[::ffff:169.254.169.254]"):
            with self.subTest(address=address), self.assertRaises(runner.ScopeError):
                runner.validate_target_url(f"http://{address}/", settings)

    def test_public_setting_preserves_private_and_loopback_policy(self) -> None:
        os.environ.update(ALLOW_PUBLIC_TARGETS="1", ALLOW_LOOPBACK="0", ALLOW_PRIVATE_NETWORKS="0")
        settings = self.settings()
        self.assertTrue(self.public_url(settings))
        for address in ("127.0.0.1", "192.168.1.1", "[::1]"):
            with self.subTest(address=address), self.assertRaises(runner.ScopeError):
                runner.validate_target_url(f"http://{address}/", settings)

    def test_allowlist_still_works_with_public_switch_off(self) -> None:
        (self.user / "local.env").write_text(
            "ALLOW_PUBLIC_TARGETS=0\nALLOWED_HOSTS=authorized.ctf.example\n", encoding="utf-8"
        )
        settings = self.settings()
        self.assertFalse(settings.allow_public_targets)
        self.assertTrue(self.public_url(settings))

    def test_public_setting_preserves_authorization_check(self) -> None:
        os.environ["ALLOW_PUBLIC_TARGETS"] = "1"
        with self.assertRaises(runner.ValidationError):
            runner.validate_run({"target_url": "https://authorized.ctf.example/", "authorized": False}, self.settings())

    def test_config_to_api_to_fake_sqlmap(self) -> None:
        (self.user / "local.env").write_text("ALLOW_PUBLIC_TARGETS=1\n", encoding="utf-8")
        os.environ.update(
            PORT="0", SQLMAP_PATH=str(Path(__file__).parent / "fake_sqlmap.py"),
            RUNS_DIR=str(self.root / "runs"),
        )
        settings = self.settings()
        manager = runner.JobManager(settings)
        server = build_server(settings, manager)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request(method: str, path: str, payload: object = None) -> tuple[int, dict]:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                connection.request(method, path, body=json.dumps(payload) if payload is not None else None,
                                   headers={"Content-Type": "application/json"})
                response = connection.getresponse()
                return response.status, json.loads(response.read())
            finally:
                connection.close()

        try:
            status, health = request("GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertTrue(health["allow_public_targets"])
            self.assertEqual(health["bind_host"], "127.0.0.1")
            with patch("runner._resolve_host", return_value=[ipaddress.ip_address("93.184.216.34")]):
                status, created = request("POST", "/api/jobs", {
                    "target_url": "https://authorized.ctf.example/?id=1", "authorized": True,
                })
            self.assertEqual(status, 201, created)
            job_id = created["job"]["id"]
            deadline = time.monotonic() + 5
            while True:
                _, result = request("GET", f"/api/jobs/{job_id}")
                if result["job"]["status"] in {"completed", "failed", "cancelled", "timeout"}:
                    break
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
            self.assertEqual(result["job"]["status"], "completed", result)
            self.assertEqual(result["job"]["flags"], ["flag{fake_demo_flag}"])
            status, _ = request("POST", "/api/jobs", {
                "target_url": "http://169.254.169.254/", "authorized": True,
            })
            self.assertEqual(status, 403)
        finally:
            server.shutdown()
            server.server_close()
            manager.shutdown()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
