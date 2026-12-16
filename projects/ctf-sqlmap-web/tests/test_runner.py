from __future__ import annotations

import ipaddress
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import runner


ROOT = Path(__file__).resolve().parent.parent
FAKE_SQLMAP = ROOT / "tests" / "fake_sqlmap.py"
SLOW_SQLMAP = ROOT / "tests" / "slow_sqlmap.py"


def make_settings(tmp: str, **overrides) -> runner.Settings:
    values = {
        "sqlmap_path": FAKE_SQLMAP,
        "runs_dir": Path(tmp) / "runs",
        "allowed_hosts": (),
        "allow_private_networks": True,
        "allow_loopback": True,
    }
    values.update(overrides)
    return runner.Settings(**values)


class TargetScopeTests(unittest.TestCase):
    def test_loopback_target_is_allowed_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            self.assertEqual(
                runner.validate_target_url("http://127.0.0.1:8099/?id=1", settings),
                "http://127.0.0.1:8099/?id=1",
            )

    def test_public_target_requires_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            with patch(
                "runner._resolve_host",
                return_value=[ipaddress.ip_address("93.184.216.34")],
            ):
                with self.assertRaises(runner.ScopeError):
                    runner.validate_target_url("http://example.com/?id=1", settings)

    def test_explicit_public_allowlist_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, allowed_hosts=("example.com",))
            with patch(
                "runner._resolve_host",
                return_value=[ipaddress.ip_address("93.184.216.34")],
            ):
                url = runner.validate_target_url("https://example.com/?id=1", settings)
                self.assertEqual(url, "https://example.com/?id=1")

    def test_wildcard_allowlist_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, allowed_hosts=("*.ctf.example",))
            with patch(
                "runner._resolve_host",
                return_value=[ipaddress.ip_address("93.184.216.34")],
            ):
                self.assertTrue(
                    runner.validate_target_url("http://a.ctf.example/?id=1", settings)
                )

    def test_metadata_address_is_blocked_even_if_allowlisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, allowed_hosts=("169.254.169.254",))
            with self.assertRaises(runner.ScopeError):
                runner.validate_target_url("http://169.254.169.254/latest", settings)

    def test_other_schemes_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            with self.assertRaises(runner.ScopeError):
                runner.validate_target_url("file:///etc/passwd", settings)
            with self.assertRaises(runner.ScopeError):
                runner.validate_target_url("gopher://127.0.0.1:6379/_INFO", settings)

    def test_loopback_can_be_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, allow_loopback=False)
            with self.assertRaises(runner.ScopeError):
                runner.validate_target_url("http://127.0.0.1:8099/?id=1", settings)


class ValidationTests(unittest.TestCase):
    def test_authorization_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            with self.assertRaises(runner.ValidationError):
                runner.validate_run(
                    {"target_url": "http://127.0.0.1/?id=1", "authorized": False},
                    settings,
                )

    def test_invalid_options_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            base = {
                "target_url": "http://127.0.0.1/?id=1",
                "authorized": True,
                "risk": 4,
            }
            with self.assertRaises(runner.ValidationError):
                runner.validate_run(base, settings)
            base["risk"] = 1
            base["technique"] = "Z"
            with self.assertRaises(runner.ValidationError):
                runner.validate_run(base, settings)
            base["technique"] = "BEUSTQ"
            base["headers"] = "Not a header"
            with self.assertRaises(runner.ValidationError):
                runner.validate_run(base, settings)

    def test_command_is_an_argument_list_and_uses_safe_options(self) -> None:
        request = runner.RunRequest(
            target_url="http://127.0.0.1:8099/?id=1",
            mode="dump",
            cookie="session=abc",
            post_data="a=1",
            headers="X-Test: yes",
            dbms="SQLite",
            technique="BEUST",
            level=3,
            risk=2,
            threads=4,
            http_timeout=15,
            retries=2,
            row_limit=25,
            authorized=True,
        )
        command = runner.build_command(
            request,
            Path("/opt/sqlmap.py"),
            Path("/tmp/out"),
        )
        self.assertIsInstance(command, list)
        self.assertIn("--batch", command)
        self.assertIn("--dump-all", command)
        self.assertIn("--exclude-sysdbs", command)
        self.assertIn("--stop", command)
        self.assertIn("--cookie", command)
        self.assertIn("session=abc", command)
        self.assertNotIn("--os-shell", command)
        self.assertNotIn("--file-read", command)
        self.assertNotIn("--sql-shell", command)

    def test_custom_flag_regex(self) -> None:
        pattern = runner.compile_flag_regex(r"CTF\{[a-z_]+\}")
        self.assertEqual(runner.extract_flags("x CTF{hello_world} y", pattern), ["CTF{hello_world}"])

    def test_default_flag_regex(self) -> None:
        pattern = runner.compile_flag_regex("")
        flags = runner.extract_flags("found flag{abc_123} and DASCTF{x}", pattern)
        self.assertEqual(flags, ["flag{abc_123}", "DASCTF{x}"])


class JobFlowTests(unittest.TestCase):
    def wait_for(self, manager: runner.JobManager, job_id: str, timeout: float = 8.0) -> dict:
        deadline = time.time() + timeout
        latest = manager.get_job(job_id)
        while time.time() < deadline and latest["job"]["status"] not in {
            "completed",
            "failed",
            "timeout",
            "cancelled",
            "interrupted",
        }:
            time.sleep(0.05)
            latest = manager.get_job(job_id)
        return latest

    def test_job_runs_fake_sqlmap_and_persists_result(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            manager = runner.JobManager(settings)
            try:
                created = manager.create_job(
                    {
                        "target_url": "http://127.0.0.1:8099/?id=1",
                        "authorized": True,
                        "mode": "detect",
                        "level": 2,
                        "risk": 1,
                    }
                )
                job_id = created["job"]["id"]
                latest = self.wait_for(manager, job_id)
                self.assertEqual(latest["job"]["status"], "completed", latest["job"])
                self.assertEqual(latest["job"]["flags"], ["flag{fake_demo_flag}"])
                self.assertEqual(latest["job"]["summary"]["dbms"], "SQLite")
                self.assertIn("id (GET)", latest["job"]["summary"]["injection_parameters"])
                self.assertTrue(latest["logs"])
                self.assertTrue(any("flag{fake_demo_flag}" in line["text"] for line in latest["logs"]))

                time.sleep(0.1)
                manager.shutdown()

                loaded = runner.JobManager(settings)
                try:
                    restored = loaded.get_job(job_id)
                    self.assertEqual(restored["job"]["status"], "completed")
                    self.assertEqual(restored["job"]["flags"], ["flag{fake_demo_flag}"])
                    self.assertTrue(restored["logs"])
                finally:
                    loaded.shutdown()
            finally:
                manager.shutdown()

    def test_running_job_can_be_cancelled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, sqlmap_path=SLOW_SQLMAP)
            manager = runner.JobManager(settings)
            try:
                created = manager.create_job(
                    {
                        "target_url": "http://127.0.0.1:8099/?id=1",
                        "authorized": True,
                        "mode": "detect",
                    }
                )
                job_id = created["job"]["id"]
                deadline = time.time() + 5
                while time.time() < deadline:
                    if manager.get_job(job_id)["job"]["status"] == "running":
                        break
                    time.sleep(0.03)
                manager.cancel_job(job_id)
                latest = self.wait_for(manager, job_id, timeout=8)
                self.assertEqual(latest["job"]["status"], "cancelled", latest["job"])
                self.assertNotEqual(latest["job"]["exit_code"], 0)
            finally:
                manager.shutdown()

    def test_job_timeout_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(
                tmp,
                sqlmap_path=SLOW_SQLMAP,
                detect_timeout_seconds=1,
            )
            manager = runner.JobManager(settings)
            try:
                created = manager.create_job(
                    {
                        "target_url": "http://127.0.0.1:8099/?id=1",
                        "authorized": True,
                        "mode": "detect",
                    }
                )
                latest = self.wait_for(manager, created["job"]["id"], timeout=8)
                self.assertEqual(latest["job"]["status"], "timeout", latest["job"])
                self.assertIn("运行超过 1 秒", latest["job"]["error"])
            finally:
                manager.shutdown()


if __name__ == "__main__":
    unittest.main()

