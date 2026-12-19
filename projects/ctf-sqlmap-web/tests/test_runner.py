from __future__ import annotations

import ipaddress
import re
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

import blind_waf
import manual_waf
import runner
from manual_waf import ManualWafResult


ROOT = Path(__file__).resolve().parent.parent
FAKE_SQLMAP = ROOT / "tests" / "fake_sqlmap.py"
FAKE_WAF_SQLMAP = ROOT / "tests" / "fake_waf_sqlmap.py"
FAKE_NO_PARAMS_SQLMAP = ROOT / "tests" / "fake_no_params_sqlmap.py"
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

    def test_public_target_can_be_allowed_with_open_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, allow_public_targets=True)
            with patch(
                "runner._resolve_host",
                return_value=[ipaddress.ip_address("93.184.216.34")],
            ):
                url = runner.validate_target_url("http://example.com/?id=1", settings)
                self.assertEqual(url, "http://example.com/?id=1")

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

    def test_post_data_takes_precedence_over_form_parsing(self) -> None:
        request = runner.RunRequest(
            target_url="http://127.0.0.1:8099/",
            mode="detect",
            post_data="query=*,1",
            forms=True,
            authorized=True,
        )
        command = runner.build_command(
            request,
            Path("/opt/sqlmap.py"),
            Path("/tmp/out"),
        )
        self.assertNotIn("--forms", command)
        self.assertIn("--data", command)
        self.assertIn("query=*,1", command)

        only_forms = runner.RunRequest(
            target_url="http://127.0.0.1:8099/",
            mode="detect",
            forms=True,
            authorized=True,
        )
        form_command = runner.build_command(
            only_forms,
            Path("/opt/sqlmap.py"),
            Path("/tmp/out"),
        )
        self.assertIn("--forms", form_command)

    def test_tamper_is_validated_and_forwarded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            payload = {
                "target_url": "http://127.0.0.1:8099/?id=1",
                "authorized": True,
                "tamper": "space2comment,equaltolike",
            }
            request = runner.validate_run(payload, settings)
            self.assertEqual(request.tamper, "space2comment,equaltolike")
            self.assertTrue(request.auto_waf)
            command = runner.build_command(
                request,
                Path("/opt/sqlmap.py"),
                Path("/tmp/out"),
            )
            self.assertIn("--tamper", command)
            self.assertIn("space2comment,equaltolike", command)

            payload["tamper"] = "space2comment;whoami"
            with self.assertRaises(runner.ValidationError):
                runner.validate_run(payload, settings)

    def test_auto_waf_attempt_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            request = runner.validate_run(
                {
                    "target_url": "http://127.0.0.1:8099/?id=1",
                    "authorized": True,
                },
                settings,
            )
            plan = runner.build_attempt_plan(request)
            self.assertEqual(len(plan), 2)
            self.assertEqual(plan[1][1].tamper, runner.AUTO_WAF_TAMPER)
            self.assertEqual(plan[1][1].level, runner.AUTO_WAF_LEVEL)
            self.assertEqual(plan[1][1].risk, runner.AUTO_WAF_RISK)

            request_off = runner.validate_run(
                {
                    "target_url": "http://127.0.0.1:8099/?id=1",
                    "authorized": True,
                    "auto_waf": False,
                },
                settings,
            )
            self.assertEqual(len(runner.build_attempt_plan(request_off)), 1)

    def test_form_and_url_param_attempt_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            request = runner.validate_run(
                {
                    "target_url": "http://127.0.0.1:8099/?action=login",
                    "authorized": True,
                    "forms": True,
                },
                settings,
            )
            plan = runner.build_attempt_plan(request)
            self.assertEqual(
                [stage_key for _, _, stage_key in plan],
                ["forms", "base", "waf"],
            )
            self.assertTrue(plan[0][1].forms)
            self.assertFalse(plan[1][1].forms)
            self.assertEqual(plan[1][1].target_url, request.target_url)

            post_request = runner.validate_run(
                {
                    "target_url": "http://127.0.0.1:8099/",
                    "authorized": True,
                    "forms": True,
                    "post_data": "query=*,1",
                },
                settings,
            )
            post_plan = runner.build_attempt_plan(post_request)
            self.assertEqual(
                [stage_key for _, _, stage_key in post_plan],
                ["base", "waf"],
            )
            self.assertFalse(post_plan[0][1].forms)

    def test_custom_flag_regex(self) -> None:
        pattern = runner.compile_flag_regex(r"CTF\{[a-z_]+\}")
        self.assertEqual(runner.extract_flags("x CTF{hello_world} y", pattern), ["CTF{hello_world}"])

    def test_default_flag_regex(self) -> None:
        pattern = runner.compile_flag_regex("")
        flags = runner.extract_flags("found flag{abc_123} and DASCTF{x}", pattern)
        self.assertEqual(flags, ["flag{abc_123}", "DASCTF{x}"])


class ManualWafTests(unittest.TestCase):
    def test_extract_xpath_value(self) -> None:
        body = "Error! XPATH syntax error: '~geek~'"
        self.assertEqual(manual_waf._extract_xpath_value(body), "geek")
        self.assertIsNone(manual_waf._extract_xpath_value("plain text"))

    def test_replace_query_parameter(self) -> None:
        url = "http://127.0.0.1:8099/check.php?username=1&password=1"
        updated = manual_waf._replace_query_parameter(
            url, 0, "1'or(updatexml(1,concat(0x7e,database(),0x7e),1))#"
        )
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(updated).query)
        self.assertEqual(
            query["username"],
            ["1'or(updatexml(1,concat(0x7e,database(),0x7e),1))#"],
        )
        self.assertEqual(query["password"], ["1"])

    def test_no_get_parameters_skips_network(self) -> None:
        messages: list[str] = []
        result = manual_waf.run_manual_waf(
            target_url="http://127.0.0.1:8099/",
            cookie="",
            headers="",
            timeout_seconds=1,
            flag_re=runner.compile_flag_regex(""),
            log=messages.append,
        )
        self.assertFalse(result.injection_found)
        self.assertEqual(result.request_count, 0)
        self.assertTrue(any("没有 GET 查询参数" in message for message in messages))

    def test_compact_template_detection(self) -> None:
        class FakeSession:
            def __init__(self) -> None:
                self.calls = 0

            def get(self, url: str) -> tuple[int, str, str]:
                self.calls += 1
                if self.calls == 1:
                    return 200, "text/html", "login page"
                return 200, "text/html", "Error! XPATH syntax error: '~geek~'"

        messages: list[str] = []
        probe = manual_waf._Probe(
            target_url="http://127.0.0.1:8099/check.php?username=1&password=1",
            session=FakeSession(),
            log=messages.append,
        )
        found = probe.find_injection()
        self.assertIsNotNone(found)
        point = found[0]
        self.assertEqual(point.parameter_name, "username")
        self.assertEqual(point.database, "geek")
        self.assertEqual(point.template.name, manual_waf.TEMPLATES[0].name)

    def test_extract_string_reassembles_chunks(self) -> None:
        full = "CTF2{" + "a" * 36 + "}"
        extractor = manual_waf._Extractor(
            session=object(),
            probe=object(),
            point=manual_waf.InjectionPoint(
                0,
                "username",
                manual_waf.TEMPLATES[0],
                "geek",
            ),
            log=lambda message: None,
            flag_re=re.compile(r"CTF2\{[^}]+\}"),
        )

        def fake_request(expression: str) -> str:
            if expression.startswith("length("):
                return str(len(full))
            match = re.fullmatch(r"right\(left\(.+,(\d+)\),(\d+)\)", expression)
            if match:
                end = int(match.group(1))
                length = int(match.group(2))
                return full[end - length : end]
            raise AssertionError(expression)

        extractor._request = fake_request  # type: ignore[method-assign]
        self.assertEqual(extractor.extract_string("password", max_length=100), full)

    def test_login_bypass_finds_flag_in_response(self) -> None:
        class FakeSession:
            def get(self, url: str) -> tuple[int, str, str]:
                return 200, "text/html", "Login Success! flag: CTF2{login_bypass}"

        probe = manual_waf._Probe(
            target_url="http://127.0.0.1:8099/check.php?username=1&password=1",
            session=FakeSession(),
            log=lambda message: None,
        )
        probe.baseline_ok = True
        probe.baseline_body = "NO,Wrong username password"
        result = probe.try_login_bypass(runner.compile_flag_regex(""))
        self.assertIsNotNone(result)
        self.assertTrue(result.injection_found)
        self.assertEqual(result.flags, ["CTF2{login_bypass}"])
        self.assertEqual(result.injection_parameters, ["username (GET)"])

    def test_login_bypass_scans_headers_and_cookies(self) -> None:
        class FakeSession:
            last_headers = [("X-Flag", "CTF2{header_flag}")]
            last_cookies = [("session", "CTF2{cookie_flag}")]

            def get(self, url: str) -> tuple[int, str, str]:
                return 200, "text/html", "Login Success!"

        probe = manual_waf._Probe(
            target_url="http://127.0.0.1:8099/check.php?username=1&password=1",
            session=FakeSession(),
            log=lambda message: None,
        )
        probe.baseline_ok = True
        probe.baseline_body = "NO,Wrong username password"
        result = probe.try_login_bypass(runner.compile_flag_regex(""))
        self.assertIsNotNone(result)
        self.assertEqual(
            set(result.flags),
            {"CTF2{header_flag}", "CTF2{cookie_flag}"},
        )

    def test_post_form_login_bypass(self) -> None:
        class FakePostSession:
            def __init__(self) -> None:
                self.calls = 0
                self.last_headers: list[tuple[str, str]] = []
                self.last_cookies: list[tuple[str, str]] = []

            def post(
                self,
                url: str,
                body: str,
                content_type: str = "",
            ) -> tuple[int, str, str]:
                self.calls += 1
                if self.calls == 1:
                    return 200, "text/html", "NO,Wrong username password"
                return 200, "text/html", "Login Success! flag: CTF2{post_form}"

        result = manual_waf._try_post_login_bypass(
            target_url="http://127.0.0.1:8099/check.php",
            post_data="username=1&password=1",
            headers="",
            session=FakePostSession(),  # type: ignore[arg-type]
            log=lambda message: None,
            flag_re=runner.compile_flag_regex(""),
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.flags, ["CTF2{post_form}"])
        self.assertEqual(result.injection_parameters, ["username (POST)"])

    def test_json_login_bypass(self) -> None:
        class FakePostSession:
            def __init__(self) -> None:
                self.calls = 0
                self.last_headers: list[tuple[str, str]] = []
                self.last_cookies: list[tuple[str, str]] = []

            def post(
                self,
                url: str,
                body: str,
                content_type: str = "",
            ) -> tuple[int, str, str]:
                self.calls += 1
                if self.calls == 1:
                    return 200, "application/json", '{"msg":"用户名或密码错误"}'
                return 200, "application/json", '{"msg":"ok","flag":"CTF2{json_login}"}'

        result = manual_waf._try_post_login_bypass(
            target_url="http://127.0.0.1:8099/api/login",
            post_data='{"username":"1","password":"1"}',
            headers="Content-Type: application/json",
            session=FakePostSession(),  # type: ignore[arg-type]
            log=lambda message: None,
            flag_re=runner.compile_flag_regex(""),
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.flags, ["CTF2{json_login}"])
        self.assertEqual(result.injection_parameters, ["username (JSON)"])

    def test_post_baseline_flag_is_returned(self) -> None:
        class FakePostSession:
            last_headers: list[tuple[str, str]] = []
            last_cookies: list[tuple[str, str]] = []

            def post(
                self,
                url: str,
                body: str,
                content_type: str = "",
            ) -> tuple[int, str, str]:
                return 200, "text/html", "Array ( [0] => CTF2{post_baseline} )"

        result = manual_waf._try_post_login_bypass(
            target_url="http://127.0.0.1:8099/",
            post_data="query=*,1",
            headers="",
            session=FakePostSession(),  # type: ignore[arg-type]
            log=lambda message: None,
            flag_re=runner.compile_flag_regex(""),
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.flags, ["CTF2{post_baseline}"])
        self.assertEqual(result.injection_parameters, ["POST 响应"])

    def test_query_splice_after_php_array_output(self) -> None:
        class FakePostSession:
            last_headers: list[tuple[str, str]] = []
            last_cookies: list[tuple[str, str]] = []

            def post(
                self,
                url: str,
                body: str,
                content_type: str = "",
            ) -> tuple[int, str, str]:
                value = urllib.parse.parse_qs(body).get("query", [""])[0]
                if value == "*,1":
                    return 200, "text/html", "Array ( [0] => CTF2{query_splice} [1] => 1 )"
                return 200, "text/html", "Array ( [0] => 1 )"

        result = manual_waf._try_post_login_bypass(
            target_url="http://127.0.0.1:8099/",
            post_data="query=1",
            headers="",
            session=FakePostSession(),  # type: ignore[arg-type]
            log=lambda message: None,
            flag_re=runner.compile_flag_regex(""),
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.flags, ["CTF2{query_splice}"])
        self.assertEqual(
            result.injection_parameters,
            ["query (POST, 查询拼接)"],
        )

    def test_get_baseline_flag_is_recorded(self) -> None:
        class FakeSession:
            last_headers: list[tuple[str, str]] = []
            last_cookies: list[tuple[str, str]] = []

            def get(self, url: str) -> tuple[int, str, str]:
                return 200, "text/html", "Array ( [0] => CTF2{get_baseline} )"

        probe = manual_waf._Probe(
            target_url="http://127.0.0.1:8099/?id=1",
            session=FakeSession(),
            log=lambda message: None,
            flag_re=runner.compile_flag_regex(""),
        )
        self.assertIsNone(probe.find_injection())
        self.assertEqual(probe.baseline_flags, ["CTF2{get_baseline}"])


class BlindWafTests(unittest.TestCase):
    def test_detects_xor_oracle(self) -> None:
        class FakeSession:
            def __init__(self) -> None:
                self.requests = 0

            def get(self, url: str) -> tuple[int, str, str]:
                self.requests += 1
                value = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(url).query
                ).get("id", [""])[0]
                if value in {"1^0", "1^(1>2)", "1^(1=2)"}:
                    return 200, "text/html", "PAGE_ONE"
                if value in {"1^1", "1^(2>1)", "1^(1=1)"}:
                    return 200, "text/html", "PAGE_ZERO"
                return 200, "text/html", "OTHER"

        engine = blind_waf._BlindEngine(
            session=FakeSession(),  # type: ignore[arg-type]
            target_url="http://127.0.0.1:8099/search.php?id=1",
            log=lambda message: None,
            flag_re=runner.compile_flag_regex(""),
        )
        oracle = engine.detect()
        self.assertIsNotNone(oracle)
        self.assertEqual(oracle.name, "id")
        self.assertTrue(oracle.classify("PAGE_ZERO"))
        self.assertFalse(oracle.classify("PAGE_ONE"))

    def test_no_numeric_parameter_skips_network(self) -> None:
        class FakeSession:
            requests = 0

            def get(self, url: str) -> tuple[int, str, str]:
                self.requests += 1
                return 200, "text/html", "body"

        result = blind_waf.run_blind_waf(
            target_url="http://127.0.0.1:8099/search.php?q=abc",
            cookie="",
            headers="",
            timeout_seconds=1,
            flag_re=runner.compile_flag_regex(""),
            log=lambda message: None,
            session=FakeSession(),  # type: ignore[arg-type]
        )
        self.assertFalse(result.injection_found)
        self.assertEqual(result.request_count, 0)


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
                        "auto_waf": False,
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

    def test_auto_waf_fallback_finds_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, sqlmap_path=FAKE_WAF_SQLMAP)
            manager = runner.JobManager(settings)
            try:
                created = manager.create_job(
                    {
                        "target_url": "http://127.0.0.1:8099/",
                        "authorized": True,
                        "mode": "detect",
                    }
                )
                latest = self.wait_for(manager, created["job"]["id"])
                self.assertEqual(latest["job"]["status"], "completed", latest["job"])
                self.assertEqual(latest["job"]["flags"], ["flag{waf_bypass}"])
                self.assertTrue(latest["job"]["options"]["auto_waf"])
                log_text = "\n".join(line["text"] for line in latest["logs"])
                self.assertIn("阶段 2/2", log_text)
                self.assertIn("自动 WAF 回退", log_text)
                self.assertIn("tamper=space2comment,equaltolike,randomcase", log_text)
            finally:
                manager.shutdown()

    def test_manual_preflight_can_complete_job(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp)
            manager = runner.JobManager(settings)
            try:
                manual_result = ManualWafResult(
                    injection_found=True,
                    dbms="MySQL",
                    injection_parameters=["username (GET)"],
                    flags=["flag{manual_preflight}"],
                    database="geek",
                )
                with patch("runner.run_manual_waf", return_value=manual_result) as mocked:
                    created = manager.create_job(
                        {
                            "target_url": "http://127.0.0.1:8099/?id=1",
                            "authorized": True,
                            "mode": "detect",
                            "post_data": "username=1&password=1",
                        }
                    )
                    latest = self.wait_for(manager, created["job"]["id"])
                self.assertTrue(mocked.called)
                self.assertEqual(
                    mocked.call_args.kwargs["post_data"],
                    "username=1&password=1",
                )
                self.assertEqual(latest["job"]["status"], "completed", latest["job"])
                self.assertEqual(latest["job"]["flags"], ["flag{manual_preflight}"])
                self.assertEqual(latest["job"]["summary"]["dbms"], "MySQL")
                self.assertIn("username (GET)", latest["job"]["summary"]["injection_parameters"])
                log_text = "\n".join(line["text"] for line in latest["logs"])
                self.assertIn("手注预检已确认注入，跳过 SQLMap", log_text)
            finally:
                manager.shutdown()

    def test_auto_waf_fallback_reports_no_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, sqlmap_path=FAKE_WAF_SQLMAP)
            manager = runner.JobManager(settings)
            try:
                created = manager.create_job(
                    {
                        "target_url": "http://127.0.0.1:8099/?id=1",
                        "authorized": True,
                        "mode": "detect",
                        "auto_waf": False,
                    }
                )
                latest = self.wait_for(manager, created["job"]["id"])
                self.assertEqual(latest["job"]["status"], "failed", latest["job"])
                self.assertEqual(latest["job"]["error"], "未发现可注入参数")
                self.assertEqual(latest["job"]["flags"], [])
                log_text = "\n".join(line["text"] for line in latest["logs"])
                self.assertNotIn("阶段 2/2", log_text)
            finally:
                manager.shutdown()

    def test_blind_extraction_precedes_auto_waf_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, sqlmap_path=FAKE_WAF_SQLMAP)
            manager = runner.JobManager(settings)
            try:
                blind_result = ManualWafResult(
                    injection_found=True,
                    dbms="MySQL",
                    injection_parameters=["id (GET, XOR盲注)"],
                    flags=["flag{blind_xor}"],
                    database="geek",
                )
                no_manual = ManualWafResult(request_count=1)
                with patch("runner.run_manual_waf", return_value=no_manual), patch(
                    "runner.run_blind_waf", return_value=blind_result
                ) as mocked:
                    created = manager.create_job(
                        {
                            "target_url": "http://127.0.0.1:8099/?id=1",
                            "authorized": True,
                            "mode": "detect",
                        }
                    )
                    latest = self.wait_for(manager, created["job"]["id"])
                self.assertTrue(mocked.called)
                self.assertEqual(latest["job"]["status"], "completed", latest["job"])
                self.assertEqual(latest["job"]["flags"], ["flag{blind_xor}"])
                self.assertEqual(latest["job"]["summary"]["dbms"], "MySQL")
                self.assertIn(
                    "id (GET, XOR盲注)",
                    latest["job"]["summary"]["injection_parameters"],
                )
                log_text = "\n".join(line["text"] for line in latest["logs"])
                self.assertIn("盲注已提取到 flag", log_text)
                self.assertNotIn("阶段 2/2", log_text)
            finally:
                manager.shutdown()

    def test_no_parameters_skips_auto_waf_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = make_settings(tmp, sqlmap_path=FAKE_NO_PARAMS_SQLMAP)
            manager = runner.JobManager(settings)
            try:
                fake_page = {
                    "forms": [
                        {
                            "method": "POST",
                            "action": "http://127.0.0.1:8099/",
                            "fields": [{"name": "query", "type": "text", "value": ""}],
                        }
                    ]
                }
                with patch("runner.discover", return_value=fake_page):
                    created = manager.create_job(
                        {
                            "target_url": "http://127.0.0.1:8099/",
                            "authorized": True,
                            "mode": "detect",
                            "auto_waf": True,
                        }
                    )
                    latest = self.wait_for(manager, created["job"]["id"])
                self.assertEqual(latest["job"]["status"], "failed", latest["job"])
                self.assertIn("未发现可测试参数", latest["job"]["error"])
                log_text = "\n".join(line["text"] for line in latest["logs"])
                self.assertIn("跳过自动 WAF 回退", log_text)
                self.assertIn("query", log_text)
                self.assertNotIn("fallback should not have been started", log_text)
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
                        "auto_waf": False,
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
                        "auto_waf": False,
                    }
                )
                latest = self.wait_for(manager, created["job"]["id"], timeout=8)
                self.assertEqual(latest["job"]["status"], "timeout", latest["job"])
                self.assertIn("运行超过 1 秒", latest["job"]["error"])
            finally:
                manager.shutdown()


if __name__ == "__main__":
    unittest.main()
