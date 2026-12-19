from __future__ import annotations

import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from app import build_server
from runner import JobManager, Settings


ROOT = Path(__file__).resolve().parent.parent
FAKE_SQLMAP = ROOT / "tests" / "fake_sqlmap.py"


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        settings = Settings(
            port=0,
            sqlmap_path=FAKE_SQLMAP,
            runs_dir=Path(self.tempdir.name) / "runs",
            allowed_hosts=(),
        )
        self.settings = settings
        self.manager = JobManager(settings)
        self.server = build_server(settings, self.manager)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.manager.shutdown()
        self.tempdir.cleanup()

    def request(
        self,
        method: str,
        path: str,
        payload: object | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        body = None
        request_headers = dict(headers or {})
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
        finally:
            connection.close()

    def test_health_and_static_assets(self) -> None:
        status, headers, body = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        health = json.loads(body)
        self.assertTrue(health["sqlmap_available"])
        self.assertEqual(health["allowed_hosts"], [])
        self.assertIn("content-security-policy", headers)

        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        self.assertIn("SQLMap", body.decode("utf-8"))

        status, _, body = self.request("GET", "/static/app.js")
        self.assertEqual(status, 200)
        self.assertIn("submitJob", body.decode("utf-8"))

    def test_authorization_is_enforced_by_the_api(self) -> None:
        status, _, body = self.request(
            "POST",
            "/api/jobs",
            {"target_url": "http://127.0.0.1/?id=1", "authorized": False},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"]["code"], "invalid_request")

    def test_cross_origin_post_is_rejected(self) -> None:
        status, _, body = self.request(
            "POST",
            "/api/jobs",
            {"target_url": "http://127.0.0.1/?id=1", "authorized": True},
            headers={"Origin": "http://evil.example", "Host": f"127.0.0.1:{self.port}"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"]["code"], "cross_origin")

    def test_dns_rebinding_host_header_is_rejected(self) -> None:
        status, _, body = self.request(
            "GET",
            "/api/health",
            headers={"Host": "evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"]["code"], "host_not_allowed")

    def test_malformed_json_is_rejected(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(
                "POST",
                "/api/jobs",
                body=b"{not json",
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            response.read()
            self.assertEqual(response.status, 400)
        finally:
            connection.close()

    def test_job_api_flow(self) -> None:
        status, _, body = self.request(
            "POST",
            "/api/jobs",
            {
                "target_url": "http://127.0.0.1:8099/?id=1",
                "authorized": True,
                "mode": "detect",
                "auto_waf": False,
            },
        )
        self.assertEqual(status, 201)
        created = json.loads(body)
        job_id = created["job"]["id"]
        deadline = time.time() + 8
        job = created["job"]
        while time.time() < deadline:
            status, _, body = self.request("GET", f"/api/jobs/{job_id}?since=0")
            self.assertEqual(status, 200)
            payload = json.loads(body)
            job = payload["job"]
            if job["status"] in {"completed", "failed", "timeout", "cancelled", "interrupted"}:
                break
            time.sleep(0.05)
        self.assertEqual(job["status"], "completed", job)
        self.assertEqual(job["flags"], ["flag{fake_demo_flag}"])

        status, _, body = self.request("GET", "/api/jobs")
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["jobs"]), 1)

    def test_recon_endpoint_requires_authorization(self) -> None:
        status, _, body = self.request(
            "POST",
            "/api/recon",
            {"target_url": "http://127.0.0.1/?id=1", "authorized": False},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"]["code"], "not_authorized")

    def test_recon_endpoint(self) -> None:
        with patch(
            "app.discover",
            return_value={
                "url": "http://127.0.0.1/",
                "status": 200,
                "title": "demo",
                "forms": [],
                "links": [],
                "comments": [],
            },
        ) as mocked:
            status, _, body = self.request(
                "POST",
                "/api/recon",
                {
                    "target_url": "http://127.0.0.1/?id=1",
                    "authorized": True,
                    "cookie": "session=abc",
                },
            )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["title"], "demo")
        self.assertTrue(mocked.called)

    def test_request_lab_endpoint_scans_flags(self) -> None:
        with patch(
            "app.send_request",
            return_value={
                "status": 200,
                "headers": [["X-Test", "yes"]],
                "body": "CTF2{demo}",
                "body_preview": "CTF2{demo}",
                "body_bytes": 11,
                "elapsed_ms": 5,
                "final_url": "http://127.0.0.1/",
                "cookies": [],
                "flags": ["CTF2{demo}"],
                "error": "",
            },
        ) as mocked:
            status, _, body = self.request(
                "POST",
                "/api/request",
                {
                    "method": "GET",
                    "url": "http://127.0.0.1/?id=1",
                    "authorized": True,
                    "flag_regex": "",
                },
            )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["flags"], ["CTF2{demo}"])
        self.assertTrue(mocked.called)


if __name__ == "__main__":
    unittest.main()
