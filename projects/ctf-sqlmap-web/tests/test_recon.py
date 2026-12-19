from __future__ import annotations

import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import recon
from runner import compile_flag_regex


PAGE = """<!doctype html>
<html>
<head><title>用户登陆</title></head>
<body>
<!-- source.php -->
<form action="/check.php" method="GET">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="hidden" name="csrf" value="token123">
</form>
<a href="/next?id=1&amp;x=2">next</a>
</body>
</html>"""


class TargetHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/flag"):
            body = "<html>CTF2{body_flag}</html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Flag", "CTF2{header_flag}")
            self.send_header("Set-Cookie", "session=CTF2{cookie_flag}; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ReconTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_discover_forms_fields_links_and_comments(self) -> None:
        result = recon.discover(f"http://127.0.0.1:{self.port}/")
        self.assertEqual(result["title"], "用户登陆")
        self.assertEqual(result["comments"], ["source.php"])
        self.assertEqual(len(result["forms"]), 1)
        form = result["forms"][0]
        self.assertEqual(form["action"], f"http://127.0.0.1:{self.port}/check.php")
        self.assertEqual(form["method"], "GET")
        self.assertEqual(
            [field["name"] for field in form["fields"]],
            ["username", "password", "csrf"],
        )
        self.assertIn("username=1", form["suggested"]["url"])
        self.assertIn("csrf=token123", form["suggested"]["url"])
        self.assertEqual(result["links"][0]["params"], ["id", "x"])

    def test_send_request_scans_body_headers_and_cookies(self) -> None:
        result = recon.send_request(
            method="GET",
            url=f"http://127.0.0.1:{self.port}/flag",
            flag_re=compile_flag_regex(""),
        )
        self.assertEqual(result["status"], 200)
        self.assertEqual(
            set(result["flags"]),
            {"CTF2{body_flag}", "CTF2{header_flag}", "CTF2{cookie_flag}"},
        )


if __name__ == "__main__":
    unittest.main()
