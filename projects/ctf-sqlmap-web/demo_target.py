#!/usr/bin/env python3
"""A local, intentionally vulnerable SQLite target for trying the runner.

This server is for the bundled demo only. It binds to loopback, and it must
never be exposed to a network or used outside an isolated lab.
"""

from __future__ import annotations

import argparse
import html
import sqlite3
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def init_database() -> Path:
    directory = Path(tempfile.mkdtemp(prefix="sqlmap-ctf-demo-"))
    database = directory / "demo.sqlite"
    connection = sqlite3.connect(database)
    connection.executescript(
        """
        CREATE TABLE posts (
            id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            body TEXT NOT NULL
        );
        CREATE TABLE secrets (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            value TEXT NOT NULL
        );
        """
    )
    connection.executemany(
        "INSERT INTO posts (id, title, body) VALUES (?, ?, ?)",
        [
            (1, "Welcome to the lab", "This page is intentionally vulnerable."),
            (2, "Second post", "Try the id parameter."),
            (3, "Third post", "Only use this target on your own machine."),
        ],
    )
    connection.executemany(
        "INSERT INTO secrets (id, name, value) VALUES (?, ?, ?)",
        [
            (1, "flag", "flag{demo_sqlmap_ctf}"),
            (2, "note", "This row is here for sqlmap to dump."),
        ],
    )
    connection.commit()
    connection.close()
    return database


def make_handler(database: Path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SQLMapCTFDemo/1.0"

        def log_message(self, format: str, *args) -> None:  # noqa: A003
            return

        def _send_html(self, status: int, title: str, content: str) -> None:
            body = f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{html.escape(title)}</title></head>
<body>
  <h1>{html.escape(title)}</h1>
  {content}
</body>
</html>""".encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            if parsed.path not in {"", "/"}:
                self._send_html(404, "Not found", "<p>Only /?id=... exists here.</p>")
                return
            query = parse_qs(parsed.query)
            raw_id = query.get("id", ["1"])[0]
            connection = sqlite3.connect(database)
            try:
                sql = f"SELECT id, title, body FROM posts WHERE id = {raw_id}"
                rows = connection.execute(sql).fetchall()
            except sqlite3.Error as exc:
                self._send_html(
                    500,
                    "SQL error",
                    f"<p>{html.escape(str(exc))}</p>",
                )
                return
            finally:
                connection.close()

            if not rows:
                self._send_html(200, "No post", "<p>No rows returned.</p>")
                return
            parts = [
                f"<article><h2>{html.escape(str(row[1]))}</h2>"
                f"<p>{html.escape(str(row[2]))}</p></article>"
                for row in rows
            ]
            self._send_html(200, f"Post {html.escape(raw_id)}", "".join(parts))

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="Local intentionally vulnerable SQLite demo target")
    parser.add_argument("--port", type=int, default=8099)
    args = parser.parse_args()
    database = init_database()
    handler = make_handler(database)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print("")
    print("  DEMO TARGET - intentionally vulnerable, loopback only")
    print(f"  URL    : http://127.0.0.1:{args.port}/?id=1")
    print(f"  DB file: {database}")
    print("  Stop with Ctrl+C")
    print("")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nStopping demo target...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

