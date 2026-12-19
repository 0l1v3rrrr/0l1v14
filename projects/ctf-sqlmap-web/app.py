from __future__ import annotations

import argparse
import json
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from runner import (
    APP_NAME,
    VERSION,
    JobManager,
    ScopeError,
    Settings,
    ValidationError,
    compile_flag_regex,
    load_settings,
    host_is_allowlisted,
    validate_target_url,
)
from recon import discover, send_request

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
MAX_BODY_BYTES = 64 * 1024

STATIC_ROUTES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/static/favicon.svg": ("favicon.svg", "image/svg+xml"),
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
}


def make_handler(manager: JobManager, settings: Settings):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"SQLMapCTFRunner/{VERSION}"
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A003
            return

        def _headers(self) -> dict[str, str]:
            headers = dict(SECURITY_HEADERS)
            headers["Cache-Control"] = "no-store"
            return headers

        def _respond(
            self,
            status: int,
            body: bytes = b"",
            content_type: str = "application/json; charset=utf-8",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for name, value in self._headers().items():
                self.send_header(name, value)
            if extra_headers:
                for name, value in extra_headers.items():
                    self.send_header(name, value)
            self.end_headers()
            if body and self.command != "HEAD":
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        def _json(self, status: int, payload: object) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._respond(status, body, "application/json; charset=utf-8")

        def _error(self, status: int, message: str, code: str = "error") -> None:
            self._json(status, {"error": {"code": code, "message": message}})

        def _static(self, path: str) -> bool:
            route = STATIC_ROUTES.get(path)
            if route is None:
                return False
            filename, content_type = route
            file_path = STATIC_DIR / filename
            if not file_path.is_file():
                self._error(404, "静态资源不存在", "not_found")
                return True
            try:
                body = file_path.read_bytes()
            except OSError:
                self._error(500, "无法读取静态资源", "static_error")
                return True
            self._respond(200, body, content_type)
            return True

        def _health(self) -> None:
            available = settings.sqlmap_path.is_file()
            self._json(
                200,
                {
                    "app": APP_NAME,
                    "version": VERSION,
                    "sqlmap_available": available,
                    "sqlmap_path": str(settings.sqlmap_path),
                    "allowed_hosts": list(settings.allowed_hosts),
                    "allow_private_networks": settings.allow_private_networks,
                    "allow_loopback": settings.allow_loopback,
                    "allow_public_targets": settings.allow_public_targets,
                    "detect_timeout_seconds": settings.detect_timeout_seconds,
                    "dump_timeout_seconds": settings.dump_timeout_seconds,
                    "max_workers": settings.max_workers,
                    "bind_host": settings.host,
                    "bind_port": settings.port,
                },
            )

        def _same_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True
            origin_parts = urlsplit(origin)
            host = self.headers.get("Host", "")
            return origin_parts.netloc.lower() == host.lower()

        def _allowed_ui_host(self) -> bool:
            raw_host = self.headers.get("Host", "")
            if not raw_host:
                return False
            try:
                host = (urlsplit(f"//{raw_host}").hostname or "").lower().rstrip(".")
            except ValueError:
                return False
            builtin_hosts = {"127.0.0.1", "localhost", "::1"}
            configured = settings.host.lower().rstrip(".")
            if host in builtin_hosts or host == configured:
                return True
            return host_is_allowlisted(host, settings.ui_allowed_hosts)

        def _read_json_body(self) -> object:
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                raise ValueError("Content-Type 必须是 application/json")
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                raise ValueError("缺少 Content-Length")
            try:
                length = int(raw_length)
            except ValueError as exc:
                raise ValueError("Content-Length 无效") from exc
            if length < 0 or length > MAX_BODY_BYTES:
                raise ValueError("请求体过大")
            raw = self.rfile.read(length)
            try:
                return json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError("请求体不是合法 JSON") from exc

        def _discard_body(self) -> None:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                return
            try:
                length = int(raw_length)
            except ValueError:
                return
            if 0 < length <= MAX_BODY_BYTES:
                self.rfile.read(length)

        def _authorized(self, payload: dict) -> bool:
            return payload.get("authorized") is True

        def _target(self, payload: dict, key: str = "target_url") -> str:
            value = payload.get(key)
            if not isinstance(value, str):
                raise ValidationError("目标 URL 必须是字符串")
            return validate_target_url(value.strip(), settings)

        def _optional_text(self, payload: dict, key: str, max_length: int) -> str:
            value = payload.get(key, "")
            if value is None:
                return ""
            if not isinstance(value, str):
                raise ValidationError(f"{key} 必须是字符串")
            if len(value) > max_length:
                raise ValidationError(f"{key} 过长")
            return value

        def do_GET(self) -> None:  # noqa: N802
            if not self._allowed_ui_host():
                self._error(403, "Host 不在允许的界面访问范围内", "host_not_allowed")
                return
            parsed = urlsplit(self.path)
            path = parsed.path
            if self._static(path):
                return
            if path == "/api/health":
                self._health()
                return
            if path == "/api/jobs":
                self._json(200, {"jobs": manager.list_jobs()})
                return
            if path.startswith("/api/jobs/"):
                parts = [part for part in path.split("/") if part]
                if len(parts) == 3:
                    job_id = parts[2]
                    raw_since = parse_qs(parsed.query).get("since", ["0"])[0]
                    try:
                        since = int(raw_since)
                    except ValueError:
                        since = -1
                    if since < 0:
                        self._error(400, "since 必须是非负整数", "invalid_since")
                        return
                    try:
                        self._json(200, manager.get_job(job_id, since=since))
                    except KeyError:
                        self._error(404, "任务不存在", "job_not_found")
                    return
            self._error(404, "接口不存在", "not_found")

        def do_POST(self) -> None:  # noqa: N802
            if not self._allowed_ui_host():
                self._error(403, "Host 不在允许的界面访问范围内", "host_not_allowed")
                return
            parsed = urlsplit(self.path)
            path = parsed.path
            if not self._same_origin():
                self._error(403, "拒绝跨源请求", "cross_origin")
                return
            if path == "/api/jobs":
                try:
                    payload = self._read_json_body()
                except ValueError as exc:
                    self._error(400, str(exc), "invalid_body")
                    return
                try:
                    job = manager.create_job(payload)
                except ScopeError as exc:
                    self._error(403, str(exc), "target_out_of_scope")
                    return
                except ValidationError as exc:
                    self._error(400, str(exc), "invalid_request")
                    return
                except Exception:  # noqa: BLE001 - convert unexpected failures to JSON
                    traceback.print_exc()
                    self._error(500, "创建任务失败，请查看服务端日志", "internal_error")
                    return
                self._json(201, job)
                return
            if path == "/api/recon":
                try:
                    payload = self._read_json_body()
                except ValueError as exc:
                    self._error(400, str(exc), "invalid_body")
                    return
                if not isinstance(payload, dict):
                    self._error(400, "请求体必须是 JSON 对象", "invalid_body")
                    return
                if not self._authorized(payload):
                    self._error(400, "请先确认这是已获授权的测试目标", "not_authorized")
                    return
                try:
                    target_url = self._target(payload)
                    cookie = self._optional_text(payload, "cookie", 8192)
                    headers = self._optional_text(payload, "headers", 8192)
                    result = discover(
                        target_url,
                        cookie=cookie,
                        headers=headers,
                        timeout=float(payload.get("timeout", 10)),
                    )
                except ScopeError as exc:
                    self._error(403, str(exc), "target_out_of_scope")
                    return
                except ValidationError as exc:
                    self._error(400, str(exc), "invalid_request")
                    return
                except Exception as exc:  # noqa: BLE001
                    self._error(502, f"页面侦察失败：{exc}", "recon_failed")
                    return
                self._json(200, result)
                return
            if path == "/api/request":
                try:
                    payload = self._read_json_body()
                except ValueError as exc:
                    self._error(400, str(exc), "invalid_body")
                    return
                if not isinstance(payload, dict):
                    self._error(400, "请求体必须是 JSON 对象", "invalid_body")
                    return
                if not self._authorized(payload):
                    self._error(400, "请先确认这是已获授权的测试目标", "not_authorized")
                    return
                try:
                    target_url = self._target(payload, "url")
                    method = str(payload.get("method", "GET")).upper()
                    if method not in {"GET", "POST"}:
                        raise ValidationError("方法只支持 GET 或 POST")
                    body = self._optional_text(payload, "body", 32768)
                    cookie = self._optional_text(payload, "cookie", 8192)
                    headers = self._optional_text(payload, "headers", 8192)
                    extra_headers = self._optional_text(payload, "extra_headers", 8192)
                    timeout = float(payload.get("timeout", 10))
                    if not 1 <= timeout <= 60:
                        raise ValidationError("timeout 必须在 1 到 60 秒之间")
                    follow_redirects = bool(payload.get("follow_redirects", True))
                    flag_re = compile_flag_regex(
                        self._optional_text(payload, "flag_regex", 300).strip()
                    )
                    result = send_request(
                        method=method,
                        url=target_url,
                        body=body,
                        cookie=cookie,
                        headers=headers,
                        timeout=timeout,
                        follow_redirects=follow_redirects,
                        flag_re=flag_re,
                        extra_headers=extra_headers,
                    )
                except ScopeError as exc:
                    self._error(403, str(exc), "target_out_of_scope")
                    return
                except ValidationError as exc:
                    self._error(400, str(exc), "invalid_request")
                    return
                except Exception as exc:  # noqa: BLE001
                    self._error(502, f"请求发送失败：{exc}", "request_failed")
                    return
                self._json(200, result)
                return
            if path.startswith("/api/jobs/"):
                parts = [part for part in path.split("/") if part]
                if len(parts) == 4 and parts[-1] == "cancel":
                    self._discard_body()
                    try:
                        self._json(200, manager.cancel_job(parts[2]))
                    except KeyError:
                        self._error(404, "任务不存在", "job_not_found")
                    except Exception:  # noqa: BLE001
                        traceback.print_exc()
                        self._error(500, "停止任务失败，请查看服务端日志", "internal_error")
                    return
            self._error(404, "接口不存在", "not_found")

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._error(405, "不支持跨源预检", "method_not_allowed")

    return Handler


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:
        error = sys.exc_info()[1]
        if isinstance(error, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def build_server(settings: Settings, manager: JobManager) -> AppServer:
    return AppServer((settings.host, settings.port), make_handler(manager, settings))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local SQLMap CTF runner")
    parser.add_argument("--host", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, help="bind port (default: 8787)")
    parser.add_argument("--sqlmap", help="path to sqlmap.py")
    parser.add_argument("--runs-dir", help="directory for run logs and sqlmap output")
    args = parser.parse_args(argv)
    settings = load_settings(
        host=args.host,
        port=args.port,
        sqlmap_path=args.sqlmap,
        runs_dir=args.runs_dir,
    )
    manager = JobManager(settings)
    try:
        server = build_server(settings, manager)
    except OSError as exc:
        manager.shutdown()
        print(f"Could not bind {settings.host}:{settings.port}: {exc}", file=sys.stderr)
        return 1

    print("")
    print("  SQLMap CTF Runner")
    print(f"  Local URL : http://{settings.host}:{settings.port}")
    print(f"  SQLMap    : {settings.sqlmap_path} ({'ready' if settings.sqlmap_path.is_file() else 'MISSING'})")
    print("  Scope     : " + (
        "allowlist " + ", ".join(settings.allowed_hosts)
        if settings.allowed_hosts
        else "loopback/private networks only"
    ))
    if settings.ui_allowed_hosts:
        print("  UI hosts  : " + ", ".join(settings.ui_allowed_hosts))
    if settings.host not in {"127.0.0.1", "localhost", "::1"}:
        print("  WARNING   : the server is not bound to loopback. Do not expose it publicly.")
    print("  Stop with : Ctrl+C")
    print("")

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        server.server_close()
        manager.shutdown()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        traceback.print_exc()
        raise
