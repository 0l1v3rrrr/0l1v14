from __future__ import annotations

import ipaddress
import json
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from blind_waf import run_blind_waf
from manual_waf import ManualWafResult, run_manual_waf
from recon import discover

APP_NAME = "sqlmap-ctf-runner"
VERSION = "0.1.0"

DEFAULT_FLAG_REGEX = r"\b([A-Za-z][A-Za-z0-9_]{1,24}\{[^{}\r\n]{1,200}\})"
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
DBMS_RE = re.compile(r"back-end DBMS:\s*(.+)", re.IGNORECASE)
PARAMETER_RE = re.compile(r"Parameter:\s*(.+)\s*$", re.IGNORECASE)

DBMS_CHOICES = (
    "MySQL",
    "SQLite",
    "PostgreSQL",
    "Microsoft SQL Server",
    "Oracle",
)

AUTO_WAF_TAMPER = "space2comment,equaltolike,randomcase"
AUTO_WAF_LEVEL = 4
AUTO_WAF_RISK = 2

_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)
_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("224.0.0.0/4"),
)

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class ValidationError(ValueError):
    """Raised when a user request is not valid or not in scope."""


class ScopeError(ValidationError):
    """Raised when a target is outside the configured scope."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off", ""}


def _parse_allowed_hosts(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(part.strip().lower().rstrip(".") for part in raw.split(",") if part.strip())


def _default_sqlmap_path() -> Path:
    project_dir = Path(__file__).resolve().parent
    candidates = (
        project_dir.parent / "tools" / "sqlmap-master" / "sqlmap.py",
        project_dir / "tools" / "sqlmap-master" / "sqlmap.py",
        project_dir / "sqlmap" / "sqlmap.py",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8787
    sqlmap_path: Path = field(default_factory=_default_sqlmap_path)
    runs_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parent / "runs")
    allowed_hosts: tuple[str, ...] = ()
    ui_allowed_hosts: tuple[str, ...] = ()
    allow_private_networks: bool = True
    allow_loopback: bool = True
    allow_public_targets: bool = False
    max_log_lines: int = 6000
    detect_timeout_seconds: int = 300
    dump_timeout_seconds: int = 900
    max_workers: int = 1


def load_settings(
    *,
    host: str | None = None,
    port: int | None = None,
    sqlmap_path: str | None = None,
    runs_dir: str | None = None,
) -> Settings:
    env_sqlmap = os.environ.get("SQLMAP_PATH")
    path = Path(sqlmap_path or env_sqlmap) if (sqlmap_path or env_sqlmap) else _default_sqlmap_path()
    env_runs = os.environ.get("RUNS_DIR")
    runs = Path(runs_dir or env_runs) if (runs_dir or env_runs) else Path(__file__).resolve().parent / "runs"
    return Settings(
        host=host or os.environ.get("HOST", "127.0.0.1"),
        port=port if port is not None else int(os.environ.get("PORT", "8787")),
        sqlmap_path=path.expanduser(),
        runs_dir=runs.expanduser(),
        allowed_hosts=_parse_allowed_hosts(os.environ.get("ALLOWED_HOSTS")),
        ui_allowed_hosts=_parse_allowed_hosts(os.environ.get("UI_ALLOWED_HOSTS")),
        allow_private_networks=_env_bool("ALLOW_PRIVATE_NETWORKS", True),
        allow_loopback=_env_bool("ALLOW_LOOPBACK", True),
        allow_public_targets=_env_bool("ALLOW_PUBLIC_TARGETS", False),
        detect_timeout_seconds=int(os.environ.get("DETECT_TIMEOUT", "300")),
        dump_timeout_seconds=int(os.environ.get("DUMP_TIMEOUT", "900")),
    )


def host_is_allowlisted(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    for entry in allowed_hosts:
        if entry.startswith("*."):
            base = entry[2:]
            if host == base or host.endswith("." + base):
                return True
        elif entry.startswith("."):
            suffix = entry[1:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif host == entry:
            return True
    return False


def _resolve_host(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return [literal]
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ScopeError(f"无法解析目标主机 {host}: {exc}") from exc
    addresses = {ipaddress.ip_address(info[4][0]) for info in infos}
    return sorted(addresses, key=lambda addr: (addr.version, str(addr)))


def _classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if any(ip in network for network in _BLOCKED_NETWORKS):
        return "blocked"
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return "blocked"
    if any(ip in network for network in _LOOPBACK_NETWORKS):
        return "loopback"
    if any(ip in network for network in _PRIVATE_NETWORKS):
        return "private"
    return "public"


def validate_target_url(url: str, settings: Settings) -> str:
    url = url.strip()
    if not url:
        raise ValidationError("目标 URL 不能为空")
    if len(url) > 4096:
        raise ValidationError("目标 URL 过长")
    if any(ch.isspace() for ch in url) or any(ord(ch) < 32 for ch in url):
        raise ValidationError("目标 URL 不能包含空白或控制字符")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ValidationError(f"目标 URL 格式错误：{exc}") from exc
    if parts.scheme.lower() not in {"http", "https"}:
        raise ScopeError("只允许 http:// 或 https:// 目标")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("目标 URL 不允许携带用户名或密码")
    if not parts.hostname:
        raise ValidationError("目标 URL 缺少主机名")
    if port is not None and not 1 <= port <= 65535:
        raise ValidationError("目标端口超出范围")

    host = parts.hostname.lower().rstrip(".")
    allowlisted = host_is_allowlisted(host, settings.allowed_hosts)
    addresses = _resolve_host(host)
    if not addresses:
        raise ScopeError(f"无法解析目标主机 {host}")

    classes = [_classify_ip(address) for address in addresses]
    if any(kind == "blocked" for kind in classes):
        raise ScopeError("目标解析到链路本地、组播或保留地址，已拒绝")

    if not allowlisted and any(kind == "public" for kind in classes) and not settings.allow_public_targets:
        raise ScopeError(
            f"目标 {host} 解析到公网地址；请把它加入 ALLOWED_HOSTS 白名单后再测试"
        )
    if allowlisted:
        return url

    if any(kind == "loopback" for kind in classes) and not settings.allow_loopback:
        raise ScopeError("当前配置禁止访问本机回环地址")
    if any(kind == "private" for kind in classes) and not settings.allow_private_networks:
        raise ScopeError("当前配置禁止访问私有网络地址")

    return url


@dataclass(frozen=True)
class RunRequest:
    target_url: str
    mode: str
    cookie: str = ""
    post_data: str = ""
    headers: str = ""
    dbms: str = ""
    technique: str = ""
    level: int = 2
    risk: int = 1
    threads: int = 2
    http_timeout: int = 10
    retries: int = 1
    forms: bool = False
    random_agent: bool = True
    row_limit: int = 100
    tamper: str = ""
    auto_waf: bool = True
    flag_regex: str = ""
    authorized: bool = False


def _require_bool(payload: dict[str, Any], key: str, default: bool) -> bool:
    value = payload.get(key, default)
    if not isinstance(value, bool):
        raise ValidationError(f"{key} 必须是布尔值")
    return value


def _require_int(
    payload: dict[str, Any],
    key: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool):
        raise ValidationError(f"{key} 必须是整数")
    if isinstance(value, int):
        number = value
    elif isinstance(value, float) and value.is_integer():
        number = int(value)
    elif isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        number = int(value.strip())
    else:
        raise ValidationError(f"{key} 必须是整数")
    if number < minimum or number > maximum:
        raise ValidationError(f"{key} 必须在 {minimum} 到 {maximum} 之间")
    return number


def _text(payload: dict[str, Any], key: str, *, max_length: int) -> str:
    value = payload.get(key, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{key} 必须是字符串")
    if len(value) > max_length:
        raise ValidationError(f"{key} 过长")
    if "\x00" in value:
        raise ValidationError(f"{key} 不能包含 NUL 字符")
    return value


def _normalize_headers(raw: str) -> str:
    if not raw.strip():
        return ""
    lines: list[str] = []
    for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = line.strip()
        if not line:
            continue
        if ":" not in line:
            raise ValidationError("请求头格式应为每行一个 Name: Value")
        name, value = line.split(":", 1)
        if not re.fullmatch(r"[A-Za-z0-9-]+", name.strip()):
            raise ValidationError(f"请求头名称不合法：{name.strip()}")
        lines.append(f"{name.strip()}: {value.strip()}")
    return "\n".join(lines)


def compile_flag_regex(pattern: str) -> re.Pattern[str]:
    if not pattern:
        return re.compile(DEFAULT_FLAG_REGEX, re.IGNORECASE)
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValidationError(f"Flag 正则无效：{exc}") from exc


def validate_run(payload: Any, settings: Settings) -> RunRequest:
    if not isinstance(payload, dict):
        raise ValidationError("请求体必须是 JSON 对象")
    if not _require_bool(payload, "authorized", False):
        raise ValidationError("请先确认该目标是 CTF/靶场或已获授权的测试目标")

    target_url = validate_target_url(_text(payload, "target_url", max_length=4096), settings)
    mode = payload.get("mode", "detect")
    if mode not in {"detect", "dump"}:
        raise ValidationError("mode 只能是 detect 或 dump")

    cookie = _text(payload, "cookie", max_length=8192).strip()
    if "\r" in cookie or "\n" in cookie:
        raise ValidationError("Cookie 不能包含换行")
    post_data = _text(payload, "post_data", max_length=32768).strip()
    headers = _normalize_headers(_text(payload, "headers", max_length=8192))

    dbms_raw = _text(payload, "dbms", max_length=64).strip()
    if dbms_raw.lower() in {"", "auto"}:
        dbms = ""
    else:
        lookup = {choice.lower(): choice for choice in DBMS_CHOICES}
        if dbms_raw.lower() not in lookup:
            raise ValidationError("不支持的数据库类型")
        dbms = lookup[dbms_raw.lower()]

    technique = _text(payload, "technique", max_length=6).strip().upper()
    if technique and not re.fullmatch(r"[BEUSTQ]{1,6}", technique):
        raise ValidationError("注入技术只允许 B、E、U、S、T、Q 的组合")

    level = _require_int(payload, "level", 2, minimum=1, maximum=5)
    risk = _require_int(payload, "risk", 1, minimum=1, maximum=3)
    threads = _require_int(payload, "threads", 2, minimum=1, maximum=8)
    http_timeout = _require_int(payload, "http_timeout", 10, minimum=1, maximum=60)
    retries = _require_int(payload, "retries", 1, minimum=0, maximum=3)
    row_limit = _require_int(payload, "row_limit", 100, minimum=0, maximum=5000)

    forms = _require_bool(payload, "forms", False)
    random_agent = _require_bool(payload, "random_agent", True)
    tamper_raw = _text(payload, "tamper", max_length=300).strip()
    if tamper_raw.lower() in {"", "auto"}:
        tamper = ""
    else:
        tamper_names = [part.strip().lower() for part in tamper_raw.split(",") if part.strip()]
        if len(tamper_names) > 8:
            raise ValidationError("tamper 脚本最多填写 8 个")
        for name in tamper_names:
            if not re.fullmatch(r"[a-z0-9_]{1,50}", name):
                raise ValidationError(f"tamper 脚本名不合法：{name}")
        tamper_dir = settings.sqlmap_path.parent / "tamper"
        if tamper_dir.is_dir():
            available = {script.stem for script in tamper_dir.glob("*.py")}
            unknown = [name for name in tamper_names if name not in available]
            if unknown:
                raise ValidationError("未知的 tamper 脚本：" + ", ".join(unknown))
        tamper = ",".join(tamper_names)
    auto_waf = _require_bool(payload, "auto_waf", True)
    flag_regex = _text(payload, "flag_regex", max_length=300).strip()
    compile_flag_regex(flag_regex)

    return RunRequest(
        target_url=target_url,
        mode=mode,
        cookie=cookie,
        post_data=post_data,
        headers=headers,
        dbms=dbms,
        technique=technique,
        level=level,
        risk=risk,
        threads=threads,
        http_timeout=http_timeout,
        retries=retries,
        forms=forms,
        random_agent=random_agent,
        row_limit=row_limit,
        tamper=tamper,
        auto_waf=auto_waf,
        flag_regex=flag_regex,
        authorized=True,
    )


def safe_request_options(request: RunRequest) -> dict[str, Any]:
    return {
        "level": request.level,
        "risk": request.risk,
        "threads": request.threads,
        "http_timeout": request.http_timeout,
        "retries": request.retries,
        "forms": request.forms,
        "random_agent": request.random_agent,
        "row_limit": request.row_limit,
        "tamper": request.tamper,
        "auto_waf": request.auto_waf,
        "dbms": request.dbms,
        "technique": request.technique,
        "flag_regex": request.flag_regex,
        "has_cookie": bool(request.cookie),
        "has_post_data": bool(request.post_data),
        "has_headers": bool(request.headers),
    }


def build_command(
    request: RunRequest,
    sqlmap_path: Path,
    output_dir: Path,
) -> list[str]:
    command = [
        sys.executable,
        str(sqlmap_path),
        "-u",
        request.target_url,
        "--batch",
        "--disable-coloring",
        "--output-dir",
        str(output_dir),
        "--level",
        str(request.level),
        "--risk",
        str(request.risk),
        "--threads",
        str(request.threads),
        "--timeout",
        str(request.http_timeout),
        "--retries",
        str(request.retries),
    ]
    if request.random_agent:
        command.append("--random-agent")
    if request.forms and not request.post_data:
        command.append("--forms")
    if request.post_data:
        command.extend(["--data", request.post_data])
    if request.cookie:
        command.extend(["--cookie", request.cookie])
    if request.headers:
        command.extend(["--headers", request.headers])
    if request.dbms:
        command.extend(["--dbms", request.dbms])
    if request.technique:
        command.extend(["--technique", request.technique])
    if request.tamper:
        command.extend(["--tamper", request.tamper])
    if request.mode == "detect":
        command.append("--dbs")
    else:
        command.extend(["--dump-all", "--exclude-sysdbs"])
        if request.row_limit > 0:
            command.extend(["--stop", str(request.row_limit)])
    return command


def build_attempt_plan(request: RunRequest) -> list[tuple[str, RunRequest, str]]:
    """Return the SQLMap attempts for a job.

    URL/POST inputs and page forms are tested as separate attempts because
    sqlmap's ``--forms`` mode does not reliably test existing URL parameters.
    When automatic WAF fallback is enabled, a failed baseline scan is followed
    by a higher-effort scan with common WAF bypass tamper scripts. Each attempt
    gets its own output directory so sqlmap does not reuse the previous cache.
    """
    attempts: list[tuple[str, RunRequest, str]] = []
    has_explicit = bool(request.post_data) or bool(urlsplit(request.target_url).query)
    allow_forms = request.forms and not request.post_data
    if allow_forms:
        attempts.append(("页面表单扫描", replace(request, forms=True), "forms"))
    if has_explicit or not allow_forms:
        attempts.append(("基础扫描", replace(request, forms=False), "base"))
    if not attempts:
        attempts.append(("基础扫描", replace(request, forms=False), "base"))
    if request.auto_waf:
        fallback_source = (
            replace(request, forms=False)
            if has_explicit or not allow_forms
            else replace(request, forms=True)
        )
        fallback = replace(
            fallback_source,
            tamper=AUTO_WAF_TAMPER,
            level=max(request.level, AUTO_WAF_LEVEL),
            risk=max(request.risk, AUTO_WAF_RISK),
        )
        attempts.append(("自动 WAF 回退", fallback, "waf"))
    return attempts


def extract_flags(text: str, flag_re: re.Pattern[str]) -> list[str]:
    found: list[str] = []
    for match in flag_re.finditer(text):
        value = match.group(1) if match.lastindex == 1 else match.group(0)
        if value and value not in found:
            found.append(value)
    return found


def _terminate_process(process: subprocess.Popen[Any]) -> None:
    if process.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                creationflags=_CREATE_NO_WINDOW,
                check=False,
            )
        else:
            process.terminate()
    except Exception:
        pass
    try:
        process.wait(timeout=5)
    except Exception:
        try:
            process.kill()
        except Exception:
            pass


@dataclass
class Job:
    id: str
    target_url: str
    mode: str
    status: str = "queued"
    created_at: str = field(default_factory=_now)
    started_at: str | None = None
    finished_at: str | None = None
    exit_code: int | None = None
    error: str | None = None
    flags: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=lambda: {"dbms": None, "injection_parameters": []})
    options: dict[str, Any] = field(default_factory=dict)
    request: RunRequest | None = field(default=None, repr=False)
    flag_re: re.Pattern[str] | None = field(default=None, repr=False)
    logs: deque[tuple[int, str]] = field(default_factory=deque)
    next_seq: int = 0
    process: subprocess.Popen[Any] | None = field(default=None, repr=False)
    cancel_requested: bool = False
    timed_out: bool = False
    output_dir: Path | None = None
    log_path: Path | None = None
    log_stream: Any = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "target_url": self.target_url,
            "mode": self.mode,
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "exit_code": self.exit_code,
            "error": self.error,
            "flags": list(self.flags),
            "summary": {
                "dbms": self.summary.get("dbms"),
                "injection_parameters": list(self.summary.get("injection_parameters", [])),
            },
            "options": dict(self.options),
        }


class JobManager:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.settings.runs_dir.mkdir(parents=True, exist_ok=True)
        self._jobs: dict[str, Job] = {}
        self._lock = threading.RLock()
        self._queue: queue.Queue[Job | None] = queue.Queue()
        self._stop_event = threading.Event()
        self._load_jobs()
        self._workers = [
            threading.Thread(target=self._worker_loop, name=f"sqlmap-worker-{index + 1}", daemon=True)
            for index in range(max(1, settings.max_workers))
        ]
        for worker in self._workers:
            worker.start()

    def _new_id(self) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        return f"{stamp}-{uuid.uuid4().hex[:6]}"

    def _load_jobs(self) -> None:
        for job_file in sorted(self.settings.runs_dir.glob("*/job.json")):
            try:
                data = json.loads(job_file.read_text(encoding="utf-8"))
                target_url = data["target_url"]
                mode = data["mode"]
                job_id = data["id"]
            except (OSError, ValueError, KeyError, TypeError):
                continue
            status = data.get("status", "failed")
            if status in {"queued", "running"}:
                status = "interrupted"
            job = Job(
                id=job_id,
                target_url=target_url,
                mode=mode,
                status=status,
                created_at=data.get("created_at", _now()),
                started_at=data.get("started_at"),
                finished_at=data.get("finished_at") if status != "interrupted" else data.get("finished_at") or _now(),
                exit_code=data.get("exit_code"),
                error=data.get("error") if status != "interrupted" else "服务重启，任务已中断",
                flags=list(data.get("flags") or []),
                summary=data.get("summary") or {"dbms": None, "injection_parameters": []},
                options=data.get("options") or {},
                output_dir=job_file.parent / "sqlmap",
                log_path=job_file.parent / "run.log",
            )
            if job.log_path and job.log_path.is_file():
                try:
                    lines = job.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    lines = []
                for line in lines[-self.settings.max_log_lines :]:
                    job.next_seq += 1
                    job.logs.append((job.next_seq, line))
            self._jobs[job.id] = job

    def _persist(self, job: Job) -> None:
        directory = self.settings.runs_dir / job.id
        directory.mkdir(parents=True, exist_ok=True)
        temp_file = directory / "job.json.tmp"
        temp_file.write_text(
            json.dumps(job.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(temp_file, directory / "job.json")

    def create_job(self, payload: Any) -> dict[str, Any]:
        request = validate_run(payload, self.settings)
        job_id = self._new_id()
        directory = self.settings.runs_dir / job_id
        directory.mkdir(parents=True, exist_ok=True)
        job = Job(
            id=job_id,
            target_url=request.target_url,
            mode=request.mode,
            options=safe_request_options(request),
            request=request,
            flag_re=compile_flag_regex(request.flag_regex),
            logs=deque(maxlen=max(1, self.settings.max_log_lines)),
            output_dir=directory / "sqlmap",
            log_path=directory / "run.log",
        )
        with self._lock:
            self._jobs[job.id] = job
            self._persist(job)
        self._queue.put(job)
        return self.get_job(job.id)

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            jobs = sorted(self._jobs.values(), key=lambda item: item.created_at, reverse=True)
            return [job.to_dict() for job in jobs[:limit]]

    def get_job(self, job_id: str, since: int = 0) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise KeyError(job_id)
            logs = [
                {"seq": seq, "text": text}
                for seq, text in job.logs
                if seq > since
            ]
            return {
                "job": job.to_dict(),
                "logs": logs,
                "next_seq": job.next_seq,
            }

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        process: subprocess.Popen[Any] | None = None
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise KeyError(job_id)
            if job.status == "queued":
                job.cancel_requested = True
                job.status = "cancelled"
                job.finished_at = _now()
                job.error = "任务在排队时被取消"
                self._persist(job)
            elif job.status == "running":
                job.cancel_requested = True
                process = job.process
        if process is not None:
            _terminate_process(process)
        return self.get_job(job_id)

    def _add_log(self, job: Job, text: str) -> None:
        text = ANSI_RE.sub("", text).strip()
        if not text:
            return
        with self._lock:
            job.next_seq += 1
            job.logs.append((job.next_seq, text))
            if job.log_stream is not None:
                try:
                    job.log_stream.write(text + "\n")
                    job.log_stream.flush()
                except OSError:
                    pass
            dbms_match = DBMS_RE.search(text)
            if dbms_match:
                job.summary["dbms"] = dbms_match.group(1).strip()
            param_match = PARAMETER_RE.search(text)
            if param_match:
                parameter = param_match.group(1).strip()
                parameters = job.summary.setdefault("injection_parameters", [])
                if parameter and parameter not in parameters:
                    parameters.append(parameter)
            if job.flag_re is not None:
                for flag in extract_flags(text, job.flag_re):
                    if flag not in job.flags:
                        job.flags.append(flag)

    def _handle_timeout(self, job: Job) -> None:
        process: subprocess.Popen[Any] | None = None
        with self._lock:
            if job.status != "running":
                return
            process = job.process
            if process is None or process.poll() is not None:
                return
            job.timed_out = True
        self._add_log(job, "[runner] 任务达到时间上限，正在终止 sqlmap。")
        if process is not None:
            _terminate_process(process)

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                job = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            if job is None:
                return
            try:
                self._run_job(job)
            finally:
                self._queue.task_done()

    @staticmethod
    def _injection_confirmed(job: Job) -> bool:
        return (
            bool(job.flags)
            or bool(job.summary.get("dbms"))
            or bool(job.summary.get("injection_parameters"))
        )

    def _apply_manual_result(self, job: Job, result: ManualWafResult) -> None:
        with self._lock:
            if result.dbms:
                job.summary["dbms"] = result.dbms
            parameters = job.summary.setdefault("injection_parameters", [])
            for item in result.injection_parameters:
                if item not in parameters:
                    parameters.append(item)
            for flag in result.flags:
                if flag not in job.flags:
                    job.flags.append(flag)

    def _no_parameters_found(self, job: Job, since_seq: int = 0) -> bool:
        with self._lock:
            texts = [
                text
                for seq, text in job.logs
                if seq > since_seq
            ]
        return any(
            marker in text.lower()
            for marker in (
                "no parameter(s) found for testing in the provided data",
                "there were no forms found at the given target url",
            )
            for text in texts
        )

    def _log_form_hint(self, job: Job, request: RunRequest) -> None:
        try:
            page = discover(
                request.target_url,
                cookie=request.cookie,
                headers=request.headers,
                timeout=min(request.http_timeout, 10),
            )
        except Exception as exc:  # noqa: BLE001 - a hint must never fail the job
            self._add_log(job, f"[runner] 自动页面侦察失败：{exc}")
            return
        forms = page.get("forms") or []
        if not forms:
            self._add_log(
                job,
                "[runner] 自动页面侦察未发现 HTML 表单；请检查 URL 是否缺少参数，"
                "或确认是否为 JSON/API 接口。",
            )
            return
        summaries = []
        for form in forms[:3]:
            fields = ", ".join(
                item.get("name", "") for item in form.get("fields", [])
            )
            summaries.append(f"{form.get('method')} {form.get('action')} [{fields}]")
        self._add_log(
            job,
            "[runner] 自动页面侦察发现表单："
            + "；".join(summaries)
            + "。可到页面底部“侦察/实验台”一键填入，或手动填 POST 数据/参数。",
        )

    def _execute_attempt(
        self,
        job: Job,
        request: RunRequest,
        attempt_dir: Path,
        timeout: int,
    ) -> int:
        command = build_command(request, self.settings.sqlmap_path, attempt_dir)
        environment = os.environ.copy()
        environment.update(
            {
                "PYTHONUNBUFFERED": "1",
                "PYTHONIOENCODING": "utf-8",
                "PYTHONUTF8": "1",
            }
        )
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=environment,
            creationflags=_CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        timer = None
        try:
            cancel_now = False
            with self._lock:
                job.process = process
                cancel_now = job.cancel_requested or self._stop_event.is_set()
            if cancel_now:
                _terminate_process(process)
            timer = threading.Timer(timeout, self._handle_timeout, args=(job,))
            timer.daemon = True
            timer.start()

            if process.stdout is not None:
                for raw_line in process.stdout:
                    for line in raw_line.replace("\r", "\n").split("\n"):
                        if line.strip():
                            self._add_log(job, line)
            return process.wait()
        finally:
            if timer is not None and timer.is_alive():
                timer.cancel()
            if process.stdout is not None:
                try:
                    process.stdout.close()
                except OSError:
                    pass
            if process.poll() is None:
                _terminate_process(process)
            with self._lock:
                if job.process is process:
                    job.process = None

    def _run_job(self, job: Job) -> None:
        request = job.request
        if request is None:
            with self._lock:
                job.status = "failed"
                job.error = "任务缺少运行参数"
                job.finished_at = _now()
                self._persist(job)
            return
        with self._lock:
            if job.status == "cancelled" or job.cancel_requested:
                return
            job.status = "running"
            job.started_at = _now()
            job.error = None
            job.finished_at = None
            job.timed_out = False
            self._persist(job)

        log_stream = None
        try:
            if not self.settings.sqlmap_path.is_file():
                raise FileNotFoundError(
                    f"找不到 SQLMap：{self.settings.sqlmap_path}。请设置 SQLMAP_PATH。"
                )
            if job.output_dir is None or job.log_path is None:
                raise RuntimeError("任务目录尚未初始化")
            job.output_dir.mkdir(parents=True, exist_ok=True)
            log_stream = job.log_path.open("w", encoding="utf-8", buffering=1)
            with self._lock:
                job.log_stream = log_stream
            timeout = (
                self.settings.dump_timeout_seconds
                if request.mode == "dump"
                else self.settings.detect_timeout_seconds
            )
            attempts = build_attempt_plan(request)
            self._add_log(job, f"[runner] 目标：{request.target_url}")
            self._add_log(
                job,
                f"[runner] 模式：{request.mode} | level={request.level} | risk={request.risk} | "
                f"threads={request.threads} | timeout={timeout}s | tamper={request.tamper or '无'}",
            )
            if request.auto_waf:
                self._add_log(
                    job,
                    "[runner] 自动 WAF 处理已开启：先尝试手注预检（报错注入和登录绕过），"
                    "未命中再做 SQLMap 基础扫描、XOR/布尔盲注提取和自动 WAF 回退。",
                )
                if len(attempts) > 1:
                    self._add_log(
                        job,
                        f"[runner] SQLMap 基础扫描未命中时，将先尝试 XOR/布尔盲注自动提取，"
                        f"再使用 "
                        f"{AUTO_WAF_TAMPER}（level={max(request.level, AUTO_WAF_LEVEL)}, "
                        f"risk={max(request.risk, AUTO_WAF_RISK)}）回退。",
                    )

            manual_found = False
            if request.auto_waf:
                try:
                    manual_result = run_manual_waf(
                        target_url=request.target_url,
                        cookie=request.cookie,
                        headers=request.headers,
                        post_data=request.post_data,
                        timeout_seconds=request.http_timeout,
                        flag_re=job.flag_re or compile_flag_regex(request.flag_regex),
                        log=lambda message: self._add_log(job, message),
                        cancel_check=lambda: job.cancel_requested or self._stop_event.is_set(),
                    )
                except Exception as exc:  # noqa: BLE001 - fall back to SQLMap
                    manual_result = None
                    self._add_log(job, f"[runner] 手注预检异常：{exc}")
                if manual_result is not None and manual_result.injection_found:
                    manual_found = True
                    self._apply_manual_result(job, manual_result)
                    self._add_log(job, "[runner] 手注预检已确认注入，跳过 SQLMap。")
                    if manual_result.aborted:
                        self._add_log(
                            job,
                            "[runner] 手注预检达到限制，已保留已提取到的结果。",
                        )
                elif job.cancel_requested or self._stop_event.is_set():
                    self._add_log(job, "[runner] 任务在手注预检阶段被取消。")
                else:
                    self._add_log(job, "[runner] 手注预检未命中，继续 SQLMap。")

            outcome = "failed"
            exit_code: int | None = None
            if job.cancel_requested or self._stop_event.is_set():
                outcome = "cancelled"
            elif manual_found:
                outcome = "manual"
            else:
                has_explicit_inputs = bool(request.post_data) or bool(
                    urlsplit(request.target_url).query
                )
                if request.forms and request.post_data:
                    self._add_log(
                        job,
                        "[runner] 已填写 POST 数据，将忽略“解析页面表单”，"
                        "优先使用 POST 数据。",
                    )
                elif request.forms and urlsplit(request.target_url).query:
                    self._add_log(
                        job,
                        "[runner] 目标 URL 已有参数且勾选了“解析页面表单”，"
                        "将先测试页面表单，再测试 URL 参数。",
                    )
                blind_tried = False
                for index, (stage_name, stage_request, stage_key) in enumerate(attempts, 1):
                    if job.cancel_requested or self._stop_event.is_set():
                        outcome = "cancelled"
                        break
                    if stage_key == "waf" and not blind_tried:
                        blind_tried = True
                        self._add_log(
                            job,
                            "[runner] 基础尝试未确认注入，开始 XOR/布尔盲注自动提取。",
                        )
                        try:
                            blind_result = run_blind_waf(
                                target_url=request.target_url,
                                cookie=request.cookie,
                                headers=request.headers,
                                timeout_seconds=request.http_timeout,
                                flag_re=job.flag_re or compile_flag_regex(request.flag_regex),
                                log=lambda message: self._add_log(job, message),
                                cancel_check=lambda: job.cancel_requested or self._stop_event.is_set(),
                            )
                        except Exception as exc:  # noqa: BLE001
                            blind_result = None
                            self._add_log(job, f"[runner] 盲注自动提取异常：{exc}")
                        if blind_result is not None and blind_result.flags:
                            self._apply_manual_result(job, blind_result)
                            self._add_log(
                                job,
                                "[runner] 盲注已提取到 flag，跳过自动 WAF 回退。",
                            )
                            outcome = "blind"
                            break
                        if blind_result is not None and blind_result.aborted:
                            self._add_log(
                                job,
                                f"[runner] 盲注自动提取中止：{blind_result.error}",
                            )
                        elif blind_result is not None and blind_result.injection_found:
                            self._add_log(
                                job,
                                "[runner] 检测到盲注，但未提取到 flag，继续自动 WAF 回退。",
                            )
                        else:
                            self._add_log(
                                job,
                                "[runner] 未发现可用的 XOR/布尔盲注 oracle，继续自动 WAF 回退。",
                            )
                    stage_dir = job.output_dir if index == 1 else job.output_dir / stage_key
                    stage_dir.mkdir(parents=True, exist_ok=True)
                    if len(attempts) > 1:
                        self._add_log(job, f"[runner] 阶段 {index}/{len(attempts)}：{stage_name}")
                        self._add_log(
                            job,
                            f"[runner] tamper={stage_request.tamper or '无'} | "
                            f"level={stage_request.level} | risk={stage_request.risk} | "
                            f"timeout={timeout}s",
                        )
                    with self._lock:
                        job.timed_out = False
                        stage_log_start = job.next_seq
                    exit_code = self._execute_attempt(job, stage_request, stage_dir, timeout)
                    with self._lock:
                        job.exit_code = exit_code
                    no_inputs = self._no_parameters_found(job, since_seq=stage_log_start)

                    if job.cancel_requested or self._stop_event.is_set():
                        outcome = "cancelled"
                        break
                    if job.timed_out:
                        outcome = "timeout"
                        break
                    if exit_code != 0:
                        if stage_key == "forms" and no_inputs:
                            if has_explicit_inputs:
                                self._add_log(
                                    job,
                                    "[runner] 页面没有可解析的表单，继续测试现有参数。",
                                )
                                continue
                            outcome = "no_parameters"
                            break
                        outcome = "no_parameters" if no_inputs else "failed"
                        break
                    if self._injection_confirmed(job):
                        outcome = "completed"
                        break
                    if index < len(attempts) and no_inputs:
                        self._add_log(
                            job,
                            "[runner] 未发现可测试参数，跳过自动 WAF 回退"
                            "（避免继续测试耗时的 Header/盲注项）。",
                        )
                        outcome = "no_parameters"
                        break
                    if index == len(attempts):
                        outcome = "no_injection"
                        break
                    self._add_log(job, f"[runner] 阶段 {index} 未确认注入，继续后续回退。")

            if outcome == "no_parameters":
                self._log_form_hint(job, request)

            messages: list[str] = []
            with self._lock:
                job.finished_at = _now()
                if outcome == "cancelled":
                    job.status = "cancelled"
                    job.error = "任务已取消"
                    messages.append("[runner] 任务已取消。")
                elif outcome == "timeout":
                    job.status = "timeout"
                    job.error = f"运行超过 {timeout} 秒，已终止"
                    messages.append(f"[runner] 运行超过 {timeout} 秒，已终止。")
                elif outcome == "failed":
                    job.status = "failed"
                    job.error = f"sqlmap 退出码 {exit_code}"
                    messages.append(f"[runner] sqlmap 退出码 {exit_code}。")
                elif outcome == "no_injection":
                    job.status = "failed"
                    if request.auto_waf and len(attempts) > 1:
                        job.error = "未发现可注入参数（已尝试手注预检、盲注提取和自动 WAF 回退）"
                    elif request.auto_waf:
                        job.error = "未发现可注入参数（已尝试手注预检）"
                    else:
                        job.error = "未发现可注入参数"
                    messages.append(f"[runner] {job.error}。")
                elif outcome == "no_parameters":
                    job.status = "failed"
                    job.error = (
                        "未发现可测试参数：目标 URL 没有查询参数；"
                        "请用页面侦察把表单填入主表单，或勾选“解析页面表单”"
                    )
                    messages.append(f"[runner] {job.error}。")
                elif outcome == "manual":
                    job.status = "completed"
                    messages.append("[runner] 手注模式完成。")
                elif outcome == "blind":
                    job.status = "completed"
                    messages.append("[runner] 盲注模式完成。")
                else:
                    job.status = "completed"
                    messages.append("[runner] sqlmap 执行完成，退出码 0。")
                if job.flags:
                    messages.append(f"[runner] 找到 {len(job.flags)} 个 flag 候选。")
            for message in messages:
                self._add_log(job, message)
            self._persist(job)
        except Exception as exc:  # noqa: BLE001 - the worker must never die on a job
            with self._lock:
                job.status = "failed"
                job.error = str(exc)
                job.finished_at = _now()
                self._add_log(job, f"[runner] 启动失败：{exc}")
                self._persist(job)
        finally:
            with self._lock:
                job.process = None
                job.log_stream = None
                job.request = None
                job.flag_re = None
                if log_stream is not None:
                    try:
                        log_stream.close()
                    except OSError:
                        pass

    def shutdown(self) -> None:
        self._stop_event.set()
        process = None
        with self._lock:
            for job in self._jobs.values():
                if job.status == "running" and job.process is not None:
                    process = job.process
                    break
        if process is not None:
            _terminate_process(process)
        self._queue.put(None)
        for worker in self._workers:
            worker.join(timeout=2)
