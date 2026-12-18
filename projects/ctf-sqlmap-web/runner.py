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
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from config import load_local_config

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


def _env_bool(name: str, default: bool, config: dict[str, str]) -> bool:
    value = config.get(name)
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
    config = load_local_config()
    env_sqlmap = config.get("SQLMAP_PATH")
    path = Path(sqlmap_path or env_sqlmap) if (sqlmap_path or env_sqlmap) else _default_sqlmap_path()
    env_runs = config.get("RUNS_DIR")
    runs = Path(runs_dir or env_runs) if (runs_dir or env_runs) else Path(__file__).resolve().parent / "runs"
    return Settings(
        host=host or config.get("HOST", "127.0.0.1"),
        port=port if port is not None else int(config.get("PORT", "8787")),
        sqlmap_path=path.expanduser(),
        runs_dir=runs.expanduser(),
        allowed_hosts=_parse_allowed_hosts(config.get("ALLOWED_HOSTS")),
        ui_allowed_hosts=_parse_allowed_hosts(config.get("UI_ALLOWED_HOSTS")),
        allow_private_networks=_env_bool("ALLOW_PRIVATE_NETWORKS", True, config),
        allow_loopback=_env_bool("ALLOW_LOOPBACK", True, config),
        allow_public_targets=config.get("ALLOW_PUBLIC_TARGETS", "").strip().lower()
        in {"1", "true", "yes", "on"},
        detect_timeout_seconds=int(config.get("DETECT_TIMEOUT", "300")),
        dump_timeout_seconds=int(config.get("DUMP_TIMEOUT", "900")),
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

    if allowlisted:
        return url

    if any(kind == "public" for kind in classes) and not settings.allow_public_targets:
        raise ScopeError(
            f"目标 {host} 解析到公网地址；请把它加入 ALLOWED_HOSTS 白名单，"
            "或在 local.env 中设置 ALLOW_PUBLIC_TARGETS=1 后重启"
        )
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
    if request.forms:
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
    if request.mode == "detect":
        command.append("--dbs")
    else:
        command.extend(["--dump-all", "--exclude-sysdbs"])
        if request.row_limit > 0:
            command.extend(["--stop", str(request.row_limit)])
    return command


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
            self._persist(job)

        log_stream = None
        process = None
        timer = None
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
            self._add_log(job, f"[runner] 目标：{request.target_url}")
            self._add_log(
                job,
                f"[runner] 模式：{request.mode} | level={request.level} | risk={request.risk} | "
                f"threads={request.threads} | timeout={timeout}s",
            )
            command = build_command(request, self.settings.sqlmap_path, job.output_dir)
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
            exit_code = process.wait()
            if timer.is_alive():
                timer.cancel()

            with self._lock:
                job.exit_code = exit_code
                job.finished_at = _now()
                if job.cancel_requested:
                    job.status = "cancelled"
                    job.error = "任务已取消"
                    self._add_log(job, "[runner] 任务已取消。")
                elif job.timed_out:
                    job.status = "timeout"
                    job.error = f"运行超过 {timeout} 秒，已终止"
                    self._add_log(job, f"[runner] 运行超过 {timeout} 秒，已终止。")
                elif exit_code == 0:
                    job.status = "completed"
                    self._add_log(job, f"[runner] sqlmap 执行完成，退出码 0。")
                else:
                    job.status = "failed"
                    job.error = f"sqlmap 退出码 {exit_code}"
                    self._add_log(job, f"[runner] sqlmap 退出码 {exit_code}。")
                if job.flags:
                    self._add_log(job, f"[runner] 找到 {len(job.flags)} 个 flag 候选。")
                self._persist(job)
        except Exception as exc:  # noqa: BLE001 - the worker must never die on a job
            with self._lock:
                job.status = "failed"
                job.error = str(exc)
                job.finished_at = _now()
                self._add_log(job, f"[runner] 启动失败：{exc}")
                self._persist(job)
        finally:
            if timer is not None and timer.is_alive():
                timer.cancel()
            if process is not None:
                try:
                    if process.stdout is not None:
                        process.stdout.close()
                except OSError:
                    pass
                try:
                    process.wait(timeout=5)
                except Exception:
                    pass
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

