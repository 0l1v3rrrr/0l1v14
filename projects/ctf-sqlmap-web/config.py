"""Read local configuration as data, without executing shell commands."""
from __future__ import annotations

import os
from pathlib import Path


CONFIG_KEYS = frozenset({
    "HOST", "PORT", "SQLMAP_PATH", "RUNS_DIR", "ALLOWED_HOSTS",
    "UI_ALLOWED_HOSTS", "ALLOW_PRIVATE_NETWORKS", "ALLOW_LOOPBACK",
    "ALLOW_PUBLIC_TARGETS", "DETECT_TIMEOUT", "DUMP_TIMEOUT",
})


def load_local_config(project_dir: Path | None = None) -> dict[str, str]:
    """Project file < Windows user file < process environment."""
    project_dir = project_dir if project_dir is not None else Path(__file__).resolve().parent
    paths = [project_dir / "local.env"]
    if os.environ.get("LOCALAPPDATA"):
        paths.append(Path(os.environ["LOCALAPPDATA"]) / "SQLMapCTFRunner" / "local.env")
    values: dict[str, str] = {}
    for path in paths:
        try:
            content = path.read_text(encoding="utf-8-sig")
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"Cannot read configuration file {path}") from exc
        for number, raw in enumerate(content.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, separator, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if not separator or key not in CONFIG_KEYS:
                raise ValueError(f"Invalid configuration key at {path}, line {number}")
            if value.startswith(('"', "'")):
                if len(value) < 2 or value[-1] != value[0]:
                    raise ValueError(f"Unclosed quote at {path}, line {number}")
                value = value[1:-1]
            values[key] = value
    values.update({key: os.environ[key] for key in CONFIG_KEYS if key in os.environ})
    return values
