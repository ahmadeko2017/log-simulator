from __future__ import annotations

import asyncio
import re
from datetime import datetime
from pathlib import Path
from typing import Dict

from .models import Event, Severity

LINUX_TIME_FMT = "%b %d %H:%M:%S"
NGINX_TIME_FMT = "%Y/%m/%d %H:%M:%S"
JAVA_TIME_FMT = "%Y-%m-%d %H:%M:%S"
ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _fmt_time(ts: datetime, fmt: str) -> str:
    return ts.astimezone().strftime(fmt)


def format_platform_logs(event: Event) -> Dict[str, str]:
    """Render platform-specific log lines for the event."""
    ts = event.timestamp
    host = event.host
    service = event.service
    scenario = event.scenario
    message = event.message
    severity = event.severity

    platform_logs: Dict[str, str] = {}
    platform_logs["linux_syslog"] = (
        f"{_fmt_time(ts, LINUX_TIME_FMT)} {host} {service}[{_pid_hint(event)}]: "
        f"{severity.value} - {message}"
    )
    platform_logs["nginx_error"] = (
        f"{_fmt_time(ts, NGINX_TIME_FMT)} [{severity.value.lower()}] upstream timeout"
        if "timeout" in message.lower()
        else f"{_fmt_time(ts, NGINX_TIME_FMT)} [{severity.value.lower()}] {message}"
    )
    platform_logs["java_app"] = (
        f"{_fmt_time(ts, JAVA_TIME_FMT)} {severity.value} Controller : {scenario}"
    )
    platform_logs["api_json"] = (
        f'{{"level":"{severity.value}","scenario":"{scenario}","msg":"{message}"}}'
    )
    platform_logs["k8s_event"] = (
        f'{_fmt_time(ts, ISO_FMT)} kubelet/{host} [{severity.value}] {service} {message}'
    )
    platform_logs["aws_cloudwatch"] = (
        f'{_fmt_time(ts, ISO_FMT)} {severity.value} {service} - {message} '
        f'(trace={event.extra.get("trace_id","-")}, region={event.extra.get("region","-")})'
    )
    platform_logs["mq_broker"] = (
        f'{_fmt_time(ts, ISO_FMT)} {host} mq-broker[{_pid_hint(event)}] {severity.value} {scenario}: {message}'
    )
    return {k: v for k, v in platform_logs.items() if k in event.platforms}


def _pid_hint(event: Event) -> int:
    """Derive a pseudo process id that is stable-ish per host/service."""
    base = abs(hash(event.host + event.service)) % 10000
    return 1000 + base


class FileSink:
    """Append events to a log file in their primary format (linux_syslog)."""

    def __init__(self, path: Path):
        self.path = path
        self._lock = asyncio.Lock()

    async def write(self, event: Event) -> None:
        line = event.formatted.get("linux_syslog") or event.message
        async with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            await asyncio.to_thread(self._append_line, line)

    def _append_line(self, line: str) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line.rstrip("\n") + "\n")


class MultiFileSink:
    """Write events to separate files (e.g., per platform/service) using a filename pattern."""

    def __init__(self, base_dir: Path, pattern: str = "{platform}.log"):
        self.base_dir = base_dir
        self.pattern = pattern
        self._lock = asyncio.Lock()

    async def write(self, event: Event) -> None:
        # Fan-out per platform; if formatted line not available, fallback to message.
        targets: Dict[Path, str] = {}
        for platform in event.platforms:
            path = self._target_path(event, platform)
            line = event.formatted.get(platform) or event.formatted.get("linux_syslog") or event.message
            targets[path] = line
        # If no platforms provided, fallback to single write.
        if not targets:
            targets[self._target_path(event, "any")] = event.formatted.get("linux_syslog") or event.message

        async with self._lock:
            for path, line in targets.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                await asyncio.to_thread(self._append_line, path, line)

    def _append_line(self, path: Path, line: str) -> None:
        with path.open("a", encoding="utf-8") as f:
            f.write(line.rstrip("\n") + "\n")

    def _target_path(self, event: Event, platform: str) -> Path:
        safe = {
            "service": _sanitize(event.service),
            "host": _sanitize(event.host),
            "platform": _sanitize(platform or "any"),
            "severity": _sanitize(event.severity.value.lower()),
        }
        filename = self.pattern.format(**safe)
        return self.base_dir / filename


def _sanitize(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw).strip("_")
    return cleaned or "unknown"
