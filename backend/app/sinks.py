from __future__ import annotations

import asyncio
import re
from datetime import datetime
from pathlib import Path
from typing import Dict

from .models import Event, Severity

LINUX_TIME_FMT = "%b %d %H:%M:%S"
NGINX_TIME_FMT = "%Y/%m/%d %H:%M:%S"
JAVA_TIME_FMT = "%Y-%m-%d %H:%M:%S.%f"
ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"


def _fmt_time(ts: datetime, fmt: str) -> str:
    return ts.astimezone().strftime(fmt)


def _fmt_time_ms(ts: datetime, fmt: str) -> str:
    """Format time with millisecond precision."""
    return ts.astimezone().strftime(fmt)[:-3]


def format_platform_logs(event: Event) -> Dict[str, str]:
    """Render platform-specific log lines for the event."""
    ts = event.timestamp
    host = event.host
    service = event.service
    scenario = event.scenario
    message = event.message
    severity = event.severity

    platform_logs: Dict[str, str] = {}
    linux_host = event.extra.get("linux_host") or host
    linux_service = event.extra.get("linux_service") or service
    linux_severity = event.extra.get("linux_severity") or severity.value
    linux_message = event.extra.get("linux_message") or message
    linux_pid = event.extra.get("linux_pid") or _pid_hint(event)
    linux_flags: Dict[str, bool] = event.extra.get("linux_field_flags") or {}
    lf = lambda key, default=True: bool(linux_flags.get(key, default))
    syslog_parts = []
    syslog_parts.append(_fmt_time(ts, LINUX_TIME_FMT))
    host_part = linux_host if lf("host") else "-"
    syslog_parts.append(host_part)
    service_part = f"{linux_service}[{linux_pid}]" if lf("service") else "-"
    syslog_parts.append(service_part)
    severity_part = linux_severity if lf("severity") else ""
    msg_part = linux_message if lf("message") else ""
    line = " ".join(syslog_parts) + ": "
    if severity_part and msg_part:
        line += f"{severity_part} - {msg_part}"
    elif severity_part:
        line += severity_part
    elif msg_part:
        line += msg_part
    platform_logs["linux_syslog"] = line
    platform_logs["nginx_error"] = (
        f"{_fmt_time(ts, NGINX_TIME_FMT)} [{severity.value.lower()}] upstream timeout"
        if "timeout" in message.lower()
        else f"{_fmt_time(ts, NGINX_TIME_FMT)} [{severity.value.lower()}] {message}"
    )
    java_service_tag = _java_service_tag(service)
    thread = event.extra.get("thread_name") or "http-nio-8080-exec-1"
    logger_name = event.extra.get("logger_name") or f"{service}.Controller"
    user = event.extra.get("user_name") or event.extra.get("user_id") or "-"
    reason = event.extra.get("reason") or message
    ip = event.extra.get("ip_address") or host
    trace = event.extra.get("trace_id") or "-"
    span = event.extra.get("span_id") or "-"
    session = event.extra.get("session_id") or "-"
    method = event.extra.get("http_method") or "POST"
    path = event.extra.get("http_path") or "/api/login"
    agent = event.extra.get("user_agent") or "Java/17"
    tenant = event.extra.get("tenant") or "-"
    env = event.extra.get("env") or "-"
    exception = event.extra.get("exception")
    include_stack = event.extra.get("stacktrace_enabled", True)
    flags: Dict[str, bool] = event.extra.get("java_field_flags") or {}
    enabled = lambda key, default=True: bool(flags.get(key, default))
    lines = [
        f"{_fmt_time_ms(ts, JAVA_TIME_FMT)} {severity.value} [{java_service_tag}] [{thread}]",
        f"{logger_name} - {message}",
    ]
    if enabled("user"):
        lines.append(f"User: {user} (tenant={tenant}, env={env})")
    if enabled("reason"):
        lines.append(f"Reason: {reason}")
    if enabled("ip"):
        lines.append(f"IP: {ip}")
    if enabled("trace"):
        lines.append(f"TraceID: {trace} | Span: {span} | Session: {session} | Req: {method} {path}")
    if enabled("agent"):
        lines.append(f"Agent: {agent}")
    stacktrace = _stacktrace_lines(logger_name, exception) if include_stack else []
    if stacktrace:
        lines.append("Stacktrace:")
        lines.extend(stacktrace)
    platform_logs["java_app"] = "\n".join(lines)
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


def _java_service_tag(service: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", service).strip("-_")
    return (cleaned or "app").replace("_", "-").upper()


def _stacktrace_lines(logger_name: str, exception: str | None) -> list[str]:
    if not exception:
        return []
    class_name = logger_name.split(".")[-1] if logger_name else "Controller"
    base = class_name.split("$")[0]
    return [
        exception,
        f"\tat {logger_name}.handle({base}.java:123)",
        f"\tat {logger_name}.dispatch({base}.java:88)",
        f"\tat java.base/java.lang.Thread.run(Thread.java:840)",
    ]
