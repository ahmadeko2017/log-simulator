from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"

    @property
    def weight(self) -> int:
        return {
            Severity.INFO: 1,
            Severity.WARN: 2,
            Severity.ERROR: 3,
            Severity.CRITICAL: 4,
        }[self]


class Scenario(BaseModel):
    id: str = Field(..., description="Scenario identifier")
    name: str
    application: Optional[str] = Field(default=None, description="Owning app/service group")
    severity: Severity
    probability: float = Field(..., ge=0.0, le=1.0)
    platforms: List[str]
    message: str
    enabled: bool = True
    pattern: Optional[str] = Field(default=None, description="Optional regex pattern description")
    burst_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Temporary probability override during burst")
    burst_duration_sec: Optional[int] = Field(default=None, ge=1, description="How long burst lasts in seconds")
    cooldown_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Probability after burst cooldown")
    expected_alert: Optional[str] = Field(default=None, description="Hint for expected alert or SLA")
    java_overrides: Optional[Dict[str, str]] = Field(
        default=None,
        description="Optional overrides for java_app log fields (e.g., user_name, ip_address, thread_name)",
    )
    java_stacktrace_enabled: Optional[bool] = Field(
        default=True, description="Enable or disable stacktrace emission for java_app logs"
    )
    java_field_flags: Optional[Dict[str, bool]] = Field(
        default=None,
        description="Toggle individual java_app fields (user, reason, ip, trace, agent)",
    )
    linux_overrides: Optional[Dict[str, str]] = Field(
        default=None,
        description="Optional overrides for linux_syslog fields (host, service, severity, message, pid)",
    )
    linux_field_flags: Optional[Dict[str, bool]] = Field(
        default=None,
        description="Toggle individual linux_syslog fields (host, service, pid, severity, message)",
    )

    @field_validator("probability")
    @classmethod
    def probability_non_negative(cls, v: float) -> float:
        if v < 0:
            raise ValueError("probability must be non-negative")
        return v


class ScenarioCreate(BaseModel):
    id: Optional[str] = None
    name: str
    application: Optional[str] = None
    severity: Severity
    probability: float = Field(..., ge=0.0, le=1.0)
    platforms: List[str]
    message: str
    enabled: bool = True
    pattern: Optional[str] = None
    burst_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    burst_duration_sec: Optional[int] = Field(default=None, ge=1)
    cooldown_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    expected_alert: Optional[str] = None
    java_overrides: Optional[Dict[str, str]] = None
    java_stacktrace_enabled: Optional[bool] = True
    java_field_flags: Optional[Dict[str, bool]] = None
    linux_overrides: Optional[Dict[str, str]] = None
    linux_field_flags: Optional[Dict[str, bool]] = None

    @field_validator("probability")
    @classmethod
    def probability_non_negative(cls, v: float) -> float:
        if v < 0:
            raise ValueError("probability must be non-negative")
        return v


class ScenarioUpdate(BaseModel):
    enabled: Optional[bool] = None
    probability: Optional[float] = Field(None, ge=0.0, le=1.0)
    severity: Optional[Severity] = None
    message: Optional[str] = None
    name: Optional[str] = None
    application: Optional[str] = None
    platforms: Optional[List[str]] = None
    pattern: Optional[str] = None
    burst_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    burst_duration_sec: Optional[int] = Field(default=None, ge=1)
    cooldown_rate: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    expected_alert: Optional[str] = None
    java_overrides: Optional[Dict[str, str]] = None
    java_stacktrace_enabled: Optional[bool] = None
    java_field_flags: Optional[Dict[str, bool]] = None
    linux_overrides: Optional[Dict[str, str]] = None
    linux_field_flags: Optional[Dict[str, bool]] = None


class Event(BaseModel):
    id: str
    timestamp: datetime
    severity: Severity
    scenario: str
    system: str
    service: str
    host: str
    env: str
    message: str
    platforms: List[str]
    extra: Dict[str, Any] = Field(default_factory=dict)
    formatted: Dict[str, str] = Field(default_factory=dict)

    @classmethod
    def build(
        cls,
        *,
        severity: Severity,
        scenario: str,
        message: str,
        platforms: List[str],
        system: str,
        service: str,
        host: str,
        env: str,
        extra: Optional[Dict[str, Any]] = None,
        formatted: Optional[Dict[str, str]] = None,
    ) -> "Event":
        return cls(
            id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            severity=severity,
            scenario=scenario,
            message=message,
            platforms=platforms,
            system=system,
            service=service,
            host=host,
            env=env,
            extra=extra or {},
            formatted=formatted or {},
        )


class EngineStatus(BaseModel):
    running: bool
    events_generated: int
    error_rate: float
    active_scenarios: int
    total_scenarios: int
    last_event_time: Optional[datetime]
    per_severity: Dict[str, int]


class Metrics(BaseModel):
    running: bool
    events_per_second: float
    events_generated: int
    error_rate: float
    active_scenarios: int
    total_scenarios: int
    eps_per_severity: Dict[str, float]
    noise_enabled: bool
    platform_filter: Optional[List[str]] = None
