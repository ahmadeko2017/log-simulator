from __future__ import annotations

import asyncio
import json
import random
import re
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from typing import Deque, Dict, List, Optional, Set

import yaml

from .config import settings
from .models import EngineStatus, Event, Metrics, Scenario, ScenarioCreate, ScenarioUpdate, Severity
from .sinks import FileSink, format_platform_logs


class SimulationEngine:
    """Simulation engine that emits log events based on configured scenarios."""

    def __init__(self) -> None:
        self.scenarios: Dict[str, Scenario] = {}
        self._burst_until: Dict[str, datetime] = {}
        self.running: bool = False
        self._task: Optional[asyncio.Task] = None
        self._history: Deque[Event] = deque(maxlen=settings.events_history_size)
        self._subscribers: Set[asyncio.Queue[Event]] = set()
        self._events_generated: int = 0
        self._severity_counter: Counter[Severity] = Counter()
        self._recent_events: Deque[tuple[datetime, Severity]] = deque(maxlen=3000)
        self.noise_enabled: bool = settings.noise_enabled
        self.platform_filter: set[str] = set(settings.platform_filter)
        self._lock = asyncio.Lock()
        if settings.file_sink_enabled:
            if settings.file_split_by_service:
                from .sinks import MultiFileSink
                self._file_sink = MultiFileSink(settings.data_dir, settings.file_split_pattern)
            else:
                self._file_sink = FileSink(settings.file_sink_path)
        else:
            self._file_sink = None
        self._last_event_time: Optional[datetime] = None
        settings.ensure_dirs()
        self.reload_scenarios()
        self._burst_until: Dict[str, datetime] = {}

    def reload_scenarios(self) -> None:
        if settings.scenarios_store.exists():
            with settings.scenarios_store.open() as f:
                raw = json.load(f) or {}
        else:
            if not settings.scenarios_file.exists():
                raise FileNotFoundError(f"Scenario file not found: {settings.scenarios_file}")
            with settings.scenarios_file.open() as f:
                raw = yaml.safe_load(f) or {}
        scenarios: Dict[str, Scenario] = {}
        for key, values in raw.items():
            scenarios[key] = Scenario(
                id=key,
                name=values.get("name") or key.replace("_", " ").title(),
                application=values.get("application"),
                severity=Severity(values.get("severity", "ERROR")),
                probability=float(values.get("probability", 0.1)),
                platforms=list(values.get("platforms", [])),
                message=values.get("message", key),
                enabled=bool(values.get("enabled", True)),
                pattern=values.get("pattern"),
                burst_rate=values.get("burst_rate"),
                burst_duration_sec=values.get("burst_duration_sec"),
                cooldown_rate=values.get("cooldown_rate"),
                expected_alert=values.get("expected_alert"),
            )
        self.scenarios = scenarios
        # Reset burst state when reloading to avoid stale timers
        self._burst_until = {}

    def persist_scenarios(self) -> None:
        payload = {sid: scenario.model_dump() for sid, scenario in self.scenarios.items()}
        settings.scenarios_store.parent.mkdir(parents=True, exist_ok=True)
        with settings.scenarios_store.open("w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, default=str)

    async def start(self) -> None:
        async with self._lock:
            if self.running:
                return
            self.running = True
            self._task = asyncio.create_task(self._run_loop(), name="simulation-engine")

    async def stop(self) -> None:
        async with self._lock:
            self.running = False
            if self._task:
                self._task.cancel()
                try:
                    await self._task
                except asyncio.CancelledError:
                    pass
                self._task = None

    async def _run_loop(self) -> None:
        wait = 1.0 / settings.events_per_second if settings.events_per_second > 0 else 1.0
        while self.running:
            scenario = self._select_scenario()
            if scenario:
                event = self._build_event(scenario)
                await self._record_event(event)
            await asyncio.sleep(wait)

    def _select_scenario(self) -> Optional[Scenario]:
        now = datetime.now(timezone.utc)
        enabled: List[Scenario] = []
        for s in self.scenarios.values():
            if not s.enabled:
                continue
            # Optionally disable noise scenarios globally
            if not self.noise_enabled and s.severity in (Severity.INFO, Severity.WARN):
                continue
            # Apply platform filter if set
            if self.platform_filter:
                if not any(p in self.platform_filter for p in s.platforms):
                    continue
            prob = self._effective_probability(s, now)
            if prob > 0:
                enabled.append(s.copy(update={"probability": prob}))
        if not enabled:
            return None
        total_prob = sum(s.probability for s in enabled)
        r = random.uniform(0, total_prob)
        upto = 0.0
        for scenario in enabled:
            if upto + scenario.probability >= r:
                return scenario
            upto += scenario.probability
        return enabled[-1]

    def _effective_probability(self, scenario: Scenario, now: datetime) -> float:
        if scenario.id in self._burst_until and self._burst_until[scenario.id] > now:
            return scenario.burst_rate or scenario.probability
        return scenario.probability

    def _build_event(self, scenario: Scenario) -> Event:
        host = random.choice(["app01", "app02", "edge01", "edge02"])
        env = random.choice([settings.default_env, "staging", "prod"])
        service = random.choice(["payment-api", "user-service", "nginx", "worker"])
        extra = {
            "trace_id": f"trace-{random.randint(1000, 9999)}",
            "span_id": f"span-{random.randint(1000, 9999)}",
            "user_id": f"user-{random.randint(10,99)}",
            "tenant": random.choice(["alpha", "beta", "gamma"]),
            "region": random.choice(["us-east-1", "us-west-2", "ap-southeast-1"]),
            "env": env,
        }
        event = Event.build(
            severity=scenario.severity,
            scenario=scenario.id,
            message=scenario.message,
            platforms=scenario.platforms,
            system="ews-simulator",
            service=service,
            host=host,
            env=env,
            extra=extra,
        )
        event.formatted = format_platform_logs(event)
        return event

    async def _record_event(self, event: Event) -> None:
        self._history.appendleft(event)
        self._events_generated += 1
        self._severity_counter[event.severity] += 1
        self._last_event_time = event.timestamp
        self._recent_events.append((event.timestamp, event.severity))
        for subscriber in list(self._subscribers):
            await subscriber.put(event)
        if self._file_sink:
            await self._file_sink.write(event)

    def status(self) -> EngineStatus:
        total = self._events_generated if self._events_generated > 0 else 1
        error_like = self._severity_counter[Severity.ERROR] + self._severity_counter[Severity.CRITICAL]
        error_rate = round(error_like / total, 3)
        active = len([s for s in self.scenarios.values() if s.enabled])
        return EngineStatus(
            running=self.running,
            events_generated=self._events_generated,
            error_rate=error_rate,
            active_scenarios=active,
            total_scenarios=len(self.scenarios),
            last_event_time=self._last_event_time,
            per_severity={sev.value: count for sev, count in self._severity_counter.items()},
        )

    def metrics(self) -> Metrics:
        now = datetime.now(timezone.utc)
        window_seconds = 60
        while self._recent_events and (now - self._recent_events[0][0]).total_seconds() > window_seconds:
            self._recent_events.popleft()
        eps = len(self._recent_events) / window_seconds
        eps_sev: Dict[str, float] = {}
        if self._recent_events:
            counts: Counter[Severity] = Counter([sev for _, sev in self._recent_events])
            for sev, count in counts.items():
                eps_sev[sev.value] = round(count / window_seconds, 3)
        total = self._events_generated if self._events_generated > 0 else 1
        error_like = self._severity_counter[Severity.ERROR] + self._severity_counter[Severity.CRITICAL]
        error_rate = round(error_like / total, 3)
        active = len([s for s in self.scenarios.values() if s.enabled])
        return Metrics(
            running=self.running,
            events_per_second=round(eps, 3),
            events_generated=self._events_generated,
            error_rate=error_rate,
            active_scenarios=active,
            total_scenarios=len(self.scenarios),
            eps_per_severity=eps_sev,
            noise_enabled=self.noise_enabled,
            platform_filter=list(self.platform_filter) if self.platform_filter else None,
        )

    def list_scenarios(self) -> List[Scenario]:
        return list(self.scenarios.values())

    def update_scenario(self, scenario_id: str, update: ScenarioUpdate) -> Scenario:
        if scenario_id not in self.scenarios:
            raise KeyError(f"Scenario {scenario_id} not found")
        scenario = self.scenarios[scenario_id]
        data = scenario.model_dump()
        for field, value in update.model_dump(exclude_none=True).items():
            data[field] = value
        updated = Scenario(**data)
        self.scenarios[scenario_id] = updated
        self.persist_scenarios()
        return updated

    def add_scenario(self, payload: ScenarioCreate) -> Scenario:
        scenario_id = payload.id or self._slugify(payload.name)
        if scenario_id in self.scenarios:
            raise ValueError(f"Scenario {scenario_id} already exists")
        scenario = Scenario(
            id=scenario_id,
            name=payload.name,
            application=payload.application,
            severity=payload.severity,
            probability=payload.probability,
            platforms=payload.platforms,
            message=payload.message,
            enabled=payload.enabled,
            pattern=payload.pattern,
            burst_rate=payload.burst_rate,
            burst_duration_sec=payload.burst_duration_sec,
            cooldown_rate=payload.cooldown_rate,
            expected_alert=payload.expected_alert,
        )
        self.scenarios[scenario_id] = scenario
        self.persist_scenarios()
        return scenario

    def replace_scenario(self, scenario_id: str, payload: ScenarioCreate) -> Scenario:
        scenario = Scenario(
            id=scenario_id,
            name=payload.name,
            application=payload.application,
            severity=payload.severity,
            probability=payload.probability,
            platforms=payload.platforms,
            message=payload.message,
            enabled=payload.enabled,
            pattern=payload.pattern,
            burst_rate=payload.burst_rate,
            burst_duration_sec=payload.burst_duration_sec,
            cooldown_rate=payload.cooldown_rate,
            expected_alert=payload.expected_alert,
        )
        self.scenarios[scenario_id] = scenario
        self.persist_scenarios()
        return scenario

    def delete_scenario(self, scenario_id: str) -> None:
        if scenario_id not in self.scenarios:
            raise KeyError(f"Scenario {scenario_id} not found")
        del self.scenarios[scenario_id]
        self.persist_scenarios()

    def _slugify(self, name: str) -> str:
        slug = re.sub(r"[^a-zA-Z0-9]+", "_", name).strip("_").upper()
        return slug or f"SCENARIO_{len(self.scenarios)+1}"

    def trigger_burst(self, scenario_id: str) -> Scenario:
        if scenario_id not in self.scenarios:
            raise KeyError(f"Scenario {scenario_id} not found")
        scenario = self.scenarios[scenario_id]
        if not scenario.burst_rate or not scenario.burst_duration_sec:
            raise ValueError("Burst parameters not configured for this scenario")
        self._burst_until[scenario_id] = datetime.now(timezone.utc) + timedelta(
            seconds=scenario.burst_duration_sec
        )
        return scenario

    def set_noise(self, enabled: bool) -> None:
        self.noise_enabled = enabled

    def get_logs(self, *, severity: Optional[Severity], limit: int) -> List[Event]:
        events = list(self._history)
        if severity:
            events = [e for e in events if e.severity == severity]
        return events[:limit]

    def subscribe(self) -> asyncio.Queue[Event]:
        queue: asyncio.Queue[Event] = asyncio.Queue()
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[Event]) -> None:
        self._subscribers.discard(queue)
