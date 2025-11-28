from __future__ import annotations

import os
from pathlib import Path


class Settings:
    """Environment-driven settings with sensible local defaults."""

    root_dir: Path = Path(__file__).resolve().parent.parent
    data_dir: Path = root_dir.parent / "data" / "logs"
    scenarios_file: Path = root_dir / "scenarios.yaml"
    scenarios_store: Path = root_dir.parent / "data" / "scenarios.json"
    events_history_size: int = int(os.getenv("SIM_HISTORY_SIZE", "1000"))
    events_per_second: float = float(os.getenv("SIM_EVENTS_PER_SECOND", "5.0"))
    default_env: str = os.getenv("SIM_ENV", "dev")
    file_sink_enabled: bool = os.getenv("SIM_FILE_SINK", "true").lower() == "true"
    file_sink_path: Path = Path(os.getenv("SIM_FILE_PATH", data_dir / "simulator.log"))
    file_split_by_service: bool = os.getenv("SIM_FILE_SPLIT_BY_SERVICE", "true").lower() == "true"
    file_split_pattern: str = os.getenv("SIM_FILE_SPLIT_PATTERN", "{platform}.log")
    platform_filter: list[str] = [
        p.strip()
        for p in os.getenv("SIM_PLATFORM_FILTER", "").split(",")
        if p.strip()
    ]
    cors_origins: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "SIM_CORS_ORIGINS",
            "*",  # allow all by default to avoid CORS issues in dev/tunnels
    ).split(",")
        if origin.strip()
    ]
    noise_enabled: bool = os.getenv("SIM_NOISE_ENABLED", "true").lower() == "true"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.scenarios_store.parent.mkdir(parents=True, exist_ok=True)
        if self.file_sink_enabled:
            self.file_sink_path.parent.mkdir(parents=True, exist_ok=True)


settings = Settings()
