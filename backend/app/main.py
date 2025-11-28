from __future__ import annotations

import asyncio
from typing import Annotated, Optional

from fastapi import Body, Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import settings
from .engine import SimulationEngine
from .models import EngineStatus, Event, Metrics, Scenario, ScenarioCreate, ScenarioUpdate, Severity

app = FastAPI(
    title="EWS Log Simulator",
    version="0.1.0",
    description="Multi-platform log simulator for EWS validation.",
)

allow_all_cors = settings.cors_origins == ["*"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if allow_all_cors else settings.cors_origins,
    allow_credentials=not allow_all_cors,
    allow_methods=["*"],
    allow_headers=["*"],
)

engine = SimulationEngine()


def get_engine() -> SimulationEngine:
    return engine


@app.get("/api/status", response_model=EngineStatus)
async def get_status(engine: Annotated[SimulationEngine, Depends(get_engine)]) -> EngineStatus:
    return engine.status()


@app.post("/api/engine/start", response_model=EngineStatus)
async def start_engine(engine: Annotated[SimulationEngine, Depends(get_engine)]) -> EngineStatus:
    await engine.start()
    return engine.status()


@app.post("/api/engine/stop", response_model=EngineStatus)
async def stop_engine(engine: Annotated[SimulationEngine, Depends(get_engine)]) -> EngineStatus:
    await engine.stop()
    return engine.status()


@app.get("/api/metrics", response_model=Metrics)
async def get_metrics(engine: Annotated[SimulationEngine, Depends(get_engine)]) -> Metrics:
    return engine.metrics()


@app.get("/api/noise")
async def get_noise(engine: Annotated[SimulationEngine, Depends(get_engine)]) -> JSONResponse:
    return JSONResponse({"noise_enabled": engine.noise_enabled})


@app.post("/api/noise")
async def set_noise(enabled: bool, engine: Annotated[SimulationEngine, Depends(get_engine)]) -> JSONResponse:
    engine.set_noise(enabled)
    return JSONResponse({"noise_enabled": engine.noise_enabled})


@app.get("/api/platform-filter")
async def get_platform_filter(engine: Annotated[SimulationEngine, Depends(get_engine)]) -> JSONResponse:
    return JSONResponse({"platform_filter": list(engine.platform_filter)})


@app.post("/api/platform-filter")
async def set_platform_filter(
    engine: Annotated[SimulationEngine, Depends(get_engine)],
    platforms: Optional[list[str]] = Body(default=None),
) -> JSONResponse:
    engine.platform_filter = set(platforms or [])
    return JSONResponse({"platform_filter": list(engine.platform_filter)})


@app.get("/api/scenarios", response_model=list[Scenario])
async def list_scenarios(engine: Annotated[SimulationEngine, Depends(get_engine)]) -> list[Scenario]:
    return engine.list_scenarios()


@app.post("/api/scenarios", response_model=Scenario, status_code=201)
async def create_scenario(
    payload: ScenarioCreate,
    engine: Annotated[SimulationEngine, Depends(get_engine)],
) -> Scenario:
    try:
        return engine.add_scenario(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.patch("/api/scenarios/{scenario_id}", response_model=Scenario)
async def update_scenario(
    scenario_id: str,
    payload: ScenarioUpdate,
    engine: Annotated[SimulationEngine, Depends(get_engine)],
) -> Scenario:
    try:
        return engine.update_scenario(scenario_id, payload)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.put("/api/scenarios/{scenario_id}", response_model=Scenario)
async def replace_scenario(
    scenario_id: str,
    payload: ScenarioCreate,
    engine: Annotated[SimulationEngine, Depends(get_engine)],
) -> Scenario:
    return engine.replace_scenario(scenario_id, payload)


@app.delete("/api/scenarios/{scenario_id}", status_code=204)
async def delete_scenario(scenario_id: str, engine: Annotated[SimulationEngine, Depends(get_engine)]) -> JSONResponse:
    try:
        engine.delete_scenario(scenario_id)
        return JSONResponse(status_code=204, content=None)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/scenarios/{scenario_id}/burst", response_model=Scenario)
async def trigger_burst(
    scenario_id: str, engine: Annotated[SimulationEngine, Depends(get_engine)]
) -> Scenario:
    try:
        return engine.trigger_burst(scenario_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/logs", response_model=list[Event])
async def get_logs(
    engine: Annotated[SimulationEngine, Depends(get_engine)],
    severity: Optional[Severity] = None,
    limit: int = 100,
) -> list[Event]:
    limit = min(max(limit, 1), 500)
    return engine.get_logs(severity=severity, limit=limit)


@app.get("/api/logs/export")
async def export_logs(
    engine: Annotated[SimulationEngine, Depends(get_engine)],
    severity: Optional[Severity] = None,
    limit: int = 500,
) -> JSONResponse:
    limit = min(max(limit, 1), 2000)
    events = engine.get_logs(severity=severity, limit=limit)
    payload = [event.model_dump(mode="json") for event in events]
    return JSONResponse(payload)


@app.websocket("/ws/events")
async def websocket_events(websocket: WebSocket, engine: Annotated[SimulationEngine, Depends(get_engine)]) -> None:
    await websocket.accept()
    queue = engine.subscribe()
    try:
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=5.0)
                await websocket.send_json(event.model_dump(mode="json"))
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
    except WebSocketDisconnect:
        engine.unsubscribe(queue)
    finally:
        engine.unsubscribe(queue)


@app.get("/healthz")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok"})
