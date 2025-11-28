# EWS Log Simulator

Multi-platform error log simulator with a control panel for testing Early Warning System (EWS) alert rules, pipelines, and observability tooling before production.

- Tech: FastAPI (Python 3.11), React + TypeScript + Tailwind, Docker Compose (backend + frontend + Filebeat → Logstash → Elasticsearch).
- Scope v1: simulation engine, scenario management, dashboard, log viewer, multi-platform log output (syslog, nginx, Java, JSON API).
- Not included v1: auth/user management, full DB persistence.

See `docs/requirements.md` for the full requirement specification.

## Project Layout

- `backend/`: FastAPI app + simulation engine (`/api/*`, `/ws/events`).
- `frontend/`: React + TS + Tailwind UI (Dashboard, Scenarios, Logs, Settings).
- `infra/`: Filebeat + Logstash configs for shipping simulator logs into Elasticsearch.
- `docker-compose.yml`: Spins up backend, frontend, Filebeat, Logstash, Elasticsearch.
- `docs/requirements.md`: Product/tech requirements.

## Quickstart (local)

### Backend
```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
- API base: `http://localhost:8000`
- Scenario seed: loads `data/scenarios.json` (provided) if present; falls back to `backend/scenarios.yaml`
- Logs written to `data/logs/simulator.log`

### Frontend
```bash
cd frontend
npm install
npm run dev -- --host --port 5173
```
- Default API base: `http://localhost:8000` (`VITE_API_BASE` override available).

### Docker Compose (full stack + pipeline)
```bash
docker compose up --build
```
Services: `backend` (8000), `frontend` (http://localhost:5173), `filebeat` (tails `data/logs/simulator.log`), `logstash` (5044), `elasticsearch` (9200).

## API Surface
- `GET /api/status`
- `POST /api/engine/start`
- `POST /api/engine/stop`
- `GET /api/scenarios`
- `PATCH /api/scenarios/{id}`
- `POST /api/scenarios`
- `PUT /api/scenarios/{id}`
- `DELETE /api/scenarios/{id}`
- `GET /api/logs`
- `GET /api/logs/export`
- `GET /api/metrics`
- `GET /api/noise`, `POST /api/noise?enabled=true|false`
- `WS /ws/events` (live event stream)

## Config Environment Flags (backend)
- `SIM_EVENTS_PER_SECOND` (default `5.0`)
- `SIM_HISTORY_SIZE` (default `1000`)
- `SIM_FILE_SINK` (`true`/`false`)
- `SIM_FILE_PATH` (default `data/logs/simulator.log`)
- `SIM_FILE_SPLIT_BY_SERVICE` (`true`/`false`, default `true`)
- `SIM_FILE_SPLIT_PATTERN` (default `{platform}.log`, placeholders: `service`, `platform`, `host`, `severity`)
- `SIM_CORS_ORIGINS` (comma separated)
- `SIM_ENV` (default `dev`)
- `SIM_NOISE_ENABLED` (default `true`; INFO/WARN noise allowed)

## Notes
- Engine keeps scenarios in-memory and reloads from YAML on startup.
- Logs are generated in multiple platform formats and stored in-memory for the UI while also being written to a shared file sink for Filebeat.
