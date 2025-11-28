# EWS Log Simulator – Requirement Specification

## 1. Project Summary
- **Name:** EWS Log Simulator – Multi-Platform Error Log Incident Simulation Control Panel
- **Goal:** Simulate realistic error logs across platforms (Linux syslog, Nginx, Java app, JSON API, etc.) to validate EWS alert rules, pipelines, and observability behavior before production.
- **Primary functions:** configure scenarios, start/stop simulations, monitor live event streams, and validate alerts.

## 2. Objectives
- **Business:** validate EWS without affecting production; improve alert rule quality; provide incident simulation for support; sandbox observability.
- **Technical:** generate realistic error logs; integrate with Filebeat/Logstash/Elasticsearch; provide a UI for simulation control and monitoring.

## 3. Scope (Version 1)
- **Included:** dashboard status, scenario management (enable/disable, probability), log viewer with filters, backend simulation engine, multi-platform log output.
- **Excluded:** user management, authentication, full database persistence (assume in-memory or lightweight store only).

## 4. Architecture Overview
- **Frontend:** React + TypeScript + Tailwind; tabs: Dashboard, Scenarios, Logs, Settings.
- **API layer:** REST + WebSocket for live stream.
- **Backend:** FastAPI (Python 3.11) simulation engine.
- **Output layer:** File/TCP/HTTP emitters for log formats.
- **EWS pipeline:** Filebeat → Logstash → Elasticsearch (external; simulator feeds it).
- **Deployment:** Docker & Docker Compose; folder layout:
  - `backend/`
  - `frontend/`
  - `docker-compose.yml`

## 5. UI Feature Structure
- **Dashboard:** Engine status, active scenarios, events generated, error rate, live event stream.
- **Scenarios:** Name, platform, severity, probability, status toggle.
- **Logs:** Log table with severity filter.
- **Settings:** Output log configuration (placeholder in v1).

## 6. Event Data Model
```json
{
  "id": "UUID",
  "timestamp": "ISO8601",
  "severity": "INFO | WARN | ERROR | CRITICAL",
  "scenario": "string",
  "system": "string",
  "service": "string",
  "host": "string",
  "env": "string",
  "message": "string",
  "platforms": ["string"],
  "extra": {}
}
```

## 7. Scenario Definition (YAML)
```yaml
HTTP_5XX_SPIKE:
  probability: 0.3
  severity: ERROR
  platforms:
    - nginx_error
    - api_json
  message: HTTP 5xx spike detected

DB_CONN_TIMEOUT:
  probability: 0.25
  severity: ERROR
  platforms:
    - java_app
    - linux_syslog
    - api_json
```

## 8. Output Log Formats
- **Linux Syslog:** `Nov 28 14:31:02 app01 payment-api[12345]: ERROR - Database connection timeout`
- **Nginx Error:** `2025/11/28 14:31:02 [error] upstream timeout`
- **Java Stacktrace:** `2025-11-28 14:31:02 ERROR Controller : DB_CONN_TIMEOUT`
- **JSON API:** `{"level":"ERROR","scenario":"DB_CONN_TIMEOUT","msg":"Database connection timeout"}`

## 9. API Contract (v1)
- `GET /api/status`
- `POST /api/engine/start`
- `POST /api/engine/stop`
- `GET /api/scenarios`
- `PATCH /api/scenarios/{id}`
- `GET /api/logs`

## 10. Core Behaviors
- **Scenario probability:** Engine selects active scenarios and emits events based on configured probabilities.
- **Severity mapping:** Severity drives format-specific tags/keywords; ensure consistency across outputs.
- **Live stream:** WebSocket pushes recent events to Dashboard; REST `GET /api/logs` returns paginated history.
- **Output sinks:** Support file, TCP, HTTP emitters; selectable per scenario or global (v1 can default to file).
- **Backpressure:** Throttle event generation to avoid overwhelming sinks and UI (configurable rate limit).

## 11. Non-Functional Requirements
- **Reliability:** Engine recoverable without persisting state; restart-safe with default scenarios loaded from YAML.
- **Performance:** Handle at least low thousands of events/minute on a laptop; avoid blocking I/O in emitters.
- **Observability:** Emit internal metrics (events/sec, error rate, dropped events) and basic health checks.
- **Config:** All simulator configs environment-driven; defaults suitable for local demo.
- **Security:** No auth in v1; bind to localhost by default; clearly flagged as non-production.

## 12. Acceptance Criteria (v1)
- Start/stop endpoints control the engine; status reflects running state.
- Scenario list shows name, platform(s), severity, probability, and status toggle; PATCH updates apply without restart.
- Dashboard displays current engine status, count of active scenarios, total events generated, error rate, and a live stream feed.
- Log viewer shows multi-format logs with severity filter.
- Engine emits logs in at least the four defined formats and can feed a Filebeat input for ES ingestion.

## 13. Open Questions / Assumptions
- Persistence: assume in-memory with YAML seed; confirm if lightweight DB is needed later.
- Alert validation: assume manual verification in v1; automated assertions could be added post-MVP.
- Multi-tenant needs: out of scope until auth/user management arrives.
- Rate control: default per-scenario and global caps need confirmation.

## 14. Future Enhancements (post-v1)
- Auth and role-based controls.
- Scenario scheduling and burst patterns.
- UI-driven scenario editor with validation.
- Replay from recorded incident datasets.
- Synthetic latency/CPU/memory metrics alongside logs.
- Automated alert rule tests and reports.
