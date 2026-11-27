# TRUSTMESH AI

Network-aware trust and forensics framework for federated AI systems. A controlled, fully simulated demo: six federated clients, one of them (CL-04) a configurable malicious participant. The system monitors network telemetry and model updates, scores participants, raises explainable alerts, supports reversible quarantine, and keeps an audit trail.

> **Status: working prototype.** All data is simulated. Trust and risk scores are *relative indicators, not probabilities*. Flagged updates are statistical outliers, not proof of malice. Coordination findings are *potential*, never confirmed collusion. No packet capture, payload inspection or raw client data is involved.

## Quick start (Docker)
```bash
cp .env.example .env
# edit .env: set POSTGRES_PASSWORD and JWT_SECRET (python -c "import secrets; print(secrets.token_hex(32))")
docker compose up --build
```
- UI: http://localhost:5173  ·  API docs: http://localhost:8000/docs
- Demo login: user `admin`; password is `SEED_ADMIN_PASSWORD` from `.env`, or, if left empty, a random one printed once in `docker compose logs backend`.
- On first start the backend applies migrations and seeds 12 simulated rounds. Restarts keep the data. Rebuild the demo: `docker compose exec backend python -m app.seed --reset`.

## Run without Docker
```bash
# backend (SQLite by default; set DATABASE_URL=postgresql+psycopg2://user:pass@host/db for Postgres)
cd backend && pip install -r requirements.txt
JWT_SECRET=change-me uvicorn app.main:app --reload
python -m app.seed            # optional demo data
# frontend
cd frontend && cp .env.example .env && npm install && npm run dev      # http://localhost:5173
```
Migrations (Postgres): `cd backend && DATABASE_URL=... alembic upgrade head`. In Docker the app does not create tables itself (`AUTO_CREATE_TABLES=false`); Alembic owns the schema. Locally, tables are auto-created for convenience.

## Tests
```bash
cd backend && pytest                                                    # SQLite
TEST_DATABASE_URL=postgresql+psycopg2://... AUTO_CREATE_TABLES=false pytest   # Postgres, after `alembic upgrade head` on an empty DB
```

## Architecture
```mermaid
flowchart LR
  UI[React + Vite UI] -->|REST + JWT, polling 5s| API[FastAPI]
  API --> SIM[Simulation engine]
  SIM --> DET[Network and update detectors]
  DET --> TRUST[Trust engine]
  TRUST --> ALERTS[Alerts and mitigation]
  API --> DB[(PostgreSQL)]
  SIM --> DB
  ALERTS --> DB
```
Per round: each client (a Flower `NumPyClient`) trains locally (logistic regression on synthetic data) and returns an update plus simulated network metadata; the malicious client is a `NumPyClient` subclass that tampers with its update. The controlled attacker may scale, sign-flip or noise its update. Detectors score each client; the trust engine combines four dimensions into a risk score; alerts fire; the optional auto-quarantine policy excludes high-risk clients from aggregation; the surviving updates are aggregated with Flower's FedAvg and the global model is evaluated. Simulation state (round counter, global weights) is stored in the database, so restarts and seeding are consistent.

## Detection and scoring
- **Network:** robust z-score against the peer median with per-metric noise floors (flag at z ≥ 3), over latency, jitter, packet loss, bandwidth and communication frequency.
- **Model updates:** robust z-score on update norm, cosine similarity to the coordinate-wise median update, Isolation Forest as a supporting signal.
- **Trust:** `Risk = 0.25·Network + 0.40·Update + 0.20·History + 0.15·Coordination`, `Trust = 100 − Risk`. Weights are an initial engineering choice, not validated; configurable in Settings. Levels: low 0–29, medium 30–59, high 60–79, critical 80–100 (configurable).
- **Coordination:** pairs flagged in the same rounds; labelled "Correlated Anomaly" or "Potential Coordination" (≥3 shared rounds), always with a reason and round evidence.

## Features
Overview dashboard · Federated Clients (details, reversible quarantine/restore with confirmation) · Security Alerts (open → acknowledged → investigating → resolved) · Network Monitor · Model Analysis (incl. update-similarity heatmap) · Attack Graph (React Flow) · Forensics (investigations, notes, evidence timeline) · Training Rounds (simulation control) · Reports (7 types, PDF/CSV/JSON) · Settings (password, weights, thresholds, system/health) · JWT auth · audit log.

## Security notes
PBKDF2-SHA256 password hashing; JWT auth on all data endpoints; secrets only via environment (compose refuses to start without `POSTGRES_PASSWORD` and `JWT_SECRET`); CORS restricted to configured origins; backend runs as a non-root user. Without `JWT_SECRET` the API generates a random one per start (tokens then expire on restart).

## Known limitations
- **Flower is used as a client/aggregation library, not as a server.** Clients implement `flwr.client.NumPyClient` and aggregation uses `flwr.server.strategy.aggregate`, but rounds are driven in-process by our own loop (no gRPC server, no Ray simulation).
- **PyTorch is not used.** The local model is numpy logistic regression. I tried to add PyTorch in the build environment but its dependencies did not fit on disk, so nothing PyTorch-related was written or tested.
- Simulation can run synchronously, or in the background with Pause / Resume / Stop (take effect between rounds). The background runner's control state is in-memory, so it is single-process and lost on restart; round data is in the database.
- Real-time updates are 5-second polling, no WebSockets.
- Low-level detector thresholds (z-score 3, flag score 50, network flag 25) are code constants. Trust weights and risk thresholds are configurable and persisted.
- Coordination analysis is based on shared anomalies only; the similarity heatmap is displayed but not yet fed into the coordination graph. No client communication matrix. With one attacker the graph correctly shows no links.
- Login is rate-limited (5 failures / 5 min per IP+username, in-memory). Roles: `admin` (first user, seeded admin) can reset the simulation and change settings; other users are read/analyst only. No refresh tokens. Registration is closed after the first user when `ALLOW_REGISTRATION=false` (the Docker default); locally it defaults to open.
- The Docker files were validated by running their steps (migrations 0001 and 0002, seed, entrypoint, restart) against a local PostgreSQL 16, not by building the images, because Docker was unavailable in the build environment. Frontend has 17 Vitest tests (`npm test`) covering login, clients, alerts and simulation controls; charts, graph and reports pages are not covered.

## Roadmap
PyTorch model + full Flower server mode · WebSockets · feed similarity into the coordination graph · RBAC · frontend tests · rate limiting.

## Phase 7
Background simulation with pause/resume/stop, alert notes + open-investigation-from-alert, admin-only RBAC for reset/settings, login rate limiting, frontend tests. Run `alembic upgrade head` (migration 0003 adds `alert_notes`).
