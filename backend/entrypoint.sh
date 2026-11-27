#!/bin/sh
set -e
echo "[entrypoint] applying database migrations"
alembic upgrade head
if [ "$SEED_DEMO" = "true" ]; then
  echo "[entrypoint] seeding demo data (no-op if data exists)"
  python -m app.seed
fi
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
