#!/bin/sh
set -e

run_migrations=false

case "${HUNTER_RUN_MIGRATIONS:-auto}" in
  true|1|yes|on)
    run_migrations=true
    ;;
  auto)
    if [ "$1" = "uvicorn" ]; then
      run_migrations=true
    fi
    ;;
esac

if [ "$run_migrations" = "true" ]; then
  echo "[entrypoint] Running Alembic migrations..."
  alembic -c /app/backend/alembic.ini upgrade head
  echo "[entrypoint] Migrations complete."
fi

exec "$@"
