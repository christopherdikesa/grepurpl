#!/usr/bin/env sh
set -eu

if ! command -v docker >/dev/null 2>&1; then
  echo "docker CLI is required" >&2
  exit 1
fi

security_options="$(docker info --format '{{json .SecurityOptions}}')"
if ! printf '%s' "$security_options" | grep -Eiq 'name=rootless'; then
  echo "Refusing to start Grepurpl worker: selected Docker daemon is not rootless." >&2
  exit 1
fi

docker compose -f docker-compose.yml -f docker-compose.production-worker.yml config >/dev/null
exec docker compose -f docker-compose.yml -f docker-compose.production-worker.yml up --build worker
