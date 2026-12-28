#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 /path/to/vibebreaker_YYYYMMDDTHHMMSSZ.sql.gz"
  exit 1
fi

BACKUP_FILE="$1"
COMPOSE_FILE="${COMPOSE_FILE:-/opt/vibebreaker/deploy/docker-compose.prod.yml}"
ENV_FILE="${ENV_FILE:-/opt/vibebreaker/deploy/.env.prod}"

if [[ ! -f "$BACKUP_FILE" ]]; then
  echo "Backup file not found: $BACKUP_FILE"
  exit 1
fi

read -r -p "Restore $BACKUP_FILE into production PostgreSQL? This overwrites current data (yes/no): " CONFIRM
if [[ "$CONFIRM" != "yes" ]]; then
  echo "Aborted."
  exit 0
fi

gunzip -c "$BACKUP_FILE" | docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" exec -T db \
  psql -U vibebreaker -d vibebreaker
echo "Restore complete."
