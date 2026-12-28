#!/usr/bin/env bash
set -euo pipefail

# Daily PostgreSQL backup with 7-day retention (matches 7-day scan deletion policy).
BACKUP_DIR="${BACKUP_DIR:-/var/backups/vibebreaker}"
COMPOSE_FILE="${COMPOSE_FILE:-/opt/vibebreaker/deploy/docker-compose.prod.yml}"
ENV_FILE="${ENV_FILE:-/opt/vibebreaker/deploy/.env.prod}"
RETENTION_DAYS=7

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${BACKUP_DIR}/vibebreaker_${TS}.sql.gz"

docker compose -f "$COMPOSE_FILE" --env-file "$ENV_FILE" exec -T db \
  pg_dump -U vibebreaker vibebreaker | gzip > "$OUT"

chmod 600 "$OUT"
find "$BACKUP_DIR" -name "vibebreaker_*.sql.gz" -mtime +"$RETENTION_DAYS" -delete
echo "Backup created: $OUT"
