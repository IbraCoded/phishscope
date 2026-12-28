#!/usr/bin/env bash
# Runs on the server every night: encrypt the database and copy it to Cloudflare R2.
set -euo pipefail # without pipefail, a failed pg_dump would upload an empty "backup"
cd "$(dirname "$0")"
setting() { sed -n "s/^$1=//p" .env; }
recipient="$(setting BACKUP_AGE_RECIPIENT)"
remote="$(setting BACKUP_REMOTE)"
: "${recipient:?set BACKUP_AGE_RECIPIENT in .env}" "${remote:?set BACKUP_REMOTE in .env}"

docker compose -f compose.prod.yml exec -T postgres pg_dump -U phishscope -Fc phishscope \
  | age --recipient "$recipient" > latest.dump.age
rclone copyto latest.dump.age "${remote}/phishscope-$(date -u +%F).dump.age"

# Four nights fit in the free 10 GB until each backup reaches about 2 GB.
rclone delete "$remote" --include 'phishscope-*.dump.age' --min-age 4d
echo "backed up $(du -h latest.dump.age | cut -f1)"
