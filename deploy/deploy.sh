#!/usr/bin/env bash
# Runs on the server. GitHub's SSH key can run this script and nothing else.
# By hand, to go back to an older version: deploy/deploy.sh <commit>
set -euo pipefail
cd "$(dirname "$0")"

commit="${SSH_ORIGINAL_COMMAND:-${1:-}}"
if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "refused: expected a 40-character commit" >&2
  exit 1
fi
git fetch --quiet origin main
if ! git merge-base --is-ancestor "$commit" origin/main; then
  echo "refused: that commit isn't on main" >&2
  exit 1
fi

setting() { sed -n "s/^$1=//p" .env; }
remember() {
  sed -i "/^$1=/d" .env
  echo "$1=$2" >> .env
}
compose() { IMAGE_TAG="$commit" docker compose -f compose.prod.yml "$@"; }

previous="$(setting IMAGE_TAG)"
# The version that last changed the database. It stays the same when we go back.
database="$(setting DATABASE_TAG)"
database="${database:-$previous}"

change_nothing() {
  echo "$1. Nothing was replaced." >&2
  if [[ -n "$previous" ]]; then git checkout --quiet --detach "$previous"; fi
  exit 1
}
git checkout --quiet --detach "$commit" # so the Compose file always matches the image
compose pull --quiet || change_nothing "Couldn't download that version"

if [[ -n "$database" && "$commit" != "$database" ]] && git merge-base --is-ancestor "$commit" "$database"; then
  # An older version doesn't recognise newer database changes, and would refuse to start.
  # It can run with them there, because we only add things first and remove them later.
  echo "Older than the database, so leaving the database as it is."
  mapfile -t services < <(compose config --services | grep -vx migrate)
  start=(up -d --no-deps --remove-orphans "${services[@]}")
else
  # Before replacing anything, so if this fails the site stays up.
  compose run --rm -T migrate < /dev/null || change_nothing "The database change failed"
  database="$commit"
  start=(up -d --remove-orphans)
fi

remember DATABASE_TAG "$database"
remember IMAGE_TAG "$commit"
if compose "${start[@]}"; then
  for _ in $(seq 1 30); do
    if compose exec -T phishscope-web python -c \
      "import urllib.request as r; r.urlopen('http://localhost:8000/readyz', timeout=2)" 2> /dev/null; then
      echo "deployed ${commit}"
      exit 0
    fi
    sleep 2
  done
fi
echo "It didn't start. The last log lines:" >&2
compose logs --tail 40 migrate phishscope-web >&2
if [[ -n "$previous" ]]; then echo "To go back: deploy/deploy.sh ${previous}" >&2; fi
exit 1
