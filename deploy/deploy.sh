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

previous="$(sed -n 's/^IMAGE_TAG=//p' .env)"
git checkout --quiet --detach "$commit" # so the Compose file always matches the image
sed -i '/^IMAGE_TAG=/d' .env
echo "IMAGE_TAG=${commit}" >> .env

compose() { docker compose -f compose.prod.yml "$@"; }
compose pull --quiet
if compose up -d --remove-orphans; then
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
