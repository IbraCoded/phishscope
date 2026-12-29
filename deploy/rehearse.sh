#!/usr/bin/env bash
# Practise deploying and going back, on your own computer: deploy/rehearse.sh
#
# Uses the real deploy.sh, Compose file and image, with an empty database of its own and
# made-up rows. It never touches the server or your development database.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
project="phishscope-rehearsal-$$"
image=ghcr.io/ibracoded/phishscope
DOCKER="$(command -v docker)"
export DOCKER work project
tags=()
first="" second="" third="" broken="" # commits, filled in by version()

clean_up() {
  if [[ -f "$work/server/deploy/.env" ]]; then
    IMAGE_TAG=none compose down --volumes --timeout 2 > /dev/null 2>&1 || true
  fi
  for tag in "${tags[@]}"; do "$DOCKER" rmi --force "$image:$tag" > /dev/null 2>&1 || true; done
  rm -rf "$work"
}
trap clean_up EXIT

# --- A stand-in for the server --------------------------------------------------

# The collector opens live scam pages, so it must never run here. It and the bot only sleep,
# and no container can reach the internet.
cat > "$work/rehearsal.yml" << 'YAML'
services:
  bot: { command: [sleep, infinity], init: true }
  collector: { command: [sleep, infinity], init: true }
networks:
  default: { internal: true }
  edge: !override { internal: true }
YAML

# deploy.sh calls "docker". This adds the file above, and skips downloading images.
mkdir "$work/bin"
cat > "$work/bin/docker" << 'SHIM'
#!/usr/bin/env bash
[[ "$1 $2 $3" == "compose -f compose.prod.yml" ]] || { echo "unexpected: docker $*" >&2; exit 1; }
[[ "$4" == pull ]] && exit "${PULL_RESULT:-0}"
exec "$DOCKER" compose -p "$project" -f compose.prod.yml -f "$work/rehearsal.yml" "${@:4}"
SHIM
chmod +x "$work/bin/docker"
compose() { (cd "$work/server/deploy" && "$work/bin/docker" compose -f compose.prod.yml "$@"); }
sql() { compose exec -T postgres psql -U phishscope -d phishscope -qAtc "$1"; }

in_origin() { git -C "$work/origin" -c user.name=rehearsal -c user.email=rehearsal@example.com "$@"; }
git clone --quiet --config core.autocrlf=false "$repo" "$work/origin"
in_origin checkout --quiet -B main
cp "$repo"/deploy/*.{sh,yml} "$work/origin/deploy/" # what you're working on, committed or not
in_origin add deploy

# Each version is a commit on "main" and an image, like the real ones.
version() { # version <name> [migration file]
  in_origin commit --quiet --allow-empty --no-verify --no-gpg-sign -m "rehearsal: $1"
  local tag previous=""
  if ((${#tags[@]})); then previous="${tags[-1]}"; fi
  tag="$(in_origin rev-parse HEAD)"
  tags+=("$tag")
  if [[ -z "$previous" ]]; then
    "$DOCKER" build --quiet --tag "$image:$tag" "$work/origin/backend" > /dev/null
  else
    printf 'FROM %s:%s\nCOPY *.py /app/migrations/versions/\n' "$image" "$previous" > "$work/$1/Dockerfile"
    "$DOCKER" build --quiet --tag "$image:$tag" "$work/$1" > /dev/null
  fi
  printf -v "$1" %s "$tag"
}
migration() { # migration <version> <id> <id before it> <Python to run>
  mkdir "$work/$1"
  printf 'from alembic import op\nrevision = "%s"\ndown_revision = "%s"\ndef upgrade():\n    %s\n' \
    "$2" "$3" "$4" > "$work/$1/$2.py"
}

echo "Building the images. The first time takes a few minutes."
latest="$(sed -n "s/^revision: str = '\(.*\)'/\1/p" "$repo"/backend/migrations/versions/*.py | tail -1)"
version first
migration second rehearsal_2 "$latest" 'op.execute("CREATE TABLE added_second (id int)")'
version second
migration third rehearsal_3 rehearsal_2 'op.execute("CREATE TABLE added_third (id int)")'
version third
migration broken rehearsal_4 rehearsal_3 \
  'op.execute("CREATE TABLE half_done (id int)"); op.execute("SELECT * FROM no_such_table")'
version broken

git clone --quiet --config core.autocrlf=false "$work/origin" "$work/server"
cat > "$work/server/deploy/.env" << 'ENV'
POSTGRES_PASSWORD=rehearsal
PHISHSCOPE_DATABASE_URL=postgresql+asyncpg://phishscope:rehearsal@postgres:5432/phishscope
ENV
if IMAGE_TAG=none compose config | grep -E "phishscope\.(collector|bot)"; then
  echo "stopping: the real collector or bot would run" >&2
  exit 1
fi

# --- The rehearsal --------------------------------------------------------------

problems=0
check() { # check <what should be true> <expected> <actual>
  if [[ "$2" == "$3" ]]; then echo "  ok    $1"; else
    echo "  WRONG $1: expected '$2', got '$3'"
    problems=$((problems + 1))
  fi
}
deploy() { # deploy <commit> <works|refuses>
  local result=works
  (cd "$work/server" && env -u SSH_ORIGINAL_COMMAND PATH="$work/bin:$PATH" deploy/deploy.sh "$1") \
    > "$work/log" 2>&1 || result=refuses
  check "deploy.sh $2" "$2" "$result"
  if [[ "$result" != "$2" ]]; then sed 's/^/        /' "$work/log" | tail -5; fi
}
running() { # running <commit> <number of extra tables>
  local ready service
  ready="$(compose exec -T phishscope-web python -c \
    "import urllib.request as r; print(r.urlopen('http://localhost:8000/readyz', timeout=2).status)" 2>&1 | tail -1)" || true
  check "the website answers and reaches its database" 200 "$ready"
  for service in phishscope-web bot collector; do
    check "$service runs the right version" "$image:$1" \
      "$("$DOCKER" ps --filter "name=^$project-$service-" --format '{{.Image}}')"
  done
  check "the saved version is the one running" "$1" "$(sed -n 's/^IMAGE_TAG=//p' "$work/server/deploy/.env")"
  check "the files match the version running" "$1" "$(git -C "$work/server" rev-parse HEAD)"
  check "the rows are still there" "2 1" "$(sql "SELECT (SELECT count(*) FROM checks) || ' ' || (SELECT count(*) FROM samples)")"
  check "newer tables are left alone" "$2" "$(sql "SELECT count(*) FROM pg_tables WHERE tablename LIKE 'added_%'")"
}

echo "1. The first version, with a few made-up rows"
deploy "$first" works
sql "INSERT INTO checks (id, source, host, level, score, signals, rules_version)
     SELECT gen_random_uuid(), 'web', 'example.com', 0, 0, '{}', 'rehearsal' FROM generate_series(1, 2);
     INSERT INTO samples (url, final_url, registrable_domain, label, source, collected_at, fetch_status,
                          facts, signals, score, rules_version)
     VALUES ('https://example.com/', 'https://example.com/', 'example.com', 'benign', 'rehearsal', now(), 'ok',
             '{}', '{}', 0, 'rehearsal')"
running "$first" 0

echo "2. Two versions that each add a table"
deploy "$second" works
deploy "$third" works
running "$third" 2

echo "3. Back to the first version, on a server that has never saved DATABASE_TAG"
sed -i '/^DATABASE_TAG=/d' "$work/server/deploy/.env"
deploy "$first" works
running "$first" 2

echo "4. The same version again"
deploy "$first" works
running "$first" 2

echo "5. Forward, but only to the second version"
deploy "$second" works
running "$second" 2

echo "6. Forward to the third version"
deploy "$third" works
running "$third" 2

echo "7. A version whose database change fails"
deploy "$broken" refuses
running "$third" 2
check "the failed change left nothing behind" 0 "$(sql "SELECT count(*) FROM pg_tables WHERE tablename = 'half_done'")"

echo "8. A version that can't be downloaded"
PULL_RESULT=1 deploy "$broken" refuses
running "$third" 2

if ((problems)); then
  echo "$problems problem(s)"
  exit 1
fi
echo "All good"
