#!/bin/sh
# End-to-end smoke test with real `docker build`/`docker push`, tagsweep and
# contrib/gc.sh against a throwaway compose registry. Cleans up after itself.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"
port="${E2E_PORT:-5055}"
# 127.0.0.1 rather than localhost: Docker treats 127.0.0.0/8 as an insecure
# registry by default, while the containerd image store insists on HTTPS for
# "localhost".
repo="127.0.0.1:$port/e2e/app"
export COMPOSE_FILE="$here/compose.yml" COMPOSE_PROJECT_NAME=tagsweep-e2e E2E_PORT="$port"

cleanup() {
    docker compose down -v --remove-orphans >/dev/null 2>&1 || true
    for i in 1 2 3 4 5 6; do docker image rm "$repo:build-$i" >/dev/null 2>&1 || true; done
    docker image rm "$repo:v1.0.0" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

(cd "$root" && cargo build --quiet)
tagsweep="$root/target/debug/tagsweep"

docker compose up -d --wait

tags() { curl -fsS "http://127.0.0.1:$port/v2/e2e/app/tags/list" | tr -d '"{}[] ' | sed 's/.*tags://' | tr ',' '\n' | sort | tr '\n' ' '; }
usage() { docker compose exec -T registry du -sk /var/lib/registry | cut -f1; }

echo "== push 6 builds"
for i in 1 2 3 4 5 6; do
    # A 256 KiB random layer each, so the collection has something to free.
    printf 'FROM busybox:musl\nRUN head -c 262144 /dev/urandom > /blob-%s\n' "$i" |
        docker build -q -t "$repo:build-$i" - >/dev/null
    docker push -q "$repo:build-$i" >/dev/null
    sleep 1
done
docker tag "$repo:build-1" "$repo:v1.0.0"
docker push -q "$repo:v1.0.0" >/dev/null
echo "tags: $(tags)"

echo "== dry run"
before="$(tags)"
"$tagsweep" "$repo" --plain-http --keep-last 2 --protect '^v'
[ "$(tags)" = "$before" ] || fail "dry run changed the registry"

echo "== delete"
"$tagsweep" "$repo" --plain-http --keep-last 2 --protect '^v' --delete
after="$(tags)"
echo "tags: $after"
# build-1 shares its digest with the protected v1.0.0 and must survive.
[ "$after" = "build-1 build-5 build-6 v1.0.0 " ] || fail "unexpected tags: $after"

echo "== garbage collect"
used_before="$(usage)"
"$root/contrib/gc.sh" registry
docker compose up -d --wait
used_after="$(usage)"
echo "storage: ${used_before} KiB -> ${used_after} KiB"
[ "$used_after" -lt "$used_before" ] || fail "garbage collection freed nothing"

# The surviving images must still be pullable.
docker image rm "$repo:build-6" >/dev/null
docker pull -q "$repo:build-6" >/dev/null || fail "build-6 no longer pullable"

echo "OK"
