#!/bin/sh
# Free the storage of deleted manifests in a docker compose registry.
#
# Usage: gc.sh [SERVICE]        (default service name: registry)
# Run it in the directory of the compose file, or set COMPOSE_FILE /
# COMPOSE_PROJECT_NAME.
#
# garbage-collect must not run while pushes are possible: a blob uploaded
# during the mark phase would be swept and the pushed image broken. So the
# registry is stopped, the collection runs in a one-off container with the
# same volumes and configuration, and the registry is started again — also
# when the collection fails.
set -eu

service="${1:-registry}"

docker compose stop "$service"
trap 'docker compose start "$service"' EXIT

# registry:3 keeps its config in /etc/distribution, registry:2 in
# /etc/docker/registry. REGISTRY_CONFIG overrides both.
docker compose run --rm --no-deps -T --entrypoint sh \
    -e REGISTRY_CONFIG="${REGISTRY_CONFIG:-}" "$service" -c '
        config="$REGISTRY_CONFIG"
        [ -n "$config" ] || for c in /etc/distribution/config.yml /etc/docker/registry/config.yml; do
            [ -f "$c" ] && config="$c" && break
        done
        exec registry garbage-collect --delete-untagged "$config"'
