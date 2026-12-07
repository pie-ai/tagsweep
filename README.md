# tagsweep

Delete old tags from a self-hosted Docker registry (CNCF distribution,
`registry:2` / `registry:3`) so that `registry garbage-collect` can free the
storage. Meant to run in CI right after a push.

```console
$ tagsweep registry.example.org/team/app --keep-last 5 --protect '^v\d' --protect '^latest$'
TAG          DIGEST        CREATED           ACTION  REASON
latest       4f1c0b2e9a77  2026-12-07 09:12  keep    protected
sha-9e1f2c3  4f1c0b2e9a77  2026-12-07 09:12  keep    newest
...
sha-01ab7d4  77d0e3a1c2f9  2026-10-02 17:40  delete  expired
registry.example.org/team/app: 23 tags, 14 to delete (dry run, pass --delete), 9 kept
```

Nothing is deleted without `--delete`.

## Rules

| Option | Meaning |
|---|---|
| `--keep-last N` | keep the N newest tags that are not protected |
| `--older-than DUR` | only delete tags created longer ago than `DUR` (`30d`, `12h`, …) |
| `--min-keep N` | never leave fewer than N tags in the repository |
| `--protect REGEX` | never delete matching tags; repeatable |

At least one of `--keep-last` and `--older-than` is required. With both, a tag
must satisfy both to be deleted. Every option has a `TAGSWEEP_*` environment
variable (`TAGSWEEP_KEEP_LAST`, …).

- **Age** is the `created` date of the image config; for a multi-arch index,
  that of its first platform image. Tags whose date is missing or before 1980
  (reproducible builds set the epoch) are **never deleted** and reported as
  `unknown age`.
- **Shared digests.** The registry deletes by manifest digest, which removes
  every tag on it. A digest is only deleted when all of its tags are due — an
  old `sha-…` tag on the same digest as `latest` stays.
- **cosign** companions (`sha256-<digest>.sig/.att/.sbom`) do not count as
  tags. They are deleted with their subject, or when their subject is gone.

## In CI, after the push

The registry must be started with `REGISTRY_STORAGE_DELETE_ENABLED=true`.

GitLab:

```yaml
cleanup:
  stage: .post
  image: ghcr.io/pie-ai/tagsweep:latest
  resource_group: registry-cleanup
  script:
    - tagsweep "$CI_REGISTRY_IMAGE" --keep-last 10 --protect '^v' --protect '^latest$' --delete
  variables:
    TAGSWEEP_USERNAME: $REGISTRY_USER
    TAGSWEEP_PASSWORD: $REGISTRY_PASSWORD
```

GitHub Actions:

```yaml
  cleanup:
    needs: push
    runs-on: ubuntu-latest
    concurrency: registry-cleanup
    container: ghcr.io/pie-ai/tagsweep:latest
    steps:
      - run: tagsweep registry.example.org/team/app --keep-last 10 --protect '^v' --delete
        env:
          TAGSWEEP_USERNAME: ${{ secrets.REGISTRY_USER }}
          TAGSWEEP_PASSWORD: ${{ secrets.REGISTRY_PASSWORD }}
```

**Serialise cleanup and tag promotion** (`resource_group`, `concurrency`): the
registry has no conditional delete. If another job points a new tag at a digest
between tagsweep's planning and its delete, that tag goes too.

## Freeing the storage

Deleting manifests frees nothing on disk; `registry garbage-collect` does, and
it must not run while pushes are possible. [`contrib/gc.sh`](contrib/gc.sh)
stops the compose service, collects in a one-off container with the same
volumes, and starts it again:

```sh
cd /srv/registry && /usr/local/bin/tagsweep-gc registry
```

[`contrib/tagsweep-gc.service`](contrib/tagsweep-gc.service) and
[`.timer`](contrib/tagsweep-gc.timer) run it weekly. The registry is unavailable
for the seconds the collection takes. `--delete-untagged` also removes the
platform images of deleted multi-arch indexes.

## Connection

| Option | |
|---|---|
| `-u, --username` + `TAGSWEEP_PASSWORD` or `--password-stdin` | basic auth (htpasswd) |
| `--ca-cert FILE` | trust an additional (internal) CA |
| `--plain-http` | HTTP instead of HTTPS, e.g. a local test registry |
| `--insecure` | do not verify the certificate |
| `--jobs N` | parallel requests while reading (default 8) |
| `--json` | plan and result as JSON |

Token auth (`auth.token`) is not supported. Exit codes: 0 success, 1 error, 2
usage.

## Install

```sh
brew install pie-ai/tagsweep/tagsweep                # macOS, Linux
docker run --rm ghcr.io/pie-ai/tagsweep tagsweep -h  # container
cargo install tagsweep
```

apt (Debian, Ubuntu, Raspberry Pi):

```sh
curl -fsSL https://pie-ai.github.io/tagsweep/key.gpg \
  | sudo tee /etc/apt/keyrings/tagsweep.asc > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/tagsweep.asc] https://pie-ai.github.io/tagsweep stable main" \
  | sudo tee /etc/apt/sources.list.d/tagsweep.list
sudo apt update && sudo apt install tagsweep
```

dnf (Fedora, RHEL):

```sh
sudo curl -fsSLo /etc/yum.repos.d/tagsweep.repo https://pie-ai.github.io/tagsweep/tagsweep.repo
sudo dnf install tagsweep
```

Prebuilt, statically linked binaries for Linux (x86_64, aarch64, armv7) and
macOS are attached to every [release](https://github.com/pie-ai/tagsweep/releases).

## Development

```sh
cargo test        # unit tests + registry:3 via testcontainers (needs Docker)
e2e/run.sh        # real docker build/push, tagsweep, contrib/gc.sh
```

`TAGSWEEP_SKIP_DOCKER_TESTS=1` skips the registry tests. `e2e/run.sh` pushes to
`127.0.0.1:5055` over plain HTTP, which the Docker daemon allows unless its
`insecure-registries` setting has been overridden.

## License

MIT or Apache-2.0, at your option.
