# tagsweep

Delete old tags from a self-hosted Docker registry (CNCF distribution,
`registry:2` / `registry:3`, or Nexus Repository) so that the registry's
garbage collection can free the storage. Meant to run in CI right after a push.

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

## Nexus

Nexus keeps the old manifest when a tag is pushed again, e.g. when the same
commit is rebuilt: it is still pullable by digest, but no longer has a tag and
so does not show in `tags/list`. tagsweep finds these through the Nexus REST
API and lists them as `(untagged)` (`"tag": null` in JSON), with the time of
their last push or pull in the date column (`last_used` in JSON).

| Option | |
|---|---|
| `--untagged` | also delete untagged manifests (with `--delete`) |
| `--untagged-older-than DUR` | … once unused for this long (default `7d`) |
| `--nexus-url URL` | REST API, if not on the registry host |
| `--nexus-repository NAME` | Nexus repository, if it cannot be found |

- **Finding the REST API.** tagsweep tries `/service/rest` on the registry
  host and looks for the Docker hosted repository that contains the image. A
  registry reached through a connector port or a proxy that only forwards
  `/v2/` needs `--nexus-url https://nexus.example.org`. If the guess fails,
  tagsweep warns and carries on with tags only; if given options fail, it
  exits with 1.
- **Grace period.** Deployments that pin an image by digest
  (`app@sha256:…`) pull exactly such untagged manifests. Only those unused for
  `--untagged-older-than` are deleted; tagsweep itself never reads them
  through the registry API, so it does not keep them fresh.
- **Multi-arch.** The platform manifests of a tagged index are not untagged.
  While an untagged index stays, all untagged manifests of that repository
  stay with it.
- **Cost.** The REST API lists the whole Nexus repository ten assets per
  request. One run reads it once for all given repositories; for a large
  Nexus, run `--untagged` nightly rather than after every push.
- **Rights.** The user needs `nx-repository-view-docker-<repo>-browse`,
  `-read` and `-delete`.

Deleting frees nothing on disk yet. Schedule two Nexus tasks (Administration →
System → Tasks), e.g. nightly: **Docker – Delete unused manifests and images**,
then **Admin – Compact blob store** for the blob store of the repository.

## Where does the storage go?

`tagsweep usage` reads a registry and shows, per namespace, how much storage
it takes and what cleanup would free. It deletes nothing.

```console
$ tagsweep usage registry.example.org --depth 3
NAMESPACE               IMAGES  TAGS  UNTAGGED     SIZE  untagged  keep 10  keep 5  keep 1   >90d   >30d
com.example.vmp             12   480        35   61 GiB         -   38 GiB  47 GiB  58 GiB 22 GiB 41 GiB
com.example.portal           4    90         2  9.0 GiB         -  4.0 GiB 6.0 GiB 8.0 GiB  1 GiB  3 GiB
(shared by namespaces)                          4.0 GiB         -      0 B     0 B 1.0 GiB    0 B    0 B
(not used by any tag)                           3.3 GiB         -        -       -       -      -      -
total                       16   570        37   77 GiB         -   42 GiB  53 GiB  67 GiB 23 GiB 44 GiB
```

- A bare host analyses every repository in `/v2/_catalog`; repositories
  (`host/path`) limit it to those.
- Names are split at `/` and `.`: `com.example.vmp.app` lies in `com`,
  `com.example` and `com.example.vmp`. `--depth N` groups at level N; without
  it a tree with subtotals is shown.
- **Scenarios** are the columns after SIZE: `untagged`, `keep-last` 10/5/1 and
  `older-than` 90d/30d by default, or your own with `--scenario
  'keep-last=5,older-than=30d'` (repeatable). `--protect`, `--min-keep` and
  `--untagged-older-than` apply to all of them.
- **Shared layers** count as freed only when no remaining image in the whole
  registry uses them; layers used by several namespaces are in their own row.
- **Nexus.** Untagged manifests are counted but not read by default: reading
  one restarts its `--untagged-older-than` grace period. Their storage then
  shows only in `(not used by any tag)`, together with orphaned blobs.
  `--read-untagged` sizes them per namespace, at that price. The last line
  compares the repository's assets with its blob store on disk (when the
  user may read blob stores); the difference is other repositories and
  blobs waiting for *Compact blob store*.

`usage` reads every tagged manifest once (no layer downloads), and on Nexus
the whole asset list; on a large registry it takes a few minutes. `--json`
gives bytes.

## Connection

| Option | |
|---|---|
| `-u, --username` + `TAGSWEEP_PASSWORD` or `--password-stdin` | basic auth (htpasswd) |
| `--ca-cert FILE` | trust an additional (internal) CA |
| `--plain-http` | HTTP instead of HTTPS, e.g. a local test registry |
| `--insecure` | do not verify the certificate |
| `--jobs N` | parallel requests while reading (default 8) |
| `--json` | plan and result as JSON |

Token auth (`auth.token`) is not supported; Nexus with basic auth works. Exit codes: 0 success, 1 error, 2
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
