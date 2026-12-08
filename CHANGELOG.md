# Changelog

## 0.3.0 — 2026-12-08

- `tagsweep usage`: storage per namespace (names split at `/` and `.`,
  `--depth` or a tree) and what cleanup scenarios would free, side by side;
  layers shared between images and namespaces are counted once. On Nexus,
  untagged manifests are counted without being read unless
  `--read-untagged`, and the blob store size is shown.

## 0.2.0 — 2026-12-08

- Nexus: manifests left untagged by pushing a tag again are listed through the
  Nexus REST API and deleted with `--untagged` once unused for
  `--untagged-older-than` (default 7d). REST API and repository are found
  automatically or given with `--nexus-url` / `--nexus-repository`.
- JSON: `tag` is `null` for untagged manifests, which carry `last_used`.

## 0.1.0 — 2026-12-08

- First version: delete old tags from a CNCF distribution registry by
  `--keep-last`, `--older-than`, `--min-keep` and `--protect`; dry run by
  default; shared digests and tags of unknown age are kept; cosign companions
  follow their subject; basic auth; table or JSON output.
- `contrib/gc.sh` and a systemd timer for the garbage collection.
