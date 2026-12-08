# Changelog

## 0.1.0 — 2026-12-08

- First version: delete old tags from a CNCF distribution registry by
  `--keep-last`, `--older-than`, `--min-keep` and `--protect`; dry run by
  default; shared digests and tags of unknown age are kept; cosign companions
  follow their subject; basic auth; table or JSON output.
- `contrib/gc.sh` and a systemd timer for the garbage collection.
