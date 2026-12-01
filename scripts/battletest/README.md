# Battle test: real repositories, real scanners, replayed history

The unit, integration and scale tests prove each piece works on curated or
synthetic data. This harness checks the product's core claims (dedup,
auto-close, reopen, skip-unchanged, priority, reachability) against what real
scanners report on real codebases as they change over time.

It runs in two phases, so the expensive one runs once:

1. **`scan.sh`** checks out evenly spaced commits of each target in
   [`targets.tsv`](targets.tsv) and runs the real scanners on each one
   (trivy, grype, osv-scanner, syft SBOM, opengrep, gitleaks, checkov). The
   reports go to `$BT_WORK/reports/<target>/NN-<sha>/`. It can be resumed, and
   the sampled commits are frozen in `commits.tsv`. Scanner databases and
   opengrep rules are frozen for the whole corpus: a database refresh between
   two commits would look exactly like a lifecycle bug.
2. **`replay.sh`** starts a throwaway instance (a Postgres container plus a
   freshly built API), then uploads every commit's reports in history order
   with the `xila` CLI, as CI would. After each commit it snapshots every
   finding (all statuses, duplicates included). It finishes by running
   **`report.sh`**, which builds a per-commit lifecycle table and lists
   flapping findings and failed uploads.

Two more sources feed the same replay:

- **Container images.** `scan-images.sh` scans every image version in
  [`images.tsv`](images.tsv) with trivy, grype and syft straight from the
  registry (no pull, no daemon) into `reports/<project>/NN-<image>-<tag>/`.
  `replay.sh` uploads each scan with `--asset <image>` (the repository
  without the tag) and each SBOM with `--artifact <image> --artifact-version
  <tag>`, so each image is one asset with its own auto-close scope. With no
  target named, `replay.sh` replays `targets.tsv` and `images.tsv` both.
- **Security Command Center.** `fetch-scc.sh <org> [limit]` fetches a capped
  sample of a GCP organization's findings (read-only, a few of each class)
  into `$BT_WORK/scc/<org>/`: mode 700, never in the repository, because it
  is real data about real infrastructure. `fetch-scc.sh --upload <org>` loads
  it into the instance `XILA_URL` / `XILA_TOKEN` name as a `gcp-scc` report
  (for the one `serve.sh` started: `set -a; source ~/.cache/xila-battletest/serve.env; set +a`).

```bash
scripts/battletest/scan.sh --update-dbs          # all targets (hours; BT_JOBS=3 in parallel)
scripts/battletest/scan.sh nodegoat              # or one target
scripts/battletest/replay.sh                     # fresh instance, every scanned target
scripts/battletest/replay.sh --keep nodegoat     # leave the API up to explore the result in the UI
scripts/battletest/report.sh                     # re-render the latest run's report
```

Requirements: docker or podman, Go, jq, bc, openssl, and the scanners on
`PATH`. `BT_WORK` defaults to `~/.cache/xila-battletest`, outside the repository.

Limits: the replay compresses years of history into minutes. It exercises the
lifecycle faithfully but not wall-clock SLA aging. osv-scanner queries the
live OSV API, so its results are not frozen like the other databases.
