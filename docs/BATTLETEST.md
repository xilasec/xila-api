# Battle test: replaying real repository histories

Unit and integration tests prove that each mechanism works on the inputs we
wrote. The battle test checks what happens with the inputs real users send:
years of history from real repositories, scanned by real tools, uploaded in
commit order through the `xila` CLI as CI would. It found twenty-one problems
that no test covered. This page records how it works, what it found and what
changed.

## How it works

`scripts/battletest/` has two phases:

| Script | What it does |
|---|---|
| `scan.sh [--update-dbs] [target…]` | Clones each target in `targets.tsv`, samples evenly spaced first-parent commits and runs trivy, grype, osv-scanner, syft (SBOM), opengrep, gitleaks and checkov on each. Reports are cached in `$BT_WORK/reports` (default `~/.cache/xila-battletest`) and the run resumes where it stopped. Scanner databases stay frozen during a corpus scan so a DB refresh can't fake churn. |
| `replay.sh [target…]` | Builds Xila with the UI, starts it on a new database in the persistent `xila-bt-pg` Postgres container and uploads every commit's reports in order. After each commit it snapshots the project's findings from the database. Results go to `$BT_WORK/results/<run>`. |
| `report.sh [run-dir]` | For each project and commit: what the scanners reported, what Xila kept open after dedup, new / auto-closed / reopened, findings that flapped, signal coverage (EPSS, KEV, reachability, dedup keys) and the top 10 by priority. |
| `scan-images.sh` | Scans the image versions in `images.tsv` (alpine, nginx, node, python at 2–3 versions each) with trivy, grype and syft straight from the registry. `replay.sh` uploads each with `--asset <image>`. |
| `fetch-scc.sh <org>` / `--upload` | Fetches a capped, read-only sample of a GCP organization's Security Command Center findings (kept outside the repo, mode 700) and uploads it as a `gcp-scc` report. |
| `serve.sh [run]` / `--stop` / `--list` | Reopens any past run (UI and API on `:18473`) with the sign-in from its `instance.env`, to browse what Xila looks like after years of real data. |

The corpus has seven projects: NodeGoat, juice-shop, WebGoat, pygoat,
terragoat, gitea and paperless-ngx (85 commits, 2016–2026, npm, Maven, PyPI,
Go and Terraform).

A replay compresses years into minutes. Lifecycle (new, auto-close, reopen,
dedup, priority) is exercised faithfully; wall-clock SLA aging is not.

## What it found

| # | Problem | Fix |
|---|---|---|
| F1 | Fingerprints included the absolute file path that osv-scanner, ESLint, gosec, tfsec and others report. Rescanning the same commit from another directory closed 170 findings and opened 222 new ones. | Uploads carry `source_root`; `xila upload` sends the CI workspace or the enclosing git checkout by default (`--source-root` overrides). Absolute paths under it are stored relative to it. |
| F2 | A lockfile the scanner couldn't parse made Trivy and Grype silently report nothing for it, and Xila closed every finding in it as remediated. They reopened at the next readable commit with new SLA clocks (NodeGoat: 175 flapping findings). | Auto-close keeps a dependency finding open when its whole file vanished from the report while the version's current SBOM still lists that package at that version. |
| F3 | EPSS/KEV enrichment first ran 6 h after boot, and nothing stamped it at ingest, so priorities were severity-only and the KEV gate missed new KEVs. | Enrichment runs at startup. Ingest stamps KEV (stored catalogs) and EPSS (new `epss_scores` cache) with no network call. |
| F4 | Reachability never resolved for syft SBOMs: syft's declared root is the scanned directory, which has no edges. | When the declared root has no edges, the application root is inferred from the graph (or the graph's roots are taken as direct dependencies). |
| F5 | Advisories without a CVE (MAL-, GHSA-only) never deduplicated across tools. | Correlation key `adv|<advisory>|<package>`. |
| F6 | Paging the findings list repeated some rows and skipped others (pygoat: about 500 never returned). | Every sort order ends on `id`. |
| F7 | Maven packages are named `group:artifact` by Trivy/osv-scanner and `artifact` by Grype/Syft, so one CVE appeared twice. | The dedup key uses `group:artifact` from the purl. The formula is now one SQL function, `finding_correlation_key`. |
| F8 | Versionless purls (syft can't resolve Maven property versions) were sent to OSV, which returned every advisory the package ever had. | Versionless components are not sent to any advisory source. |
| F9 | A KEV high with EPSS 0.98 ranked below a non-KEV critical. | Instance-wide priority weights (Settings → Priority weights) and an **Exploited first** option, overridable per project. The shipped defaults are unchanged. |
| F10 | ENISA's KEV API returned 403 when the catalog was re-downloaded on every run. | A catalog synced in the last 30 minutes is reused. |
| F11 | The post-upload advisory match timed out on projects with SBOM history: advisories were fetched one by one, every run. Every match failed, so old findings were never re-evaluated. | Advisory details are fetched 8 at a time and cached between runs by OSV's `modified` time. |
| F12 | A SAST finding's identity included its line number. Code added above it closed the finding and opened a "new" one, losing its triage. | Parsers pass the tool's match id (`MatchKey`: Semgrep/Opengrep `extra.fingerprint`, SARIF `partialFingerprints`), which replaces the line in the fingerprint. Re-reports now also refresh `line` and `package_version`. |

### Container images and Security Command Center

| # | Problem | Fix |
|---|---|---|
| F13 | A project with several images had one auto-close scope: `xila upload --artifact` was silently ignored on scans and there was no way to name an image, so scanning one image closed every other image's findings. | Uploads name their asset by identifier (`asset` + `asset_type`, `xila upload --asset registry/team/api`), created on first use. Each asset is its own auto-close scope. |
| F14 | Trivy files OS-package findings under its Target, `api:1.4 (alpine 3.18.0)`: every rebuild with a new tag closed and recreated every finding of the image, losing triage. | OS-package findings are filed under the package type (`alpine`, `debian`); the Target stays in metadata. |
| F15 | The same CVE in two images of one project was one finding: dedup grouped by version and key only, so one image's exposure hid behind the other's. | The asset is part of a finding's identity (fingerprint) and of its dedup group. An asset-scoped scan adopts the matching asset-less (or pre-upgrade) finding instead of duplicating it, keeping its triage. |
| F16 | Reachability matched a finding against every image's SBOM in the project, so an image's finding could borrow another image's "direct runtime dependency". | A finding on an asset whose identifier names an SBOM artifact (`--asset` = `--artifact`) is matched against that SBOM only. |
| F17 | A Debian image's Trivy report is 63 MB (Grype 67 MB), over the 32 MB body limit. Worse, Fiber decompressed any `Content-Encoding: gzip` body on demand with **no limit**, so a small gzip bomb to any route, sign-in included, could exhaust memory. | One middleware decompresses gzip/deflate/br/zstd up front, capped by `HTTP_DECOMPRESSED_BODY_LIMIT_MB` (256), and refuses other encodings. `xila upload` gzips reports over 64 KB (63 MB → a few MB). |
| F18 | Security Command Center had no importer. | `gcp-scc` parser: CVE findings become one SCA/container finding per package keyed on the CVE (dedups with Trivy/Grype; the Go stdlib is `stdlib` as they name it), misconfigurations and threats become cloud findings keyed on the category at the resource (a Web Security Scanner finding at its page), INACTIVE skipped, MUTED carried as a risk acceptance. Checked locally against a real export (kept outside the repository) and repeated re-imports: unchanged export skipped, a finding gone from the export remediated, back again reopened. |
| F19 | Every SCC finding was project-level, so dedup grouped the same CVE across machines: a CVE on several VMs showed as one finding, the other machines hidden as its duplicates. | A parser that names each finding's resource (`SplitsAssets`, `metadata.cloud_resource`) splits its scans per asset without the upload asking: every VM, bucket or firewall is a `cloud_resource` asset, so each machine's exposure is its own finding. An existing project's findings are adopted onto their resources with their history. |
| F20 | SCC reports a CVE once per affected version on a VM (binaries built by two Go releases); the fold kept whichever came first in the export, so a re-import could flip the finding's version, fix and purl. | The entries are sorted before the fold (the kept one is the same on every export, its version, fix and purl together) and every affected version is kept in `metadata.package_versions`. |
| F21 | An SBOM upload to the 10-image project failed: reachability rescoring recomputed the current SBOMs per finding, 35.7 s for 12k findings, past the 30 s statement timeout. | `MatchInventory` is set-based (current SBOMs and each finding's eligible ones computed once, two equi-joins for purl and name): 0.37 s, identical results on all 12,032 findings. |
| F22 | About half of each image's CVEs hit several binary packages built from one source (libssl3 and libcrypto3 from openssl; busybox, busybox-binsh and ssl_client), each its own finding although one upgrade fixes them all. SCC names Debian and Ubuntu packages by source, so its findings never met Trivy's or Grype's. | OS findings key on the CVE plus the *source* package (migration 000139): Trivy's package list, Grype's upstream, SCC's Debian/Ubuntu name, else another report of the same package on the same asset. The same CVE in two source packages of one image (4 in ~10,500 across the ten images: nghttp2 and nginx for HTTP/2 rapid reset) stays two findings. |
| F23 | The first organization-wide Security Command Center pull into an empty install timed out in cross-tool dedup: the new findings had no statistics yet (autoanalyze hadn't run), so the election's joins of per-group counts back to their rows became nested loops over every pair of rows, seconds of work that passed the 30 s statement timeout once the machine was busy. The findings stayed ungrouped until the next ingest. | Election is window functions over the scoped rows (primary, group size and distinct scanners in one sort), with no join whose plan depends on statistics: milliseconds with or without them, and the same result row for row. |
| F24 | The Security Command Center connector failed with the server's own credentials when they were a person's (`gcloud auth application-default login`): Google bills such calls to a quota project and refuses them without one. | API calls carry `X-Goog-User-Project` from the credentials file's `quota_project_id`, or `GOOGLE_CLOUD_QUOTA_PROJECT`. Workload identity and service account keys need none. |
| F25 | A cluster's CI runners (one custom-resource object per job) became one workload asset each, and nothing removed a workload once it was gone: every pull of an organization running CI on Kubernetes added thousands of assets to the projects whose images the runners use. | A workload is named by its long-lived controller (Deployment, StatefulSet, DaemonSet, CronJob; a custom controller's pods are one workload per namespace). The connector records which relations and workload assets it made, and its next pull removes those that are gone, unless findings, scans or a person's relation hold them. |
| F26 | Component-policy evaluation of an image-heavy project timed out (45 s) once it shared an instance with other projects: most container-image components have no purl, and the "is this component vulnerable" lookup probed the purl index with the empty purl before its guard, matching every purl-less finding of the instance (SAST, IaC, secrets) for each component. | The purl match is `f.purl = NULLIF(c.purl, '')`, which means the same and probes nothing for an empty purl, in the four queries sharing the rule: 45.6 s to 1.0 s, identical rows. |

Image replay (10 image versions in one project): 0 failed uploads after F17,
no duplicate pointing across images, every closure confined to the upgraded
image, findings that survive an upgrade keep their identity, and trivy + grype
deduplicate inside each image (12,031 open rows → 11,042 primaries).

## Before and after

Full corpus, same cached reports, before (`20261130-232241`) and after the
fixes (`20261201-022955`, plus `20261201-030815` for F12):

| | Before | After |
|---|---|---|
| Failed uploads | 14 | 0 |
| NodeGoat flapping findings | 175 | 29 |
| SAST flapping (gitea / juice-shop / paperless-ngx) | 52 / 30 / 16 | 5 / 0 / 1 |
| Distinct SAST findings over the history (churn) | 1301 / 537 / 1039 | 541 / 294 / 339 |
| Reachability known on dependency findings | 0 everywhere | juice-shop 103/118, WebGoat 36/36, gitea 11/11, NodeGoat 52/198 |
| Findings with no dedup key (NodeGoat / pygoat) | 26 / 103 | 1 / 52 |
| paperless-ngx SBOM processing | 2–3 min, failing | ~35 s |

The open backlog shrank (gitea 705 → 379, paperless-ngx 500 → 227). The old
numbers were wrong: with every advisory match timing out (F11), `osv`
findings from early commits were never re-evaluated. For example, an open
finding on dompurify 3.2.7 remained after the current SBOM moved to 3.4.7.

## Known limits

- **Kernel headers in images (resolved by default, switchable).** Trivy
  reports every kernel CVE against `linux-libc-dev` (python:3.11.4-slim: 9,582
  of its 10,334 findings, and KEV kernel CVEs filled the top 10), although a
  container runs the host's kernel. Grype ignores kernel-header packages by
  default. Xila ships a built-in vulnerability policy, on by default
  (migration 000138, Settings → Vulnerability policies, "Kernel headers are
  not the running kernel"), that marks OS kernel-header packages
  (`linux-libc-dev`, `linux-headers-*`, `kernel-headers`) not affected, with
  the reason recorded. Turning it off reopens exactly what it set. On an
  existing install the startup sweep applies it (9,582 findings in about
  100 s); it adds about a third to the ingest of such an image (108 s → 144 s
  for 10k findings), since the policy engine writes per finding.
- **SBOM-derived findings land on the image only when its SBOM names it.**
  The advisory matcher (`osv`) and component policies (`policy`) file an
  SBOM's findings on the image asset its artifact (and digest) identifies, so
  they deduplicate with Trivy's and Grype's. An SBOM named after something
  that isn't an image the project scans keeps its findings on the project.
  Each artifact name is its own current snapshot, so name an image's SBOMs
  the same on every build (`xila upload --artifact`), not by tag.

- **Unpinned dependencies.** pygoat dropped Django's version pin
  (`Django` with no version) in one commit and pinned it again later. No tool
  can say which version is installed in between, so those findings close and
  reopen (215 in pygoat). The input changed, not Xila.
- **One-time identity changes on upgrade.** Findings whose identity changed
  (absolute paths under `source_root`, SAST findings with a tool match id) are
  recreated once on the first upload after upgrading.
- **No dependency graph, no reachability.** A `requirements.txt` project
  (pygoat) gives no graph, so its reachability stays unknown, which by design
  never discounts.

## Rerunning

```bash
scripts/battletest/scan.sh                # once; hours on a laptop, cached afterwards
scripts/battletest/replay.sh              # ~40 min for the whole corpus; or name targets
scripts/battletest/serve.sh               # browse the latest run at http://127.0.0.1:18473
```

Requirements and tool versions are in `scripts/battletest/README.md`. Runs
record the tool versions in `$BT_WORK/tools.txt`.
