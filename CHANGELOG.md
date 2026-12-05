# Changelog

## [0.2.0](https://github.com/xilasec/xila-api/compare/v0.1.1...v0.2.0) (2026-12-05)


### Features

* a repository project owns the images built from it ([#75](https://github.com/xilasec/xila-api/issues/75)) ([1708ba7](https://github.com/xilasec/xila-api/commit/1708ba75cbea63d7693bafcd7d98126b28e9d235))
* built-in policy that suppresses kernel-header CVEs by default ([#60](https://github.com/xilasec/xila-api/issues/60)) ([f0ddf71](https://github.com/xilasec/xila-api/commit/f0ddf7138727e9c41e81bf436221fecc5b4945cf))
* deduplicate OS package findings by source package ([#62](https://github.com/xilasec/xila-api/issues/62)) ([4d0ea2d](https://github.com/xilasec/xila-api/commit/4d0ea2d94e37766df8fe09058b96aebdd5511077))
* file images with their repository from build provenance ([#76](https://github.com/xilasec/xila-api/issues/76)) ([6b7cd8d](https://github.com/xilasec/xila-api/commit/6b7cd8d456894b9d942f4ec03ae0e2055426351d))
* file SBOM-derived findings on the image they describe ([#68](https://github.com/xilasec/xila-api/issues/68)) ([8c04a2d](https://github.com/xilasec/xila-api/commit/8c04a2d6cbf30b6f9147113a2ec4bcf53717230a))
* GKE workloads connector ties running image builds to scanned images ([#67](https://github.com/xilasec/xila-api/issues/67)) ([86f579e](https://github.com/xilasec/xila-api/commit/86f579e6517963ca8a1d4ab1f4e2544251dc189e))
* resolve assets by identity, so registry reports land on the image CI scanned ([#63](https://github.com/xilasec/xila-api/issues/63)) ([a1f7d40](https://github.com/xilasec/xila-api/commit/a1f7d40af29e2046ecaedc610223eba8eac5c13b))
* route an organization-wide cloud export to the projects owning its resources ([#65](https://github.com/xilasec/xila-api/issues/65)) ([fc757da](https://github.com/xilasec/xila-api/commit/fc757da4637f821fc8c0f936f465f389cbbf12b7))
* Security Command Center connector ([#66](https://github.com/xilasec/xila-api/issues/66)) ([90f9086](https://github.com/xilasec/xila-api/commit/90f90867fbe5edc95700a725e28691dab4526f11))
* show where each fix applies, and let truncated names be read in full ([#74](https://github.com/xilasec/xila-api/issues/74)) ([3faed5a](https://github.com/xilasec/xila-api/commit/3faed5a711f7287ae37365a48dfb72331ed704c2))


### Bug fixes

* battle-test findings, per-image findings, gcp-scc parser and capped upload decompression ([#59](https://github.com/xilasec/xila-api/issues/59)) ([2bb2b03](https://github.com/xilasec/xila-api/commit/2bb2b0345260fa98a70cb3783fcc33bf693069f6))
* **test:** compare the fastest of three rounds in the skip-unchanged timing test ([#57](https://github.com/xilasec/xila-api/issues/57)) ([6e7e095](https://github.com/xilasec/xila-api/commit/6e7e0957461e36237215891010ecd931222c45d9))
* **web:** show & instead of &amp; in two labels ([#77](https://github.com/xilasec/xila-api/issues/77)) ([fb0a1b3](https://github.com/xilasec/xila-api/commit/fb0a1b37a73f67d255d07d00f322529ba2bfff06))


### Performance

* **finding:** elect dedup primaries with window functions ([#64](https://github.com/xilasec/xila-api/issues/64)) ([f73cc17](https://github.com/xilasec/xila-api/commit/f73cc17a6e1223b6ebcfe6254417945b9ba45282))
* **sbom:** don't probe findings by an empty component purl ([#73](https://github.com/xilasec/xila-api/issues/73)) ([491d281](https://github.com/xilasec/xila-api/commit/491d281b6bfe6c20b780f98d66123e3da3a56656))
* **vulnpolicy:** batch policy writes ([#61](https://github.com/xilasec/xila-api/issues/61)) ([e6aebb1](https://github.com/xilasec/xila-api/commit/e6aebb1de3fff24a3bfec7ea84d25c3871860647))

## [0.1.1](https://github.com/xilasec/xila-api/compare/v0.1.0...v0.1.1) (2026-11-28)


### Bug fixes

* **ci:** a release build must start on the tag's commit ([#53](https://github.com/xilasec/xila-api/issues/53)) ([e3dbc85](https://github.com/xilasec/xila-api/commit/e3dbc8576e5dba8c03b3a374d1ac1a138c3f8524))
* **ci:** log the release job in to the registry; let a failed release be retried ([#51](https://github.com/xilasec/xila-api/issues/51)) ([d6a74dd](https://github.com/xilasec/xila-api/commit/d6a74dda6a2d179f0c2a486e30659a5ae25a1f26))
* **release:** pin every build image by digest; build releases without caches ([#54](https://github.com/xilasec/xila-api/issues/54)) ([be2e859](https://github.com/xilasec/xila-api/commit/be2e859eef84368b6416a5d206f0b468b8b667a2))

## 0.1.0 (2026-11-28)

The first release. Xila unifies scanner and SBOM output into deduplicated
findings with a lifecycle, exploit-aware priority, compliance posture and
cross-project rollups, in one Go binary with PostgreSQL.

### Highlights

* Ingestion: 60+ native scanner parsers plus SARIF and a no-code parser, CycloneDX (JSON and XML) and SPDX SBOMs, and pull connectors (Dependency-Track, DefectDojo, Snyk, GitHub, GitLab, Wiz, Tenable, AWS Security Hub, Microsoft Defender, Qualys, Trivy Operator).
* Findings: cross-tool deduplication, branches and versions, triage with structured VEX analysis, risk acceptances with approval and extensions, SLAs, and priority from severity, EPSS, KEV, exploit maturity, reachability and asset exposure.
* Supply chain: SBOM history with diff, dependency graph and vulnerability timeline; advisory matching (OSV, GitHub, a local mirror, private advisories, NVD by CPE); malicious-package detection; package freshness; license data and terms; component and vulnerability policies in CEL; VEX import and export; SBOMs kept as uploaded; third-party notices.
* Governance: compliance frameworks, the portfolio view, EU CRA Article 14 cases, CI security gates with PR comments and check runs, issue-tracker sync, notifications and an in-app inbox.
* Platform: organizations, teams, projects and roles, OIDC / SAML / LDAP single sign-on and SCIM, two-factor, service accounts with workload identity federation, the audit log, an MCP server for AI agents, and signed, immutable releases with provenance and SBOM attestations.

### Features since v0.1.0-rc.1

* M13: VEX analysis on triage and assessment approval per project ([#33](https://github.com/xilasec/xila-api/issues/33)), rule side actions and project-owned rules ([#34](https://github.com/xilasec/xila-api/issues/34)), internal components and private registries ([#35](https://github.com/xilasec/xila-api/issues/35)), notification events and stored gate state ([#36](https://github.com/xilasec/xila-api/issues/36)), idle session timeout and an MCP personal-data filter ([#37](https://github.com/xilasec/xila-api/issues/37)), issue-tracker comments, templates and webhooks ([#38](https://github.com/xilasec/xila-api/issues/38))
* Malicious packages and risk acceptance extensions ([#44](https://github.com/xilasec/xila-api/issues/44))
* SBOM originals, component attribution, license terms and notices ([#45](https://github.com/xilasec/xila-api/issues/45))
* Automatic, immutable releases with signed provenance and SBOM attestations ([#46](https://github.com/xilasec/xila-api/issues/46), [#48](https://github.com/xilasec/xila-api/issues/48))

### Bug fixes

* The database URL escapes its parts: a password containing `/`, `@`, `#` or `?` no longer breaks startup ([4f7418d](https://github.com/xilasec/xila-api/commit/4f7418d1ec654d68241ba55e3d9b5ffc84aebc9b))
* Path ids are copied, so a handler that hands one to a goroutine can't read another request's id (the race fixed in [#38](https://github.com/xilasec/xila-api/issues/38))
* The release workflow grants its security scans what they need ([#47](https://github.com/xilasec/xila-api/issues/47))
