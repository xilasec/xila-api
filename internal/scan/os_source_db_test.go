package scan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xilasec/xila-api/internal/asset"
	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/project"
	"github.com/xilasec/xila-api/internal/scan"
	"github.com/xilasec/xila-api/internal/scanner"
)

// An image's Trivy report: openssl's two binaries share a CVE (one fix), and
// HTTP/2 rapid reset hits two different source packages (two fixes).
const osTrivyReport = `{"ArtifactName":"registry.example/team/api:1.4","ArtifactType":"container_image",
 "Metadata":{"OS":{"Family":"alpine","Name":"3.20.3"}},
 "Results":[{"Target":"registry.example/team/api:1.4 (alpine 3.20.3)","Class":"os-pkgs","Type":"alpine",
  "Packages":[
   {"ID":"libssl3@3.3.2-r0","Name":"libssl3","SrcName":"openssl"},
   {"ID":"libcrypto3@3.3.2-r0","Name":"libcrypto3","SrcName":"openssl"},
   {"ID":"nghttp2-libs@1.62.1-r0","Name":"nghttp2-libs","SrcName":"nghttp2"},
   {"ID":"nginx@1.27.2-r0","Name":"nginx","SrcName":"nginx"}],
  "Vulnerabilities":[
   {"VulnerabilityID":"CVE-2024-12797","PkgID":"libssl3@3.3.2-r0","PkgName":"libssl3","InstalledVersion":"3.3.2-r0","Severity":"HIGH",
    "PkgIdentifier":{"PURL":"pkg:apk/alpine/libssl3@3.3.2-r0?distro=3.20.3"}},
   {"VulnerabilityID":"CVE-2024-12797","PkgID":"libcrypto3@3.3.2-r0","PkgName":"libcrypto3","InstalledVersion":"3.3.2-r0","Severity":"HIGH",
    "PkgIdentifier":{"PURL":"pkg:apk/alpine/libcrypto3@3.3.2-r0?distro=3.20.3"}},
   {"VulnerabilityID":"CVE-2023-44487","PkgID":"nghttp2-libs@1.62.1-r0","PkgName":"nghttp2-libs","InstalledVersion":"1.62.1-r0","Severity":"HIGH",
    "PkgIdentifier":{"PURL":"pkg:apk/alpine/nghttp2-libs@1.62.1-r0?distro=3.20.3"}},
   {"VulnerabilityID":"CVE-2023-44487","PkgID":"nginx@1.27.2-r0","PkgName":"nginx","InstalledVersion":"1.27.2-r0","Severity":"HIGH",
    "PkgIdentifier":{"PURL":"pkg:apk/alpine/nginx@1.27.2-r0?distro=3.20.3"}}]}]}`

// Grype on the same image names libssl3's source as its upstream.
const osGrypeReport = `{"source":{"type":"image","target":{"userInput":"registry.example/team/api:1.4"}},"distro":{"name":"alpine","version":"3.20.3"},
 "matches":[{"vulnerability":{"id":"CVE-2024-12797","severity":"High"},
  "artifact":{"name":"libssl3","version":"3.3.2-r0","type":"apk","purl":"pkg:apk/alpine/libssl3@3.3.2-r0?upstream=openssl",
   "upstreams":[{"name":"openssl"}],"locations":[{"path":"/lib/apk/db/installed"}]}}]}`

// SCC reports an openssl CVE on a RHEL VM once per binary package, by
// binary name; Grype on the same machine names their source.
const (
	osVM        = "//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/app-1"
	osSCCReport = `[` +
		`{"finding":{"canonicalName":"projects/1/sources/2/findings/k1","category":"OS_VULNERABILITY","findingClass":"VULNERABILITY","severity":"HIGH","state":"ACTIVE",
		  "resourceName":"` + osVM + `","vulnerability":{"cve":{"id":"CVE-2025-21001"},
		  "offendingPackage":{"cpeUri":"cpe:/o:redhat:enterprise_linux:9","packageName":"openssl-libs","packageType":"OS","packageVersion":"1:3.0.7-27.el9"}}},
		 "resource":{"name":"` + osVM + `","type":"google.compute.Instance"}},` +
		`{"finding":{"canonicalName":"projects/1/sources/2/findings/k2","category":"OS_VULNERABILITY","findingClass":"VULNERABILITY","severity":"HIGH","state":"ACTIVE",
		  "resourceName":"` + osVM + `","vulnerability":{"cve":{"id":"CVE-2025-21001"},
		  "offendingPackage":{"cpeUri":"cpe:/o:redhat:enterprise_linux:9","packageName":"openssl","packageType":"OS","packageVersion":"1:3.0.7-27.el9"}}},
		 "resource":{"name":"` + osVM + `","type":"google.compute.Instance"}}]`
	osGrypeVMReport = `{"source":{"type":"directory","target":"/"},"distro":{"name":"redhat","version":"9"},"matches":[
		{"vulnerability":{"id":"CVE-2025-21001","severity":"High"},
		 "artifact":{"name":"openssl-libs","version":"1:3.0.7-27.el9","type":"rpm","purl":"pkg:rpm/redhat/openssl-libs@1:3.0.7-27.el9?upstream=openssl",
		  "upstreams":[{"name":"openssl"}],"locations":[{"path":"/var/lib/rpm/rpmdb.sqlite"}]}},
		{"vulnerability":{"id":"CVE-2025-21001","severity":"High"},
		 "artifact":{"name":"openssl","version":"1:3.0.7-27.el9","type":"rpm","purl":"pkg:rpm/redhat/openssl@1:3.0.7-27.el9?upstream=openssl",
		  "upstreams":[{"name":"openssl"}],"locations":[{"path":"/var/lib/rpm/rpmdb.sqlite"}]}}]}`
)

func osSourceService(pool *pgxpool.Pool) *scan.Service {
	return scan.NewService(scan.NewRepository(pool), finding.NewRepository(pool), project.NewRepository(pool),
		scanner.NewRegistry(scanner.NewTrivy(), scanner.NewGrype(), scanner.NewGCPSCC()), nil, nil, nil).
		WithAssets(asset.NewRepository(pool))
}

func osSourceProject(t *testing.T, pool *pgxpool.Pool, slug string) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(), `
		WITH o AS (INSERT INTO organizations (slug,name) VALUES ($1,'o') RETURNING id),
		     tm AS (INSERT INTO teams (org_id,slug,name) SELECT id,'t','t' FROM o RETURNING id)
		INSERT INTO projects (team_id, slug, name) SELECT id,'p','p' FROM tm RETURNING id`, slug).Scan(&id); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	return id
}

// visible counts a CVE's findings the backlog shows: open, not a duplicate.
func visible(t *testing.T, pool *pgxpool.Pool, projectID, cve string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM findings
		WHERE project_id = $1 AND $2 = ANY(cve) AND duplicate_of IS NULL AND status IN ('open', 'confirmed')`,
		projectID, cve).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func osIngest(t *testing.T, svc *scan.Service, req scan.IngestRequest, report string) {
	t.Helper()
	req.CloseMissing = true
	if _, err := svc.Ingest(context.Background(), req, strings.NewReader(report)); err != nil {
		t.Fatalf("ingest %s: %v", req.Scanner, err)
	}
}

// One image: Trivy's two openssl binaries and Grype's report of one of them
// are one finding; the same CVE in two source packages stays two.
func TestOSFindingsDeduplicateBySourcePackage(t *testing.T) {
	pool := pgtest.Pool(t)
	svc := osSourceService(pool)
	pid := osSourceProject(t, pool, "o-os1")
	img := scan.IngestRequest{ProjectID: pid, Asset: "registry.example/team/api", AssetType: domain.AssetContainerImage}

	img.Scanner = "trivy"
	osIngest(t, svc, img, osTrivyReport)
	if n := visible(t, pool, pid, "CVE-2024-12797"); n != 1 {
		t.Errorf("CVE-2024-12797 after Trivy: %d visible findings, want 1 (libssl3 and libcrypto3 are both openssl)", n)
	}
	img.Scanner = "grype"
	osIngest(t, svc, img, osGrypeReport)
	if n := visible(t, pool, pid, "CVE-2024-12797"); n != 1 {
		t.Errorf("CVE-2024-12797 after Grype: %d visible findings, want 1", n)
	}
	if n := visible(t, pool, pid, "CVE-2023-44487"); n != 2 {
		t.Errorf("CVE-2023-44487: %d visible findings, want 2 (nghttp2 and nginx are two fixes)", n)
	}
}

// SCC names RPM packages by binary and no source; a scan of the same machine
// that names the source joins them, whichever arrives first. The machine
// scan names the VM by its internal hostname, SCC by its resource name: both
// are the same instance, so the same asset.
func TestOSSourceFromAnotherReportOnTheAsset(t *testing.T) {
	for name, sccFirst := range map[string]bool{"scc first": true, "grype first": false} {
		t.Run(name, func(t *testing.T) {
			pool := pgtest.Pool(t)
			svc := osSourceService(pool)
			pid := osSourceProject(t, pool, "o-os2")
			scc := func() {
				osIngest(t, svc, scan.IngestRequest{ProjectID: pid, Scanner: "gcp-scc"}, osSCCReport)
			}
			grype := func() {
				osIngest(t, svc, scan.IngestRequest{ProjectID: pid, Scanner: "grype",
					Asset: "app-1.us-central1-a.c.acme-prod.internal", AssetType: domain.AssetHost}, osGrypeVMReport)
			}
			if sccFirst {
				scc()
				if n := visible(t, pool, pid, "CVE-2025-21001"); n != 2 {
					t.Fatalf("SCC alone: %d visible findings, want 2 (no source named yet)", n)
				}
				grype()
			} else {
				grype()
				scc()
			}
			if n := visible(t, pool, pid, "CVE-2025-21001"); n != 1 {
				t.Errorf("SCC + Grype: %d visible findings, want 1 (every report is openssl)", n)
			}
			var assets int
			if err := pool.QueryRow(context.Background(), `SELECT count(DISTINCT asset_id) FROM findings WHERE project_id = $1`, pid).Scan(&assets); err != nil {
				t.Fatal(err)
			}
			if assets != 1 {
				t.Errorf("findings on %d assets, want 1 (hostname and resource name are one instance)", assets)
			}
		})
	}
}
