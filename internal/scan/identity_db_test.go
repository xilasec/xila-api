package scan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/scan"
)

const (
	idDigestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idDigestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idRepo    = "us-east1-docker.pkg.dev/acme-prod/apps/api"
)

// A CI image scan of build A of the image: a Go standard library CVE.
func idTrivyReport(tag, digest string) string {
	return `{"ArtifactName":"` + idRepo + `:` + tag + `","ArtifactType":"container_image",
	 "Metadata":{"OS":{"Family":"debian","Name":"12"},"RepoDigests":["` + idRepo + `@` + digest + `"]},
	 "Results":[{"Target":"app","Class":"lang-pkgs","Type":"gobinary","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2025-22871","PkgName":"stdlib","InstalledVersion":"v1.23.1","Severity":"HIGH",
	   "PkgIdentifier":{"PURL":"pkg:golang/stdlib@v1.23.1"}}]}]}`
}

// A Security Command Center finding about one build of the image.
func idSCCFinding(n, digest, eventTime, cve string) string {
	res := "//artifactregistry.googleapis.com/projects/acme-prod/locations/us-east1/repositories/apps/dockerImages/api@" + digest
	return `{"finding":{"canonicalName":"projects/1/sources/9/findings/i` + n + `","category":"CONTAINER_IMAGE_VULNERABILITY",
	  "findingClass":"VULNERABILITY","severity":"HIGH","state":"ACTIVE","eventTime":"` + eventTime + `","resourceName":"` + res + `",
	  "vulnerability":{"cve":{"id":"` + cve + `"},"offendingPackage":{"cpeUri":"cpe:/a:golang:go","packageName":"go","packageType":"GO_STDLIB","packageVersion":"1.23.1"}}},
	 "resource":{"name":"` + res + `","type":"google.artifactregistry.DockerImage"}}`
}

func imageAssets(t *testing.T, pool *pgxpool.Pool, projectID string) (ids []string, current [][]string) {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT id::text, identifier, current_digests FROM assets
		WHERE project_id = $1 AND type = 'container_image' ORDER BY created_at`, projectID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, ident string
		var d []string
		if err := rows.Scan(&id, &ident, &d); err != nil {
			t.Fatal(err)
		}
		if ident != idRepo {
			t.Errorf("image asset identifier = %q, want %q", ident, idRepo)
		}
		ids, current = append(ids, id), append(current, d)
	}
	return ids, current
}

// An image scan that names no asset files itself under its image: every tag
// of the image is one asset, whose current build is the latest scan's.
func TestImageScanFindsItsAsset(t *testing.T) {
	pool := pgtest.Pool(t)
	svc := osSourceService(pool)
	pid := osSourceProject(t, pool, "o-id1")

	sc, err := svc.Ingest(context.Background(), scan.IngestRequest{ProjectID: pid, Scanner: "trivy", CloseMissing: true},
		strings.NewReader(idTrivyReport("1.4", idDigestA)))
	if err != nil {
		t.Fatal(err)
	}
	ids, current := imageAssets(t, pool, pid)
	if len(ids) != 1 || sc.AssetID == nil || *sc.AssetID != ids[0] || len(current[0]) != 1 || current[0][0] != idDigestA {
		t.Fatalf("after 1.4: assets %v (current %v), scan asset %v", ids, current, sc.AssetID)
	}
	var stored *string
	if err := pool.QueryRow(context.Background(), `SELECT asset_id::text FROM scans WHERE id = $1`, sc.ID).Scan(&stored); err != nil || stored == nil || *stored != ids[0] {
		t.Fatalf("stored scan asset = %v (%v), want %s", stored, err, ids[0])
	}

	osIngest(t, svc, scan.IngestRequest{ProjectID: pid, Scanner: "trivy"}, idTrivyReport("1.5", idDigestB))
	ids2, current2 := imageAssets(t, pool, pid)
	if len(ids2) != 1 || ids2[0] != ids[0] || len(current2[0]) != 1 || current2[0][0] != idDigestB {
		t.Errorf("after 1.5: assets %v (current %v), want the same asset at build B", ids2, current2)
	}
	if n := visible(t, pool, pid, "CVE-2025-22871"); n != 1 {
		t.Errorf("CVE-2025-22871: %d visible findings, want 1 (one image)", n)
	}
}

// A registry's report of the image lands on the asset the CI scan filed
// under and deduplicates with it; its report of an older build the registry
// still holds is not recorded.
func TestRegistryReportLandsOnCIImage(t *testing.T) {
	pool := pgtest.Pool(t)
	svc := osSourceService(pool)
	pid := osSourceProject(t, pool, "o-id2")

	osIngest(t, svc, scan.IngestRequest{ProjectID: pid, Scanner: "trivy"}, idTrivyReport("1.4", idDigestA))
	// Build B is newer by the registry's clock, but A is what CI scanned last.
	osIngest(t, svc, scan.IngestRequest{ProjectID: pid, Scanner: "gcp-scc"}, `[`+
		idSCCFinding("1", idDigestA, "2026-01-01T00:00:00Z", "CVE-2025-22871")+`,`+
		idSCCFinding("2", idDigestB, "2026-02-01T00:00:00Z", "CVE-2025-61723")+`]`)

	ids, _ := imageAssets(t, pool, pid)
	if len(ids) != 1 {
		t.Fatalf("image assets = %v, want one (the registry's image is CI's)", ids)
	}
	if n := visible(t, pool, pid, "CVE-2025-22871"); n != 1 {
		t.Errorf("CVE-2025-22871: %d visible findings, want 1 (Trivy and SCC agree on build A)", n)
	}
	var onAsset, total int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FILTER (WHERE asset_id = $2), count(*) FROM findings
		WHERE project_id = $1 AND scanner = 'gcp-scc'`, pid, ids[0]).Scan(&onAsset, &total); err != nil {
		t.Fatal(err)
	}
	if onAsset != 1 || total != 1 {
		t.Errorf("SCC findings: %d on the image asset, %d in all; want 1 and 1 (build B is not current)", onAsset, total)
	}
	var path string
	if err := pool.QueryRow(context.Background(), `SELECT file_path FROM findings WHERE project_id = $1 AND scanner = 'gcp-scc'`, pid).Scan(&path); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(path, "sha256:") {
		t.Errorf("SCC finding located at %q: a build, so the next push would recreate it", path)
	}
}

// With no image scan of its own, the newest build in a registry's report is
// the one that counts.
func TestRegistryReportNewestBuild(t *testing.T) {
	pool := pgtest.Pool(t)
	svc := osSourceService(pool)
	pid := osSourceProject(t, pool, "o-id3")

	osIngest(t, svc, scan.IngestRequest{ProjectID: pid, Scanner: "gcp-scc"}, `[`+
		idSCCFinding("1", idDigestA, "2026-01-01T00:00:00Z", "CVE-2025-22871")+`,`+
		idSCCFinding("2", idDigestB, "2026-02-01T00:00:00Z", "CVE-2025-61723")+`]`)
	if n := visible(t, pool, pid, "CVE-2025-61723"); n != 1 {
		t.Errorf("newest build's CVE: %d visible findings, want 1", n)
	}
	if n := visible(t, pool, pid, "CVE-2025-22871"); n != 0 {
		t.Errorf("older build's CVE: %d visible findings, want 0", n)
	}
}
