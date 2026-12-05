package vulnmatch_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xilasec/xila-api/internal/asset"
	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/project"
	"github.com/xilasec/xila-api/internal/sbom"
	"github.com/xilasec/xila-api/internal/scan"
	"github.com/xilasec/xila-api/internal/scanner"
	"github.com/xilasec/xila-api/internal/vulnmatch"
)

// An image's SBOM files its advisory findings on the image asset the image
// scanners use, so they deduplicate with theirs. The SBOM arrives first (no
// asset yet: its finding sits on the project and gets triaged); a Trivy scan
// of the same build then creates the image asset; the next match moves that
// same finding, triage intact, onto the image, where Trivy's report of the
// CVE and the advisory match collapse into one. An upgrade closes it there.
func TestSBOMFindingsLandOnTheImage(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := context.Background()
	sbomRepo := sbom.NewRepository(pool)
	findingRepo := finding.NewRepository(pool)
	scanRepo := scan.NewRepository(pool)
	ingest := scan.NewService(scanRepo, findingRepo, project.NewRepository(pool),
		scanner.NewRegistry(scanner.NewTrivy()), nil, nil, scanRepo).WithAssets(asset.NewRepository(pool))

	var projectID string
	if err := pool.QueryRow(ctx, `
		WITH o AS (INSERT INTO organizations (slug,name) VALUES ('o-sba','o') RETURNING id),
		     tm AS (INSERT INTO teams (org_id,slug,name) SELECT id,'t','t' FROM o RETURNING id)
		INSERT INTO projects (team_id, slug, name) SELECT id,'p','p' FROM tm RETURNING id`).Scan(&projectID); err != nil {
		t.Fatal(err)
	}
	const (
		repo   = "us-east1-docker.pkg.dev/acme-prod/apps/api"
		digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		purl   = "pkg:golang/stdlib@v1.23.1"
		cve    = "CVE-2025-22871"
	)
	var sbomID string
	if err := pool.QueryRow(ctx, `INSERT INTO sboms (project_id, artifact, version) VALUES ($1, $2, $3) RETURNING id`,
		projectID, repo+":1.4", digest).Scan(&sbomID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sbom_components (sbom_id, project_id, name, version, purl) VALUES ($1, $2, 'stdlib', 'v1.23.1', $3)`,
		sbomID, projectID, purl); err != nil {
		t.Fatal(err)
	}
	src := &stubSource{byPurl: map[string][]vulnmatch.Vuln{
		purl: {{ID: "GO-2025-3563", Summary: "request smuggling", Severity: domain.SeverityMedium, CVEs: []string{cve}, Fixed: "1.23.8"}},
	}}
	svc := vulnmatch.NewService(sbomRepo, ingest, src)
	if _, err := svc.Match(ctx); err != nil {
		t.Fatal(err)
	}
	var osvID string
	var osvAsset *string
	if err := pool.QueryRow(ctx, `SELECT id::text, asset_id::text FROM findings WHERE scanner = 'osv'`).Scan(&osvID, &osvAsset); err != nil {
		t.Fatal(err)
	}
	if osvAsset != nil {
		t.Fatalf("before any image scan the advisory finding is on asset %v, want none", *osvAsset)
	}
	if _, err := pool.Exec(ctx, `UPDATE findings SET status = 'confirmed' WHERE id = $1`, osvID); err != nil {
		t.Fatal(err)
	}

	report := `{"ArtifactName":"` + repo + `:1.4","ArtifactType":"container_image",
	 "Metadata":{"OS":{"Family":"debian","Name":"12"},"RepoDigests":["` + repo + `@` + digest + `"]},
	 "Results":[{"Target":"app","Class":"lang-pkgs","Type":"gobinary","Vulnerabilities":[
	  {"VulnerabilityID":"` + cve + `","PkgName":"stdlib","InstalledVersion":"v1.23.1","Severity":"MEDIUM",
	   "PkgIdentifier":{"PURL":"` + purl + `"}}]}]}`
	if _, err := ingest.Ingest(ctx, scan.IngestRequest{ProjectID: projectID, Scanner: "trivy", CloseMissing: true}, strings.NewReader(report)); err != nil {
		t.Fatal(err)
	}
	var imageID string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM assets WHERE project_id = $1 AND type = 'container_image'`, projectID).Scan(&imageID); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Match(ctx); err != nil {
		t.Fatal(err)
	}
	var linked *string
	if err := pool.QueryRow(ctx, `SELECT asset_id::text FROM sboms WHERE id = $1`, sbomID).Scan(&linked); err != nil || linked == nil || *linked != imageID {
		t.Fatalf("sbom asset = %v (%v), want the image %s", linked, err, imageID)
	}
	var status string
	if err := pool.QueryRow(ctx, `SELECT status, asset_id::text FROM findings WHERE scanner = 'osv'`).Scan(&status, &osvAsset); err != nil {
		t.Fatal(err)
	}
	var osvCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE scanner = 'osv'`).Scan(&osvCount); err != nil {
		t.Fatal(err)
	}
	if osvCount != 1 || osvAsset == nil || *osvAsset != imageID || status != "confirmed" {
		t.Fatalf("advisory findings = %d, asset %v, status %s; want the one finding moved onto the image, still confirmed", osvCount, osvAsset, status)
	}
	var primaries, keys int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE duplicate_of IS NULL), count(DISTINCT correlation_key)
		FROM findings WHERE $1 = ANY(cve)`, cve).Scan(&primaries, &keys); err != nil {
		t.Fatal(err)
	}
	if primaries != 1 || keys != 1 {
		t.Errorf("trivy + advisory reports of %s: %d primaries over %d keys, want one", cve, primaries, keys)
	}

	// The dependency is upgraded: no advisory any more, closed on the image.
	src.byPurl = map[string][]vulnmatch.Vuln{}
	if _, err := svc.Match(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM findings WHERE id = $1`, osvID).Scan(&status); err != nil || status != "remediated" {
		t.Errorf("after the upgrade the advisory finding is %q (%v), want remediated", status, err)
	}
}
