package scan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xilasec/xila-api/internal/cloudroute"
	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/scan"
)

// A VM finding in a Google Cloud project, as Security Command Center
// reports it.
func routeVMFinding(n, gcpProject, folder, cve string) string {
	res := "//compute.googleapis.com/projects/" + gcpProject + "/zones/us-central1-a/instances/vm-" + n
	folders := ""
	if folder != "" {
		folders = `,"folders":[{"resourceFolder":"folders/7","resourceFolderDisplayName":"` + folder + `"}]`
	}
	return `{"finding":{"canonicalName":"projects/1/sources/9/findings/v` + n + `","category":"SOFTWARE_VULNERABILITY",
	  "findingClass":"VULNERABILITY","severity":"HIGH","state":"ACTIVE","resourceName":"` + res + `",
	  "vulnerability":{"cve":{"id":"` + cve + `"},"offendingPackage":{"cpeUri":"cpe:/a:golang:go","packageName":"go","packageType":"GO_STDLIB","packageVersion":"1.23.1"}}},
	 "resource":{"name":"` + res + `","type":"google.compute.Instance","projectDisplayName":"` + gcpProject + `"` + folders + `}}`
}

// routeProjects seeds a router and three projects of one organization, and
// one project of another organization.
func routeProjects(t *testing.T, pool *pgxpool.Pool) (router, app, data, platform, foreign string) {
	t.Helper()
	ctx := context.Background()
	var team, otherTeam string
	if err := pool.QueryRow(ctx, `WITH o AS (INSERT INTO organizations (slug,name) VALUES ('o-rt','o') RETURNING id)
		INSERT INTO teams (org_id,slug,name) SELECT id,'t','t' FROM o RETURNING id`).Scan(&team); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `WITH o AS (INSERT INTO organizations (slug,name) VALUES ('o-rt2','o2') RETURNING id)
		INSERT INTO teams (org_id,slug,name) SELECT id,'t2','t2' FROM o RETURNING id`).Scan(&otherTeam); err != nil {
		t.Fatal(err)
	}
	mk := func(team, slug string) string {
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO projects (team_id, slug, name) VALUES ($1, $2, $2) RETURNING id`, team, slug).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	return mk(team, "cloud"), mk(team, "api"), mk(team, "data"), mk(team, "platform"), mk(otherTeam, "elsewhere")
}

func countFindings(t *testing.T, pool *pgxpool.Pool, projectID, cve string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM findings
		WHERE project_id = $1 AND $2 = ANY(cve) AND status IN ('open', 'confirmed')`, projectID, cve).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A router's export lands in the projects owning its resources: the image
// CI scans in "api" (by asset key), the VMs of a routed cloud project in
// "data", of a routed folder in "platform"; anything else stays in the
// router. Another organization's identical image never receives anything.
// A routed finding the next export no longer reports is closed where it
// lives.
func TestRouterFilesFindingsInOwningProjects(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := context.Background()
	routes := cloudroute.NewRepository(pool)
	svc := osSourceService(pool).WithRouting(routes)
	router, app, data, platform, foreign := routeProjects(t, pool)

	// CI scans build A of the image in "api", and the same image in another org.
	osIngest(t, svc, scan.IngestRequest{ProjectID: app, Scanner: "trivy"}, idTrivyReport("1.4", idDigestA))
	osIngest(t, svc, scan.IngestRequest{ProjectID: foreign, Scanner: "trivy"}, idTrivyReport("1.4", idDigestA))

	if err := routes.SetRouter(ctx, router, true); err != nil {
		t.Fatal(err)
	}
	for _, rt := range []cloudroute.Route{
		{RouterProjectID: router, Kind: cloudroute.KindGCPProject, Value: "acme-data", ProjectID: data},
		{RouterProjectID: router, Kind: cloudroute.KindGCPFolder, Value: "Platform", ProjectID: platform},
	} {
		if _, err := routes.Create(ctx, rt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := routes.Create(ctx, cloudroute.Route{RouterProjectID: router, Kind: cloudroute.KindGCPProject, Value: "x", ProjectID: foreign}); err == nil {
		t.Error("a route into another organization was accepted")
	}

	export := func(entries ...string) {
		osIngest(t, svc, scan.IngestRequest{ProjectID: router, Scanner: "gcp-scc"}, "["+strings.Join(entries, ",")+"]")
	}
	export(
		idSCCFinding("1", idDigestA, "2026-01-01T00:00:00Z", "CVE-2025-22871"),
		routeVMFinding("1", "acme-data", "", "CVE-2025-30001"),
		routeVMFinding("2", "acme-web", "platform", "CVE-2025-30002"),
		routeVMFinding("3", "acme-misc", "", "CVE-2025-30003"),
	)

	for _, c := range []struct {
		project, name, cve string
		want               int
	}{
		{app, "api", "CVE-2025-22871", 2}, // Trivy's and SCC's report (one visible)
		{router, "router", "CVE-2025-22871", 0},
		{foreign, "other org", "CVE-2025-22871", 1}, // its own Trivy report only
		{data, "data", "CVE-2025-30001", 1},
		{platform, "platform", "CVE-2025-30002", 1}, // folders match case-insensitively
		{router, "router", "CVE-2025-30003", 1},
		{router, "router", "CVE-2025-30001", 0},
	} {
		if got := countFindings(t, pool, c.project, c.cve); got != c.want {
			t.Errorf("%s: %s findings = %d, want %d", c.name, c.cve, got, c.want)
		}
	}
	if n := visible(t, pool, app, "CVE-2025-22871"); n != 1 {
		t.Errorf("api: %d visible CVE-2025-22871 findings, want 1 (SCC deduplicates with Trivy)", n)
	}
	var routed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM scans WHERE routed_from = $1`, router).Scan(&routed); err != nil || routed != 3 {
		t.Errorf("routed scans = %d (%v), want 3 (api, data, platform)", routed, err)
	}

	// The image is patched: the next export no longer reports it.
	export(
		routeVMFinding("1", "acme-data", "", "CVE-2025-30001"),
		routeVMFinding("2", "acme-web", "platform", "CVE-2025-30002"),
		routeVMFinding("3", "acme-misc", "", "CVE-2025-30003"),
	)
	var sccOpen int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE project_id = $1 AND scanner = 'gcp-scc'
		AND status IN ('open', 'confirmed')`, app).Scan(&sccOpen); err != nil || sccOpen != 0 {
		t.Errorf("api: %d open SCC findings after the fix (%v), want 0", sccOpen, err)
	}
	if got := countFindings(t, pool, data, "CVE-2025-30001"); got != 1 {
		t.Errorf("data after the second export: %d findings, want 1", got)
	}
}

// A project that isn't a router keeps its whole export, as before.
func TestNonRouterKeepsItsExport(t *testing.T) {
	pool := pgtest.Pool(t)
	svc := osSourceService(pool).WithRouting(cloudroute.NewRepository(pool))
	router, app, _, _, _ := routeProjects(t, pool)
	osIngest(t, svc, scan.IngestRequest{ProjectID: app, Scanner: "trivy"}, idTrivyReport("1.4", idDigestA))
	osIngest(t, svc, scan.IngestRequest{ProjectID: router, Scanner: "gcp-scc"},
		"["+idSCCFinding("1", idDigestA, "2026-01-01T00:00:00Z", "CVE-2025-22871")+"]")
	if got := countFindings(t, pool, router, "CVE-2025-22871"); got != 1 {
		t.Errorf("not a router: its own export has %d findings, want 1", got)
	}
}
