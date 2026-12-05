package connector_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xilasec/xila-api/internal/asset"
	"github.com/xilasec/xila-api/internal/connector"
	"github.com/xilasec/xila-api/internal/deploy"
	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/project"
	"github.com/xilasec/xila-api/internal/scan"
	"github.com/xilasec/xila-api/internal/scanner"
	"github.com/xilasec/xila-api/internal/secretbox"
)

const (
	gkeDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	gkeRepo   = "us-east1-docker.pkg.dev/acme-prod/apps/api"
	gkePrefix = "//container.googleapis.com/projects/acme-prod/locations/us-central1/clusters/main/k8s/namespaces/shop/"
)

// fakeCAI is Google's token endpoint and Cloud Asset Inventory's ListAssets,
// serving the api Deployment behind a LoadBalancer while running is set.
func newFakeCAI(t *testing.T) (*httptest.Server, *atomic.Bool) {
	t.Helper()
	running := &atomic.Bool{}
	running.Store(true)
	asset := func(kind, name string, data any) map[string]any {
		b, _ := json.Marshal(data)
		return map[string]any{"name": gkePrefix + name, "assetType": kind, "resource": map[string]any{"data": json.RawMessage(b)}}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"cai-test-token","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer cai-test-token" || r.URL.Path != "/v1/organizations/123/assets" ||
			r.URL.Query().Get("contentType") != "RESOURCE" || len(r.URL.Query()["assetTypes"]) != 3 {
			http.Error(w, "unexpected request "+r.URL.String(), http.StatusBadRequest)
			return
		}
		assets := []any{}
		if running.Load() {
			labels := map[string]string{"app": "api", "pod-template-hash": "7d9f8"}
			assets = append(assets,
				asset("k8s.io/Pod", "pods/api-7d9f8-x1", map[string]any{
					"metadata": map[string]any{"name": "api-7d9f8-x1", "labels": labels,
						"ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "api-7d9f8"}}},
					"status": map[string]any{"containerStatuses": []map[string]string{{"image": gkeRepo + ":1.4", "imageID": gkeRepo + "@" + gkeDigest}}}}),
				asset("k8s.io/Service", "services/api", map[string]any{
					"metadata": map[string]any{"name": "api"}, "spec": map[string]any{"type": "LoadBalancer", "selector": map[string]string{"app": "api"}}}))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"assets": assets})
	}))
	t.Cleanup(srv.Close)
	return srv, running
}

func gkeTrivyReport() string {
	return `{"ArtifactName":"` + gkeRepo + `:1.4","ArtifactType":"container_image",
	 "Metadata":{"OS":{"Family":"debian","Name":"12"},"RepoDigests":["` + gkeRepo + `@` + gkeDigest + `"]},
	 "Results":[{"Target":"app","Class":"lang-pkgs","Type":"gobinary","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2025-22871","PkgName":"stdlib","InstalledVersion":"v1.23.1","Severity":"MEDIUM",
	   "PkgIdentifier":{"PURL":"pkg:golang/stdlib@v1.23.1"}}]}]}`
}

// A pull of the organization's clusters records, on the image the api
// project scans: the build running (deployed_digests), a kubernetes asset
// for the Deployment the image is deployed_as, and the LoadBalancer's
// exposure, which re-ranks the image's findings. Another organization's copy
// of the image is untouched. When the Deployment is gone, the next pull
// clears the running build and removes the workload asset it created; a
// relation a person made stays.
func TestGKEWorkloadsPull(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := context.Background()
	cipher, err := secretbox.NewKeyring(bytes.Repeat([]byte{9}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	repo := connector.NewRepository(pool)
	findings := finding.NewRepository(pool)
	assets := asset.NewRepository(pool)
	scans := scan.NewRepository(pool)
	ingest := scan.NewService(scans, findings, project.NewRepository(pool), scanner.NewRegistry(scanner.NewTrivy()), nil, nil, scans).
		WithAssets(assets)
	svc := connector.NewService(repo, ingest, cipher).WithInventory(deploy.NewService(pool, assets, findings))

	var team, otherTeam string
	if err := pool.QueryRow(ctx, `WITH o AS (INSERT INTO organizations (slug,name) VALUES ('o-gke','o') RETURNING id)
		INSERT INTO teams (org_id,slug,name) SELECT id,'t-gke','t' FROM o RETURNING id`).Scan(&team); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `WITH o AS (INSERT INTO organizations (slug,name) VALUES ('o-gke2','o') RETURNING id)
		INSERT INTO teams (org_id,slug,name) SELECT id,'t-gke2','t' FROM o RETURNING id`).Scan(&otherTeam); err != nil {
		t.Fatal(err)
	}
	mk := func(team, slug string) string {
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO projects (team_id, slug, name) VALUES ($1, $2, $2) RETURNING id`, team, slug).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	cloud, api, foreign := mk(team, "cloud"), mk(team, "api"), mk(otherTeam, "api")
	for _, p := range []string{api, foreign} {
		if _, err := ingest.Ingest(ctx, scan.IngestRequest{ProjectID: p, Scanner: "trivy", CloseMissing: true}, strings.NewReader(gkeTrivyReport())); err != nil {
			t.Fatal(err)
		}
	}
	priority := func(project string) float64 {
		var p float64
		if err := pool.QueryRow(ctx, `SELECT priority FROM findings WHERE project_id = $1`, project).Scan(&p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	before := priority(api)

	cai, running := newFakeCAI(t)
	c, err := svc.Create(ctx, cloud, connector.Input{Kind: connector.KindGKEWorkloads, BaseURL: cai.URL,
		RemoteProject: "organizations/123", Token: serviceAccountKey(t, cai.URL+"/token")})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Pull(ctx, cloud, c.ID)
	if err != nil || res.Imported != 1 || res.Connector.LastError != "" {
		t.Fatalf("pull = %+v, %v", res, err)
	}

	image := func(project string) (id string, deployed []string, exposure *string) {
		if err := pool.QueryRow(ctx, `SELECT id::text, deployed_digests, exposure FROM assets WHERE project_id = $1 AND type = 'container_image'`, project).
			Scan(&id, &deployed, &exposure); err != nil {
			t.Fatal(err)
		}
		return id, deployed, exposure
	}
	imgID, deployed, exposure := image(api)
	if len(deployed) != 1 || deployed[0] != gkeDigest || exposure == nil || *exposure != "internet" {
		t.Errorf("api image: deployed %v, exposure %v; want build A running, internet", deployed, exposure)
	}
	var workload string
	if err := pool.QueryRow(ctx, `SELECT a.identifier FROM asset_relations r JOIN assets a ON a.id = r.to_asset_id
		WHERE r.from_asset_id = $1 AND r.kind = 'deployed_as'`, imgID).Scan(&workload); err != nil ||
		workload != "gke:acme-prod/us-central1/main/shop/Deployment/api" {
		t.Errorf("deployed_as = %q (%v)", workload, err)
	}
	if after := priority(api); after <= before {
		t.Errorf("priority after exposure = %v, want above %v", after, before)
	}
	if _, fd, fe := image(foreign); len(fd) != 0 || fe != nil {
		t.Errorf("other org's image: deployed %v, exposure %v; want untouched", fd, fe)
	}

	var manual string
	if err := pool.QueryRow(ctx, `WITH a AS (INSERT INTO assets (project_id, type, identifier, name) VALUES ($1, 'kubernetes', 'by-hand', 'by-hand') RETURNING id)
		INSERT INTO asset_relations (from_asset_id, to_asset_id, kind) SELECT $2, id, 'deployed_as' FROM a RETURNING to_asset_id`, api, imgID).Scan(&manual); err != nil {
		t.Fatal(err)
	}

	running.Store(false)
	if _, err := svc.Pull(ctx, cloud, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, deployed, _ := image(api); len(deployed) != 0 {
		t.Errorf("deployed after the workload is gone = %v, want none", deployed)
	}
	var workloads, relations int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM assets WHERE type = 'kubernetes' AND id <> $1),
		(SELECT count(*) FROM asset_relations WHERE to_asset_id = $1)`, manual).Scan(&workloads, &relations); err != nil {
		t.Fatal(err)
	}
	if workloads != 0 || relations != 1 {
		t.Errorf("after the workload is gone: %d workload assets, hand-made relation count %d; want 0 and 1", workloads, relations)
	}
}
