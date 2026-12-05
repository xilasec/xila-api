package scan_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xilasec/xila-api/internal/asset"
	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/ownership"
	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/project"
	"github.com/xilasec/xila-api/internal/scan"
	"github.com/xilasec/xila-api/internal/scanner"
)

// ownImageReport is a Trivy scan of image (one Go stdlib CVE, a build digest
// of its own), optionally labelled with its source repository.
func ownImageReport(image, source string) string {
	sum := sha256.Sum256([]byte(image))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	labels := ""
	if source != "" {
		labels = `,"ImageConfig":{"config":{"Labels":{"org.opencontainers.image.source":"` + source + `"}}}`
	}
	return `{"ArtifactName":"` + image + `:1.0","ArtifactType":"container_image",
	 "Metadata":{"OS":{"Family":"debian","Name":"12"},"RepoDigests":["` + image + `@` + digest + `"]` + labels + `},
	 "Results":[{"Target":"app","Class":"lang-pkgs","Type":"gobinary","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2025-22871","PkgName":"stdlib","InstalledVersion":"v1.23.1","Severity":"MEDIUM",
	   "PkgIdentifier":{"PURL":"pkg:golang/stdlib@v1.23.1"}}]}]}`
}

const ownSourceReport = `{"ArtifactName":".","ArtifactType":"filesystem","Results":[{"Target":"go.mod","Class":"lang-pkgs","Type":"gomod",
 "Vulnerabilities":[{"VulnerabilityID":"CVE-2023-45288","PkgName":"golang.org/x/net","InstalledVersion":"v0.20.0","Severity":"HIGH",
 "PkgIdentifier":{"PURL":"pkg:golang/golang.org/x/net@v0.20.0"}}]}]}`

type ownEnv struct {
	t      *testing.T
	ctx    context.Context
	pool   *pgxpool.Pool
	ingest *scan.Service
	owners *ownership.Service
	team   string
}

func (e *ownEnv) project(slug, repo string) string {
	e.t.Helper()
	var id string
	if err := e.pool.QueryRow(e.ctx, `INSERT INTO projects (team_id, slug, name, repo_url) VALUES ($1, $2, $2, $3) RETURNING id`,
		e.team, slug, repo).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *ownEnv) upload(projectID, repoURL, report string) scan.Scan {
	e.t.Helper()
	sc, err := e.ingest.Ingest(e.ctx, scan.IngestRequest{ProjectID: projectID, Scanner: "trivy", RepoURL: repoURL, CloseMissing: true},
		strings.NewReader(report))
	if err != nil {
		e.t.Fatal(err)
	}
	return sc
}

// imageIn is the image asset of repository image and where it is.
func (e *ownEnv) imageIn(image string) (id, projectID, source string) {
	e.t.Helper()
	if err := e.pool.QueryRow(e.ctx, `SELECT id::text, project_id::text, owner_source FROM assets
		WHERE type = 'container_image' AND identifier = $1 ORDER BY created_at LIMIT 1`, image).Scan(&id, &projectID, &source); err != nil {
		e.t.Fatalf("image %s: %v", image, err)
	}
	return id, projectID, source
}

// A repository project owns the images built from it. The CI of the api
// repository scanning its image into a central project moves the image there,
// findings, triage and history included, and later reports about the image
// follow it. A label works the same, but never takes an image from another
// repository project, and a person's move stays. A source scan's CI context
// fills its project's empty repository; one another project claims doesn't.
// When the owner already has its own copy, the central one is superseded.
func TestRepositoryProjectOwnsItsImages(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := context.Background()
	findings := finding.NewRepository(pool)
	scans := scan.NewRepository(pool)
	owners := ownership.NewService(ownership.NewRepository(pool), findings)
	ingest := scan.NewService(scans, findings, project.NewRepository(pool), scanner.NewRegistry(scanner.NewTrivy()), nil, nil, scans).
		WithAssets(asset.NewRepository(pool)).WithOwnership(owners)
	e := &ownEnv{t: t, ctx: ctx, pool: pool, ingest: ingest, owners: owners}
	for _, slug := range []string{"o-own", "o-own2"} {
		var team string
		if err := pool.QueryRow(ctx, `WITH o AS (INSERT INTO organizations (slug,name) VALUES ($1,'o') RETURNING id)
			INSERT INTO teams (org_id,slug,name) SELECT id,$1,'t' FROM o RETURNING id`, slug).Scan(&team); err != nil {
			t.Fatal(err)
		}
		if e.team == "" {
			e.team = team
		} else if _, err := pool.Exec(ctx, `INSERT INTO projects (team_id, slug, name, repo_url) VALUES ($1, 'api', 'api', 'https://github.com/acme/api')`, team); err != nil {
			t.Fatal(err) // another org's project with the same repository: never chosen
		}
	}
	images := e.project("images", "")
	api := e.project("api", "https://github.com/acme/api")
	web := e.project("web", "https://github.com/acme/web")

	const apiImage = "us-east1-docker.pkg.dev/acme-prod/apps/api"
	e.upload(images, "", ownImageReport(apiImage, ""))
	assetID, where, _ := e.imageIn(apiImage)
	if where != images {
		t.Fatalf("without a signal the image is in %s, want images", where)
	}
	var findingID string
	if err := pool.QueryRow(ctx, `UPDATE findings SET status = 'confirmed' WHERE asset_id = $1 RETURNING id::text`, assetID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}

	// The api repository's CI scans its image (an scp-style URL, same repository).
	sc := e.upload(images, "git@github.com:acme/api.git", ownImageReport(apiImage, ""))
	_, where, source := e.imageIn(apiImage)
	if where != api || source != ownership.SourceCI || sc.ProjectID != api || sc.RoutedFrom == nil || *sc.RoutedFrom != images {
		t.Fatalf("after the api CI's scan: image in %s (%s), scan in %s from %v; want api, ci, filed from images", where, source, sc.ProjectID, sc.RoutedFrom)
	}
	var status, project string
	var moves int
	if err := pool.QueryRow(ctx, `SELECT f.status, f.project_id::text, (SELECT count(*) FROM finding_events WHERE finding_id = f.id AND kind = 'project')
		FROM findings f WHERE f.id = $1`, findingID).Scan(&status, &project, &moves); err != nil {
		t.Fatal(err)
	}
	if status != "confirmed" || project != api || moves != 1 {
		t.Errorf("the finding: %s in %s, %d move entries; want still confirmed, in api, one", status, project, moves)
	}
	var left int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE project_id = $1`, images).Scan(&left); err != nil || left != 0 {
		t.Errorf("images still holds %d findings (%v), want none", left, err)
	}

	// The central pipeline keeps uploading it there, without a signal: it follows the owner.
	if sc := e.upload(images, "", ownImageReport(apiImage, "")); sc.ProjectID != api {
		t.Errorf("a later upload to images is filed in %s, want api", sc.ProjectID)
	}

	// A label moves an image the same way.
	const webImage = "us-east1-docker.pkg.dev/acme-prod/apps/web"
	e.upload(images, "", ownImageReport(webImage, "https://github.com/acme/web"))
	webAsset, where, source := e.imageIn(webImage)
	if where != web || source != ownership.SourceLabel {
		t.Errorf("labelled image in %s (%s), want web, label", where, source)
	}

	// ...but never out of a repository project (labels come with base images).
	const baseImage = "us-east1-docker.pkg.dev/acme-prod/apps/base-user"
	e.upload(api, "", ownImageReport(baseImage, "https://github.com/acme/web"))
	if _, where, _ := e.imageIn(baseImage); where != api {
		t.Errorf("an image the api project scans, labelled with web's repository, is in %s, want api", where)
	}

	// A person's move stays: the label no longer moves it.
	if _, err := owners.MoveAsset(ctx, webAsset, images, ""); err != nil {
		t.Fatal(err)
	}
	if sc := e.upload(images, "", ownImageReport(webImage, "https://github.com/acme/web")); sc.ProjectID != images {
		t.Errorf("after a person moved it back, the labelled upload is filed in %s, want images", sc.ProjectID)
	}
	if _, where, source := e.imageIn(webImage); where != images || source != ownership.SourceManual {
		t.Errorf("hand-moved image in %s (%s), want images, manual", where, source)
	}

	// A source scan's CI context fills an empty repository, unless another project has it.
	fresh, claimed := e.project("cli", ""), e.project("fork", "")
	e.upload(fresh, "https://github.com/acme/cli", ownSourceReport)
	e.upload(claimed, "https://github.com/acme/api", ownSourceReport)
	var freshRepo, claimedRepo string
	if err := pool.QueryRow(ctx, `SELECT (SELECT repo_url FROM projects WHERE id = $1), (SELECT repo_url FROM projects WHERE id = $2)`,
		fresh, claimed).Scan(&freshRepo, &claimedRepo); err != nil {
		t.Fatal(err)
	}
	if freshRepo != "https://github.com/acme/cli" || claimedRepo != "" {
		t.Errorf("repositories filled: cli %q, fork %q; want cli's own, fork none (api has it)", freshRepo, claimedRepo)
	}

	// The owner already scans its image itself: the central copy is superseded.
	const toolImage = "us-east1-docker.pkg.dev/acme-prod/apps/tool"
	e.upload(web, "", ownImageReport(toolImage, ""))
	e.upload(images, "", ownImageReport(toolImage, ""))
	var central string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM assets WHERE project_id = $1 AND identifier = $2`, images, toolImage).Scan(&central); err != nil {
		t.Fatal(err)
	}
	if sc := e.upload(images, "https://github.com/acme/web", ownImageReport(toolImage, "")); sc.ProjectID != web {
		t.Errorf("web's CI scan of its image is filed in %s, want web", sc.ProjectID)
	}
	var archived, keys int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM findings WHERE asset_id = $1 AND archived_at IS NOT NULL),
		(SELECT count(*) FROM asset_keys WHERE asset_id = $1)`, central).Scan(&archived, &keys); err != nil {
		t.Fatal(err)
	}
	if archived != 1 || keys != 0 {
		t.Errorf("superseded central copy: %d archived findings, %d keys; want 1 and none", archived, keys)
	}
}
