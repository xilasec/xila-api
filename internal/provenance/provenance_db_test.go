package provenance_test

import (
	"context"
	"testing"
	"time"

	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/ownership"
	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/provenance"
)

// fakeFetcher answers by digest.
type fakeFetcher struct {
	repos map[string]string
	calls int
}

func (*fakeFetcher) Name() string        { return "fake" }
func (*fakeFetcher) Handles(string) bool { return true }
func (f *fakeFetcher) SourceRepo(_ context.Context, _, digest string) (string, error) {
	f.calls++
	return f.repos[digest], nil
}

// The sweep looks up each image build once per recheck window. A build whose
// provenance names a project's repository moves its image from a central
// project there; an image a CI job or a person placed stays.
func TestProvenanceSweep(t *testing.T) {
	pool := pgtest.Pool(t)
	ctx := context.Background()
	var team string
	if err := pool.QueryRow(ctx, `WITH o AS (INSERT INTO organizations (slug,name) VALUES ('o-prov','o') RETURNING id)
		INSERT INTO teams (org_id,slug,name) SELECT id,'t','t' FROM o RETURNING id`).Scan(&team); err != nil {
		t.Fatal(err)
	}
	project := func(slug, repo string) string {
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO projects (team_id, slug, name, repo_url) VALUES ($1, $2, $2, $3) RETURNING id`,
			team, slug, repo).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	central, api := project("images", ""), project("api", "https://github.com/acme/api")
	image := func(name, digest, ownerSource string) string {
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO assets (project_id, type, identifier, name, current_digests, owner_source)
			VALUES ($1, 'container_image', $2, $2, ARRAY[$3], $4) RETURNING id`, central, "us-east1-docker.pkg.dev/acme-prod/apps/"+name, digest, ownerSource).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	built, ci, manual := image("api", "sha256:a1", ""), image("worker", "sha256:b2", "ci"), image("tool", "sha256:c3", "manual")
	plain := image("base", "sha256:d4", "")

	fetch := &fakeFetcher{repos: map[string]string{
		"sha256:a1": "git+https://github.com/acme/api", // as the extractor returns a git material
		"sha256:b2": "https://github.com/acme/api",
		"sha256:c3": "https://github.com/acme/api",
	}}
	svc := provenance.NewService(provenance.NewRepository(pool),
		ownership.NewService(ownership.NewRepository(pool), finding.NewRepository(pool)), time.Hour, 100, fetch)
	res, err := svc.Sweep(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Checked != 4 || res.Found != 3 || res.Moved != 1 {
		t.Errorf("sweep = %+v, want 4 checked, 3 naming a repository, 1 moved", res)
	}
	where := func(id string) (project, source string) {
		if err := pool.QueryRow(ctx, `SELECT project_id::text, owner_source FROM assets WHERE id = $1`, id).Scan(&project, &source); err != nil {
			t.Fatal(err)
		}
		return project, source
	}
	if p, s := where(built); p != api || s != ownership.SourceProvenance {
		t.Errorf("attested image in %s (%s), want api, provenance", p, s)
	}
	for name, id := range map[string]string{"ci-placed": ci, "hand-moved": manual, "unattested": plain} {
		if p, _ := where(id); p != central {
			t.Errorf("%s image moved to %s, want it to stay", name, p)
		}
	}

	// Within the recheck window nothing is looked up again.
	before := fetch.calls
	if res, err := svc.Sweep(ctx); err != nil || res.Checked != 0 || fetch.calls != before {
		t.Errorf("second sweep = %+v, %v (%d new lookups); want nothing pending", res, err, fetch.calls-before)
	}
}
