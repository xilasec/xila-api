package asset_test

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xilasec/xila-api/internal/asset"
	"github.com/xilasec/xila-api/internal/assetkey"
	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/pgtest"
)

const keysDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

func assetKeys(t *testing.T, pool *pgxpool.Pool, assetID string) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT key FROM asset_keys WHERE asset_id = $1 ORDER BY key`, assetID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

// Identities resolve by key first (a digest or hostname finds the asset
// whatever it was named), then by type and identifier, else a new asset is
// created; every key is recorded unless another asset holds it.
func TestResolveIdentities(t *testing.T) {
	pool := pgtest.Pool(t)
	repo := asset.NewRepository(pool)
	ctx := context.Background()
	pid := seedProject(t, pool)

	// CI named the image "api" (not a registry reference) and saw build C.
	api, err := repo.Create(ctx, asset.Asset{ProjectID: pid, Type: domain.AssetContainerImage, Name: "api", Identifier: "api"})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordImage(ctx, pid, api.ID, assetkey.Image("registry.example/team/api:1.4", keysDigest)); err != nil {
		t.Fatal(err)
	}

	got, err := repo.ResolveIdentities(ctx, pid, []assetkey.Identity{
		// The registry's report of build C under the registry's own name.
		assetkey.GCPResource("//artifactregistry.googleapis.com/projects/acme-prod/locations/us-east1/repositories/apps/dockerImages/api@" + keysDigest),
		// A VM by resource name, then by internal hostname: one asset.
		assetkey.GCPResource("//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/app-1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].ID != api.ID || !slices.Equal(got[0].CurrentDigests, []string{keysDigest}) {
		t.Errorf("registry image resolved to %+v, want CI's asset %s at build C", got[0], api.ID)
	}
	// The registry's repository name is now a key of CI's asset too.
	if keys := assetKeys(t, pool, api.ID); !slices.Contains(keys, "image:us-east1-docker.pkg.dev/acme-prod/apps/api") {
		t.Errorf("api keys = %v", keys)
	}
	host, err := repo.ResolveIdentities(ctx, pid, []assetkey.Identity{assetkey.Host("app-1.us-central1-a.c.acme-prod.internal")})
	if err != nil {
		t.Fatal(err)
	}
	if host[0].ID != got[1].ID {
		t.Errorf("hostname resolved to %s, instance to %s: want one asset", host[0].ID, got[1].ID)
	}

	// A new identity creates its asset once, however often it is resolved.
	again, err := repo.ResolveIdentities(ctx, pid, []assetkey.Identity{assetkey.Image("docker.io/library/nginx:1.27"), assetkey.Image("nginx:1.25")})
	if err != nil {
		t.Fatal(err)
	}
	if again[0].ID == "" || again[0].ID != again[1].ID {
		t.Errorf("two tags of nginx resolved to %s and %s", again[0].ID, again[1].ID)
	}
	if _, err := repo.ResolveIdentities(ctx, "00000000-0000-0000-0000-000000000000", []assetkey.Identity{assetkey.Host("x")}); err == nil {
		t.Error("resolving in a missing project should fail")
	}
}

// Assets from before keys get them from the startup backfill; renaming an
// asset's identifier re-keys it but keeps the builds it was seen as.
func TestBackfillAndRekey(t *testing.T) {
	pool := pgtest.Pool(t)
	repo := asset.NewRepository(pool)
	ctx := context.Background()
	pid := seedProject(t, pool)

	var legacy string
	if err := pool.QueryRow(ctx, `INSERT INTO assets (project_id, type, name, identifier)
		VALUES ($1, 'container_image', 'web', 'registry.example/team/web:2.0') RETURNING id`, pid).Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	n, err := repo.BackfillKeys(ctx)
	if err != nil || n != 1 {
		t.Fatalf("backfill = %d, %v; want 1", n, err)
	}
	if keys := assetKeys(t, pool, legacy); !slices.Equal(keys, []string{"image:registry.example/team/web"}) {
		t.Errorf("legacy keys = %v", keys)
	}
	if n, err := repo.BackfillKeys(ctx); err != nil || n != 0 {
		t.Errorf("second backfill = %d, %v; want 0", n, err)
	}

	if err := repo.RecordImage(ctx, pid, legacy, assetkey.Image("registry.example/team/web", keysDigest)); err != nil {
		t.Fatal(err)
	}
	ident := "registry.example/team/frontend"
	if _, err := repo.Update(ctx, legacy, nil, &ident); err != nil {
		t.Fatal(err)
	}
	want := []string{"digest:" + keysDigest, "image:registry.example/team/frontend"}
	if keys := assetKeys(t, pool, legacy); !slices.Equal(keys, want) {
		t.Errorf("keys after rename = %v, want %v", keys, want)
	}
}
