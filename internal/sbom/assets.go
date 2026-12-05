package sbom

import (
	"context"
	"fmt"

	"github.com/xilasec/xila-api/internal/assetkey"
)

// LinkAssets points each SBOM of a project ("" = every project) at the image
// asset it describes: the one of its project holding the SBOM's image
// identity (its artifact as an image reference, plus its version when that
// is a digest), digest keys first. An SBOM that names no image asset stays
// unlinked, and its findings stay on the project as before. It re-resolves
// every time (an image scan can create the asset after the SBOM arrived) and
// writes only what changed.
func (r *Repository) LinkAssets(ctx context.Context, projectID string) error {
	rows, err := r.db.Query(ctx, `SELECT id::text, artifact, version FROM sboms WHERE $1::uuid IS NULL OR project_id = $1`, nilIfEmpty(projectID))
	if err != nil {
		return fmt.Errorf("list sboms to link: %w", err)
	}
	var ids, keys []string
	var ranks []int32
	for rows.Next() {
		var id, artifact, version string
		if err := rows.Scan(&id, &artifact, &version); err != nil {
			rows.Close()
			return fmt.Errorf("scan sbom to link: %w", err)
		}
		for i, k := range assetkey.Image(artifact, version).Keys {
			ids, keys, ranks = append(ids, id), append(keys, k), append(ranks, int32(i))
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("list sboms to link: %w", err)
	}
	_, err = r.db.Exec(ctx, `
		WITH k AS (SELECT * FROM unnest($2::uuid[], $3::text[], $4::int[]) AS u(sbom_id, key, rank)),
		resolved AS (
			SELECT s.id, (SELECT ak.asset_id FROM k
			              JOIN asset_keys ak ON ak.project_id = s.project_id AND ak.key = k.key
			              JOIN assets a ON a.id = ak.asset_id AND a.type = 'container_image'
			              WHERE k.sbom_id = s.id ORDER BY k.rank LIMIT 1) AS asset_id
			FROM sboms s WHERE $1::uuid IS NULL OR s.project_id = $1
		)
		UPDATE sboms s SET asset_id = r.asset_id FROM resolved r
		WHERE s.id = r.id AND s.asset_id IS DISTINCT FROM r.asset_id`, nilIfEmpty(projectID), ids, keys, ranks)
	if err != nil {
		return fmt.Errorf("link sboms to assets: %w", err)
	}
	return nil
}

// OpenFindingAssets returns the assets ("" = none) on which a producer
// (scanner) has open findings in a project version: the targets a complete
// run must apply to, even with nothing left to report there, so those
// findings close.
func (r *Repository) OpenFindingAssets(ctx context.Context, projectID, versionID, scanner string) ([]string, error) {
	rows, err := r.db.Query(ctx, `
		SELECT DISTINCT COALESCE(asset_id::text, '') FROM findings
		WHERE project_id = $1 AND version_id = $2 AND scanner = $3 AND status IN ('open', 'confirmed')
		ORDER BY 1`, projectID, versionID, scanner)
	if err != nil {
		return nil, fmt.Errorf("open finding assets: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, fmt.Errorf("scan open finding asset: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
