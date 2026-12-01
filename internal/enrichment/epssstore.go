package enrichment

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// EPSSRepository caches the EPSS scores the enrichment schedule fetched, so
// ingest can stamp a new finding without calling FIRST.org.
type EPSSRepository struct{ db *pgxpool.Pool }

// NewEPSSRepository constructs the repository.
func NewEPSSRepository(db *pgxpool.Pool) *EPSSRepository { return &EPSSRepository{db: db} }

// SaveEPSS upserts scores. A CVE FIRST.org did not score keeps its last
// score: like a failed KEV catalog, a gap never clears a signal.
func (r *EPSSRepository) SaveEPSS(ctx context.Context, scores map[string]float64) error {
	if len(scores) == 0 {
		return nil
	}
	ids := make([]string, 0, len(scores))
	vals := make([]float64, 0, len(scores))
	for id, v := range scores {
		ids = append(ids, id)
		vals = append(vals, v)
	}
	const q = `INSERT INTO epss_scores (cve_id, epss, updated_at)
		SELECT id, v, now() FROM unnest($1::text[], $2::float8[]) AS t(id, v)
		ON CONFLICT (cve_id) DO UPDATE SET epss = EXCLUDED.epss, updated_at = now()
		WHERE epss_scores.epss IS DISTINCT FROM EXCLUDED.epss`
	if _, err := r.db.Exec(ctx, q, ids, vals); err != nil {
		return fmt.Errorf("save epss: %w", err)
	}
	return nil
}

// CachedEPSS returns the cached score of each of cves that has one.
func (r *EPSSRepository) CachedEPSS(ctx context.Context, cves []string) (map[string]float64, error) {
	out := map[string]float64{}
	if len(cves) == 0 {
		return out, nil
	}
	rows, err := r.db.Query(ctx, `SELECT cve_id, epss FROM epss_scores WHERE cve_id = ANY($1)`, cves)
	if err != nil {
		return nil, fmt.Errorf("cached epss: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var v float64
		if err := rows.Scan(&id, &v); err != nil {
			return nil, fmt.Errorf("scan epss: %w", err)
		}
		out[id] = v
	}
	return out, rows.Err()
}
