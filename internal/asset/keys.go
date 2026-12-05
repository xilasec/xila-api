package asset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/xilasec/xila-api/internal/assetkey"
	"github.com/xilasec/xila-api/internal/domain"
)

// ResolveIdentities returns the project's asset for each identity (the
// result is aligned with ids): the asset holding any of its keys (the most
// specific key first), else the one with its type and identifier (an asset
// from before keys), else a new one named after its identifier. Every key of
// the identity is recorded on that asset unless another asset holds it.
// Pass identities through assetkey.Merge first: two identities naming the
// same new asset would race to create it.
func (r *Repository) ResolveIdentities(ctx context.Context, projectID string, ids []assetkey.Identity) ([]assetkey.Resolved, error) {
	out := make([]assetkey.Resolved, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin resolve assets: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit

	var idx, rank []int32
	var keys []string
	for i, id := range ids {
		for j, k := range id.Keys {
			idx, rank, keys = append(idx, int32(i)), append(rank, int32(j)), append(keys, k)
		}
	}
	assetOf := make([]string, len(ids))
	collect := func(rows pgx.Rows, err error) error {
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i int32
			var id string
			if err := rows.Scan(&i, &id); err != nil {
				return err
			}
			if assetOf[i] == "" {
				assetOf[i] = id
			}
		}
		return rows.Err()
	}
	if err := collect(tx.Query(ctx, `
		SELECT DISTINCT ON (k.idx) k.idx, ak.asset_id::text
		FROM unnest($2::int[], $3::text[], $4::int[]) AS k(idx, key, rank)
		JOIN asset_keys ak ON ak.project_id = $1 AND ak.key = k.key
		ORDER BY k.idx, k.rank`, projectID, idx, keys, rank)); err != nil {
		return nil, fmt.Errorf("assets by key: %w", err)
	}

	byIdentifier := func() error {
		var mi []int32
		var mt, mident []string
		for i, id := range ids {
			if assetOf[i] == "" {
				mi, mt, mident = append(mi, int32(i)), append(mt, string(id.Type)), append(mident, id.Identifier)
			}
		}
		if len(mi) == 0 {
			return nil
		}
		return collect(tx.Query(ctx, `
			SELECT m.idx, a.id::text
			FROM unnest($2::int[], $3::text[], $4::text[]) AS m(idx, type, identifier)
			JOIN assets a ON a.project_id = $1 AND a.type = m.type AND a.identifier = m.identifier`,
			projectID, mi, mt, mident))
	}
	if err := byIdentifier(); err != nil {
		return nil, fmt.Errorf("assets by identifier: %w", err)
	}
	var nt, nident []string
	for i, id := range ids {
		if assetOf[i] == "" {
			nt, nident = append(nt, string(id.Type)), append(nident, id.Identifier)
		}
	}
	if len(nt) > 0 {
		if _, err := tx.Exec(ctx, `
			INSERT INTO assets (project_id, type, name, identifier)
			SELECT $1, t, i, i FROM unnest($2::text[], $3::text[]) AS n(t, i)
			ON CONFLICT (project_id, type, identifier) DO NOTHING`, projectID, nt, nident); err != nil {
			if isFKViolation(err) {
				return nil, ErrNoProject
			}
			return nil, fmt.Errorf("create assets: %w", err)
		}
		if err := byIdentifier(); err != nil {
			return nil, fmt.Errorf("created assets: %w", err)
		}
	}

	var ka, kk []string
	for i, id := range ids {
		if assetOf[i] == "" {
			return nil, fmt.Errorf("resolve assets: %s %q was not created", id.Type, id.Identifier)
		}
		for _, k := range id.Keys {
			ka, kk = append(ka, assetOf[i]), append(kk, k)
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO asset_keys (project_id, asset_id, key)
		SELECT $1, a, k FROM unnest($2::uuid[], $3::text[]) AS n(a, k)
		ON CONFLICT DO NOTHING`, projectID, ka, kk); err != nil {
		return nil, fmt.Errorf("record asset keys: %w", err)
	}

	current := map[string][]string{}
	rows, err := tx.Query(ctx, `SELECT id::text, ARRAY(SELECT DISTINCT d FROM unnest(current_digests || deployed_digests) AS d ORDER BY d)
		FROM assets WHERE id = ANY($1::uuid[])`, assetOf)
	if err != nil {
		return nil, fmt.Errorf("asset digests: %w", err)
	}
	for rows.Next() {
		var id string
		var d []string
		if err := rows.Scan(&id, &d); err != nil {
			rows.Close()
			return nil, fmt.Errorf("asset digests: %w", err)
		}
		current[id] = d
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("asset digests: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit resolve assets: %w", err)
	}
	for i := range ids {
		out[i] = assetkey.Resolved{ID: assetOf[i], CurrentDigests: current[assetOf[i]]}
	}
	return out, nil
}

// RecordImage records what an image scan saw on its asset: the image's keys
// (its repository and digests), and its digests as the asset's current
// build. Keys another asset of the project holds stay there.
func (r *Repository) RecordImage(ctx context.Context, projectID, assetID string, id assetkey.Identity) error {
	var digests []string
	for _, k := range id.Keys {
		if d, ok := strings.CutPrefix(k, assetkey.PrefixDigest); ok {
			digests = append(digests, d)
		}
	}
	slices.Sort(digests)
	if err := r.addKeys(ctx, r.db, projectID, assetID, id.Keys); err != nil {
		return err
	}
	if len(digests) == 0 {
		return nil
	}
	if _, err := r.db.Exec(ctx, `UPDATE assets SET current_digests = $2
		WHERE id = $1 AND current_digests IS DISTINCT FROM $2`, assetID, digests); err != nil {
		return fmt.Errorf("record image digests: %w", err)
	}
	return nil
}

// querier is a pool or a transaction.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func isFKViolation(err error) bool {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	return ok && pgErr.Code == "23503"
}

// addKeys records keys on an asset, skipping any another asset holds.
func (r *Repository) addKeys(ctx context.Context, db querier, projectID, assetID string, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	if _, err := db.Exec(ctx, `
		INSERT INTO asset_keys (project_id, asset_id, key)
		SELECT $1, $2, k FROM unnest($3::text[]) AS k
		ON CONFLICT DO NOTHING`, projectID, assetID, keys); err != nil {
		return fmt.Errorf("record asset keys: %w", err)
	}
	return nil
}

// rekey replaces the keys an asset's identifier gives it (its digests stay:
// they are builds it was seen as, not its name).
func (r *Repository) rekey(ctx context.Context, a Asset) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin rekey asset: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit
	if _, err := tx.Exec(ctx, `DELETE FROM asset_keys WHERE asset_id = $1 AND key NOT LIKE 'digest:%'`, a.ID); err != nil {
		return fmt.Errorf("rekey asset: %w", err)
	}
	if err := r.addKeys(ctx, tx, a.ProjectID, a.ID, assetkey.For(a.Type, a.Identifier).Keys); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit rekey asset: %w", err)
	}
	return nil
}

// BackfillKeys gives every asset without keys the keys of its type and
// identifier (assets from before keys existed). Idempotent; returns how many
// assets it keyed.
func (r *Repository) BackfillKeys(ctx context.Context) (int, error) {
	n := 0
	for {
		rows, err := r.db.Query(ctx, `
			SELECT id::text, project_id::text, type, identifier FROM assets a
			WHERE identifier <> '' AND NOT EXISTS (SELECT 1 FROM asset_keys k WHERE k.asset_id = a.id)
			ORDER BY id LIMIT 500`)
		if err != nil {
			return n, fmt.Errorf("assets without keys: %w", err)
		}
		type row struct {
			id, project, identifier string
			t                       domain.AssetType
		}
		var batch []row
		for rows.Next() {
			var x row
			if err := rows.Scan(&x.id, &x.project, &x.t, &x.identifier); err != nil {
				rows.Close()
				return n, fmt.Errorf("assets without keys: %w", err)
			}
			batch = append(batch, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return n, fmt.Errorf("assets without keys: %w", err)
		}
		if len(batch) == 0 {
			return n, nil
		}
		keyed := 0
		for _, x := range batch {
			keys := assetkey.For(x.t, x.identifier).Keys
			if err := r.addKeys(ctx, r.db, x.project, x.id, keys); err != nil {
				return n, err
			}
			var has bool
			if err := r.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM asset_keys WHERE asset_id = $1)`, x.id).Scan(&has); err != nil {
				return n, fmt.Errorf("asset keys: %w", err)
			}
			if has {
				keyed++
			} else {
				// Every key is another asset's: keep it out of the next batch.
				slog.WarnContext(ctx, "asset keys held by another asset", "asset_id", x.id, "identifier", x.identifier)
				if _, err := r.db.Exec(ctx, `INSERT INTO asset_keys (project_id, asset_id, key) VALUES ($1, $2, $3)
					ON CONFLICT DO NOTHING`, x.project, x.id, string(x.t)+"-id:"+x.id); err != nil {
					return n, fmt.Errorf("asset keys: %w", err)
				}
			}
		}
		n += keyed
	}
}
