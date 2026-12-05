// Package ownership files images in the repository projects they are built
// from. A signal names an image's source repository: the CI job that scanned
// it (xila upload sends the repository it runs in), the image's
// org.opencontainers.image.source label, or its build provenance. The project
// of the organization whose repo_url is that repository owns the image: the
// image's asset moves there with its findings and their history, and later
// reports about it (uploads, Security Command Center, GKE) land there too.
//
// Automation is conservative: it never takes an image from another
// repository project (labels are inherited from base images), never
// overrides a person's move, and only moves into a project that declared the
// repository. Every move records the signal and its evidence on the asset.
package ownership

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xilasec/xila-api/internal/archive"
)

// Signal sources, strongest first: what a CI job says beats what the build
// says, which beats a label that may come from the base image.
const (
	SourceCI         = "ci"
	SourceProvenance = "provenance"
	SourceLabel      = "label"
	SourceManual     = "manual"
)

// Signal says which repository an image is built from, and why.
type Signal struct {
	Source   string
	RepoURL  string
	Evidence string
}

var rank = map[string]int{SourceManual: 4, SourceCI: 3, SourceProvenance: 2, SourceLabel: 1}

// Strongest returns the signal to act on: the strongest source with a
// repository.
func Strongest(signals []Signal) (Signal, bool) {
	var best Signal
	for _, s := range signals {
		if s.RepoURL != "" && rank[s.Source] > rank[best.Source] {
			best = s
		}
	}
	return best, best.RepoURL != ""
}

// ErrNotFound is an asset or project that doesn't exist (or is archived).
var ErrNotFound = errors.New("not found")

// ErrOtherOrg is a move to a project of another organization.
var ErrOtherOrg = errors.New("the project is in another organization")

// ErrTargetHasImage is a move to a project that already has its own asset
// for the image, refused when superseding isn't allowed.
var ErrTargetHasImage = errors.New("the project already has its own asset for this image")

// Repository holds the queries.
type Repository struct{ db *pgxpool.Pool }

// NewRepository constructs a Repository.
func NewRepository(db *pgxpool.Pool) *Repository { return &Repository{db: db} }

// RepoKey is a project's normalized repository ("" = none).
func (r *Repository) RepoKey(ctx context.Context, projectID string) (string, error) {
	var key string
	if err := r.db.QueryRow(ctx, `SELECT COALESCE(repo_key, '') FROM projects WHERE id = $1`, projectID).Scan(&key); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("project repository: %w", err)
	}
	return key, nil
}

// orgProjects is the live, non-collection projects of $1's organization.
var orgProjects = `
	SELECT p.id, p.repo_key FROM projects p JOIN teams t ON t.id = p.team_id
	WHERE t.org_id = (SELECT t2.org_id FROM projects p2 JOIN teams t2 ON t2.id = p2.team_id WHERE p2.id = $1)
	  AND NOT p.is_collection AND` + archive.Project("p")

// Owner is the one project of projectID's organization whose repository is
// repoURL. None, or more than one, is no owner.
func (r *Repository) Owner(ctx context.Context, projectID, repoURL string) (string, bool, error) {
	rows, err := r.db.Query(ctx, `SELECT id FROM (`+orgProjects+`) o
		WHERE o.repo_key = repo_key($2) AND repo_key($2) <> '' LIMIT 2`, projectID, repoURL)
	if err != nil {
		return "", false, fmt.Errorf("repository owner: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", false, fmt.Errorf("repository owner: %w", err)
	}
	if len(ids) != 1 {
		return "", false, nil
	}
	return ids[0], true, nil
}

// FillRepoURL sets a project's repository when it has none and no other
// project of its organization has that repository.
func (r *Repository) FillRepoURL(ctx context.Context, projectID, repoURL string) (bool, error) {
	tag, err := r.db.Exec(ctx, `
		UPDATE projects SET repo_url = $2, updated_at = now()
		WHERE id = $1 AND repo_url = '' AND repo_key($2) <> ''
		  AND NOT EXISTS (SELECT 1 FROM (`+orgProjects+`) o WHERE o.id <> $1 AND o.repo_key = repo_key($2))`,
		projectID, repoURL)
	if err != nil {
		return false, fmt.Errorf("fill repository: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// Holder is an image asset of projectID holding any of keys ("" = none),
// and how it got there.
func (r *Repository) Holder(ctx context.Context, projectID string, keys []string) (assetID, source string, err error) {
	err = r.db.QueryRow(ctx, `
		SELECT a.id::text, a.owner_source FROM asset_keys k JOIN assets a ON a.id = k.asset_id
		WHERE k.project_id = $1 AND k.key = ANY($2) AND a.type = 'container_image'
		ORDER BY array_position($2, k.key) LIMIT 1`, projectID, keys).Scan(&assetID, &source)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("image holder: %w", err)
	}
	return assetID, source, nil
}

// OwnedElsewhere is the project of projectID's organization that owns an
// image holding any of keys ("" = none): an asset a signal or a person put
// there.
func (r *Repository) OwnedElsewhere(ctx context.Context, projectID string, keys []string) (string, error) {
	var owner string
	err := r.db.QueryRow(ctx, `
		SELECT a.project_id::text FROM asset_keys k JOIN assets a ON a.id = k.asset_id
		JOIN (`+orgProjects+`) o ON o.id = a.project_id
		WHERE k.key = ANY($2) AND a.type = 'container_image' AND a.owner_source <> '' AND a.project_id <> $1
		ORDER BY array_position($2, k.key), a.owner_changed_at DESC LIMIT 1`, projectID, keys).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("image owner: %w", err)
	}
	return owner, nil
}

// AssetOwner is an asset's project and the signal that put it there.
func (r *Repository) AssetOwner(ctx context.Context, assetID string) (projectID, source string, err error) {
	err = r.db.QueryRow(ctx, `SELECT project_id::text, owner_source FROM assets WHERE id = $1`, assetID).Scan(&projectID, &source)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("asset owner: %w", err)
	}
	return projectID, source, nil
}

// Mark records why an asset is in its project, unless a person put it there.
func (r *Repository) Mark(ctx context.Context, assetID string, sig Signal) error {
	_, err := r.db.Exec(ctx, `
		UPDATE assets SET owner_source = $2, owner_evidence = $3, owner_changed_at = now()
		WHERE id = $1 AND (owner_source <> 'manual' OR $2 = 'manual')
		  AND (owner_source, owner_evidence) IS DISTINCT FROM ($2, $3)`, assetID, sig.Source, sig.Evidence)
	if err != nil {
		return fmt.Errorf("mark owner: %w", err)
	}
	return nil
}

// MoveResult is what a move did.
type MoveResult struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Findings int    `json:"findings"`
	// Superseded: the target already had its own asset for the image, so this
	// one stops claiming it; its findings are archived instead of moved (the
	// target's asset collects the image's findings from now on).
	Superseded bool `json:"superseded"`
}

// Move files an asset in another project of the same organization, with
// its findings, their comments and history. The asset keeps its id, so the
// findings keep their identity. A finding on the source's default version
// lands on the target's default version, any other on the target's version
// of the same name. Risk acceptances belong to the project that decided them:
// an accepted finding leaves its acceptance and reopens. Remediation actions
// of the source project let go of the moved findings. Each moved finding
// records the move in its history (kind "project"). When the target already
// has an asset for the image, see MoveResult.Superseded.
func (r *Repository) Move(ctx context.Context, assetID, toProject string, sig Signal, actor string, supersede bool) (MoveResult, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return MoveResult{}, fmt.Errorf("begin move: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit

	res := MoveResult{To: toProject}
	var fromName, toName string
	var sameOrg bool
	err = tx.QueryRow(ctx, `
		SELECT a.project_id::text, fp.name, tp.name, ft.org_id = tt.org_id
		FROM assets a
		JOIN projects fp ON fp.id = a.project_id JOIN teams ft ON ft.id = fp.team_id
		JOIN projects tp ON tp.id = $2 JOIN teams tt ON tt.id = tp.team_id
		WHERE a.id = $1 AND tp.archived_at IS NULL AND NOT tp.is_collection
		FOR UPDATE OF a`, assetID, toProject).Scan(&res.From, &fromName, &toName, &sameOrg)
	if errors.Is(err, pgx.ErrNoRows) {
		return MoveResult{}, ErrNotFound
	}
	if err != nil {
		return MoveResult{}, fmt.Errorf("lock asset: %w", err)
	}
	if !sameOrg {
		return MoveResult{}, ErrOtherOrg
	}
	if res.From == toProject {
		return res, tx.Commit(ctx)
	}
	note := fmt.Sprintf("moved with its asset from project %s to %s (%s)", fromName, toName, sig.Source)
	if _, err := tx.Exec(ctx, `SELECT set_config('xila.actor', $1, true), set_config('xila.note', $2, true)`,
		actor, note); err != nil {
		return MoveResult{}, fmt.Errorf("set actor: %w", err)
	}

	// The target already has its own asset for this image: this one stops
	// claiming it, and its findings leave every view (archived, restorable).
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM asset_keys mine JOIN asset_keys theirs ON theirs.key = mine.key AND theirs.project_id = $2
			WHERE mine.asset_id = $1)`, assetID, toProject).Scan(&res.Superseded); err != nil {
		return MoveResult{}, fmt.Errorf("check target asset: %w", err)
	}
	if res.Superseded && !supersede {
		return MoveResult{}, ErrTargetHasImage
	}
	if res.Superseded {
		tag, err := tx.Exec(ctx, `UPDATE findings SET archived_at = now() WHERE asset_id = $1 AND archived_at IS NULL`, assetID)
		if err != nil {
			return MoveResult{}, fmt.Errorf("archive superseded findings: %w", err)
		}
		res.Findings = int(tag.RowsAffected())
		if _, err := tx.Exec(ctx, `DELETE FROM asset_keys WHERE asset_id = $1`, assetID); err != nil {
			return MoveResult{}, fmt.Errorf("drop superseded keys: %w", err)
		}
		return res, tx.Commit(ctx)
	}

	moved, err := moveFindings(ctx, tx, assetID, res.From, toProject, fromName, toName, actor, note)
	if err != nil {
		return MoveResult{}, err
	}
	res.Findings = moved
	// The asset and its keys (keyed by (asset, project)): keys out, asset over,
	// keys back. An SBOM of the source project no longer describes it here.
	if _, err := tx.Exec(ctx, `UPDATE sboms SET asset_id = NULL WHERE asset_id = $1`, assetID); err != nil {
		return MoveResult{}, fmt.Errorf("unlink sboms: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		WITH k AS (DELETE FROM asset_keys WHERE asset_id = $1 RETURNING key, created_at),
		a AS (UPDATE assets SET project_id = $2, owner_source = $3, owner_evidence = $4,
		          owner_changed_at = now(), updated_at = now()
		      WHERE id = $1 RETURNING id)
		INSERT INTO asset_keys (project_id, asset_id, key, created_at)
		SELECT $2, a.id, k.key, k.created_at FROM a, k`, assetID, toProject, sig.Source, sig.Evidence); err != nil {
		return MoveResult{}, fmt.Errorf("move asset: %w", err)
	}
	return res, tx.Commit(ctx)
}

// moveFindings moves an asset's findings (and what hangs off them) to
// another project inside the move's transaction.
func moveFindings(ctx context.Context, tx pgx.Tx, assetID, from, to, fromName, toName, actor, note string) (int, error) {
	rows, err := tx.Query(ctx, `
		UPDATE findings f SET project_id = $2,
		    version_id = CASE WHEN pv.is_default THEN project_version($2, '', '')
		        ELSE project_version($2, pv.name, pv.kind) END,
		    updated_at = now()
		FROM project_versions pv
		WHERE f.asset_id = $1 AND f.project_id = $3 AND pv.id = f.version_id
		RETURNING f.id`, assetID, to, from)
	if err != nil {
		return 0, fmt.Errorf("move findings: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("move findings: %w", err)
	}
	if len(ids) == 0 {
		return 0, nil
	}
	for _, st := range []struct {
		sql  string
		args []any
	}{
		// History: one "project" entry per finding, in the target project.
		{`INSERT INTO finding_events (finding_id, project_id, kind, from_value, to_value, actor, note)
		  SELECT id, $2, 'project', $3, $4, $5, $6 FROM unnest($1::uuid[]) AS id`,
			[]any{ids, to, fromName, toName, actor, note}},
		// A risk acceptance is a decision of the source project.
		{`UPDATE risk_acceptance_findings SET removed_at = now(), reason = 'moved to another project'
		  WHERE finding_id = ANY($1) AND removed_at IS NULL`, []any{ids}},
		{`UPDATE findings SET status = 'open' WHERE id = ANY($1) AND status = 'risk_accepted'`, []any{ids}},
		// The source project's remediation actions let go.
		{`DELETE FROM remediation_action_findings raf USING remediation_actions ra
		  WHERE raf.action_id = ra.id AND ra.project_id <> $2 AND raf.finding_id = ANY($1)`, []any{ids, to}},
		// What follows the finding.
		{`UPDATE finding_assessments SET project_id = $2 WHERE finding_id = ANY($1)`, []any{ids, to}},
		{`UPDATE ai_proposals SET project_id = $2 WHERE finding_id = ANY($1)`, []any{ids, to}},
		// Groups never span projects: the caller regroups both.
		{`UPDATE findings SET duplicate_of = NULL
		  WHERE (id = ANY($1) OR duplicate_of = ANY($1)) AND duplicate_of IS NOT NULL AND NOT duplicate_manual`, []any{ids}},
	} {
		if _, err := tx.Exec(ctx, st.sql, st.args...); err != nil {
			return 0, fmt.Errorf("move findings: %w", err)
		}
	}
	return len(ids), nil
}
