// Package deploy records where image builds run: the workloads of an
// organization's Kubernetes clusters (internal/connector's gke-workloads
// pull), tied to the image assets the organization's projects scan. A
// running build counts, like the latest scanned one, when a registry reports
// on the image; each workload becomes a kubernetes asset the image is
// deployed_as; and a workload reachable from the internet (or the internal
// network) raises the image's exposure, which re-ranks its findings.
package deploy

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xilasec/xila-api/internal/asset"
	"github.com/xilasec/xila-api/internal/assetkey"
	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/finding"
)

// Image is one container of a workload: the reference it runs and the
// digest of the build.
type Image struct {
	Ref    string
	Digest string
}

// Workload is one Kubernetes workload and what it runs.
type Workload struct {
	Cluster   string // gke:<project>/<location>/<cluster>
	Namespace string
	Kind      string // Deployment, StatefulSet, DaemonSet, CronJob, Job, StaticPod, Pod, or a custom controller's kind
	// Name is the controller's; "*" for a custom controller, whose objects
	// may come and go per run and count as one workload per namespace.
	Name   string
	Images []Image
	// Exposure is how the workload is reachable (a LoadBalancer service or an
	// ingress: internet; another service: internal; "" = unknown) and why.
	Exposure       domain.Exposure
	ExposureReason string
}

// Identifier is the workload's asset identifier.
func (w Workload) Identifier() string {
	return w.Cluster + "/" + w.Namespace + "/" + w.Kind + "/" + w.Name
}

// Result tallies one applied inventory.
type Result struct {
	Workloads int `json:"workloads"`
	Images    int `json:"images"`   // image assets found running
	Projects  int `json:"projects"` // projects they belong to
}

type assetStore interface {
	ResolveIdentities(ctx context.Context, projectID string, ids []assetkey.Identity) ([]assetkey.Resolved, error)
	RaiseExposure(ctx context.Context, id string, e domain.Exposure, reason string) (bool, error)
}

type findingStore interface {
	Reprioritize(ctx context.Context, s finding.PriorityScope) ([]string, int, error)
	Deduplicate(ctx context.Context, projectID string) (int, error)
}

// Service applies inventories.
type Service struct {
	db       *pgxpool.Pool
	assets   assetStore
	findings findingStore
}

// NewService constructs a Service.
func NewService(db *pgxpool.Pool, assets assetStore, findings findingStore) *Service {
	return &Service{db: db, assets: assets, findings: findings}
}

type holder struct{ asset, project string }

// running is what one image asset runs: its builds, the workloads, and the
// most reachable workload's exposure.
type running struct {
	digests   []string
	workloads []Workload
	exposure  domain.Exposure
	reason    string
}

func (r *running) add(w Workload, img Image) {
	if d := assetkey.NormalizeDigest(img.Digest); d != "" && !slices.Contains(r.digests, d) {
		r.digests = append(r.digests, d)
	}
	if !slices.ContainsFunc(r.workloads, func(x Workload) bool { return x.Identifier() == w.Identifier() }) {
		r.workloads = append(r.workloads, w)
	}
	if w.Exposure.Rank() > r.exposure.Rank() {
		r.exposure, r.reason = w.Exposure, w.ExposureReason
	}
}

// pull is what one Apply has recorded so far: the workload assets it saw
// and the deployed_as relations that are current. What the connector
// recorded before and isn't here any more is removed at the end.
type pull struct {
	connectorID string
	started     time.Time // workload assets created since are this pull's
	workloads   []string
	relFrom     []string
	relTo       []string
}

// record writes what one image asset runs: its deployed builds, a
// kubernetes asset per workload (deployed_as) with its exposure, and the
// image's exposure. It returns the projects whose priorities moved.
func (s *Service) record(ctx context.Context, p *pull, h holder, r *running) ([]string, error) {
	connectorID := p.connectorID
	slices.Sort(r.digests)
	if _, err := s.db.Exec(ctx, `
		UPDATE assets SET deployed_digests = $2, deployed_source = $3, deployed_at = now()
		WHERE id = $1 AND (deployed_digests IS DISTINCT FROM $2 OR deployed_source IS DISTINCT FROM $3)`,
		h.asset, r.digests, connectorID); err != nil {
		return nil, fmt.Errorf("record deployed builds: %w", err)
	}
	ids := make([]assetkey.Identity, len(r.workloads))
	for i, w := range r.workloads {
		ids[i] = assetkey.For(domain.AssetKubernetes, w.Identifier())
	}
	resolved, err := s.assets.ResolveIdentities(ctx, h.project, ids)
	if err != nil {
		return nil, fmt.Errorf("workload assets: %w", err)
	}
	workloadIDs := make([]string, len(resolved))
	for i, a := range resolved {
		workloadIDs[i] = a.ID
		p.relFrom, p.relTo = append(p.relFrom, h.asset), append(p.relTo, a.ID)
	}
	p.workloads = append(p.workloads, workloadIDs...)
	// The workload assets this pull created are the connector's to remove.
	if _, err := s.db.Exec(ctx, `
		UPDATE assets SET deployed_source = $2
		WHERE id = ANY($1::uuid[]) AND type = 'kubernetes' AND deployed_source IS NULL AND created_at >= $3`,
		workloadIDs, connectorID, p.started); err != nil {
		return nil, fmt.Errorf("claim workload assets: %w", err)
	}
	// One statement for every relation; one a person already made stays theirs.
	if _, err := s.db.Exec(ctx, `
		INSERT INTO asset_relations (from_asset_id, to_asset_id, kind, deployed_source)
		SELECT $1, w, $3, $4 FROM unnest($2::uuid[]) AS w
		ON CONFLICT (from_asset_id, to_asset_id, kind) DO NOTHING`,
		h.asset, workloadIDs, asset.DeployedAs, connectorID); err != nil {
		return nil, fmt.Errorf("deployed_as relations: %w", err)
	}
	for i, w := range r.workloads {
		if w.Exposure != domain.ExposureUnknown {
			if _, err := s.assets.RaiseExposure(ctx, resolved[i].ID, w.Exposure, w.ExposureReason); err != nil {
				return nil, err
			}
		}
	}
	if r.exposure == domain.ExposureUnknown {
		return nil, nil
	}
	raised, err := s.assets.RaiseExposure(ctx, h.asset, r.exposure, r.reason)
	if err != nil || !raised {
		return nil, err
	}
	moved, _, err := s.findings.Reprioritize(ctx, finding.PriorityScope{AssetID: h.asset})
	if err != nil {
		return nil, fmt.Errorf("re-rank image findings: %w", err)
	}
	return moved, nil
}

// Apply records a complete inventory read by one connector (of project
// projectID): every image asset of the project's organization holding a
// running build gets its deployed builds, a kubernetes asset per workload it
// runs in (deployed_as), and the workloads' exposure. What this connector
// recorded before and no longer sees goes: images lose their deployed builds,
// its deployed_as relations are removed, and so are the workload assets it
// created that nothing else holds.
func (s *Service) Apply(ctx context.Context, connectorID, projectID string, workloads []Workload) (Result, error) {
	p := &pull{connectorID: connectorID}
	if err := s.db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&p.started); err != nil {
		return Result{}, fmt.Errorf("deploy clock: %w", err)
	}
	var keys []string
	for _, w := range workloads {
		for _, img := range w.Images {
			keys = append(keys, assetkey.Image(img.Ref, img.Digest).Keys...)
		}
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	holders, err := s.holders(ctx, projectID, keys)
	if err != nil {
		return Result{}, err
	}

	byAsset := map[holder]*running{}
	for _, w := range workloads {
		for _, img := range w.Images {
			id := assetkey.Image(img.Ref, img.Digest)
			// The build's digest finds it wherever it was scanned; else its
			// repository.
			var found []holder
			for _, k := range id.Keys {
				if found = holders[k]; len(found) > 0 {
					break
				}
			}
			for _, h := range found {
				r := byAsset[h]
				if r == nil {
					r = &running{}
					byAsset[h] = r
				}
				r.add(w, img)
			}
		}
	}

	res := Result{Workloads: len(workloads), Images: len(byAsset)}
	projects := map[string]bool{}
	reranked := map[string]bool{}
	seen := []string{}
	for h, r := range byAsset {
		projects[h.project] = true
		seen = append(seen, h.asset)
		moved, err := s.record(ctx, p, h, r)
		if err != nil {
			return Result{}, err
		}
		for _, p := range moved {
			reranked[p] = true
		}
	}
	// Priority elects a dedup group's primary.
	for p := range reranked {
		if _, err := s.findings.Deduplicate(ctx, p); err != nil {
			return Result{}, fmt.Errorf("regroup after re-ranking: %w", err)
		}
	}
	if _, err := s.db.Exec(ctx, `
		UPDATE assets SET deployed_digests = '{}', deployed_at = now()
		WHERE deployed_source = $1 AND deployed_digests <> '{}' AND NOT (id = ANY(coalesce($2::uuid[], '{}')))`, connectorID, seen); err != nil {
		return Result{}, fmt.Errorf("clear builds no longer running: %w", err)
	}
	if err := s.removeGone(ctx, p); err != nil {
		return Result{}, err
	}
	res.Projects = len(projects)
	return res, nil
}

// removeGone deletes the connector's deployed_as relations this pull didn't
// record, then the workload assets it created that this pull didn't see and
// that nothing else holds: no findings or scans on them, and no relation
// left (a person's, or another connector's).
func (s *Service) removeGone(ctx context.Context, p *pull) error {
	if _, err := s.db.Exec(ctx, `
		DELETE FROM asset_relations r
		WHERE r.deployed_source = $1
		  AND NOT EXISTS (SELECT 1 FROM unnest($2::uuid[], $3::uuid[]) AS cur(f, t)
		                  WHERE cur.f = r.from_asset_id AND cur.t = r.to_asset_id)`,
		p.connectorID, p.relFrom, p.relTo); err != nil {
		return fmt.Errorf("remove relations no longer deployed: %w", err)
	}
	if _, err := s.db.Exec(ctx, `
		DELETE FROM assets a
		WHERE a.deployed_source = $1 AND a.type = 'kubernetes'
		  AND NOT (a.id = ANY(coalesce($2::uuid[], '{}')))
		  AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.asset_id = a.id)
		  AND NOT EXISTS (SELECT 1 FROM scans sc WHERE sc.asset_id = a.id)
		  AND NOT EXISTS (SELECT 1 FROM asset_relations r WHERE r.from_asset_id = a.id OR r.to_asset_id = a.id)`,
		p.connectorID, p.workloads); err != nil {
		return fmt.Errorf("remove workloads gone: %w", err)
	}
	return nil
}

// holders maps each key to the image assets holding it in the live projects
// of projectID's organization.
func (s *Service) holders(ctx context.Context, projectID string, keys []string) (map[string][]holder, error) {
	out := map[string][]holder{}
	if len(keys) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(ctx, `
		SELECT ak.key, ak.asset_id::text, ak.project_id::text
		FROM asset_keys ak
		JOIN assets a ON a.id = ak.asset_id AND a.type = 'container_image'
		JOIN projects p ON p.id = ak.project_id AND p.archived_at IS NULL
		JOIN teams t ON t.id = p.team_id
		WHERE ak.key = ANY($2)
		  AND t.org_id = (SELECT ct.org_id FROM projects cp JOIN teams ct ON ct.id = cp.team_id WHERE cp.id = $1)`,
		projectID, keys)
	if err != nil {
		return nil, fmt.Errorf("running image assets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var h holder
		if err := rows.Scan(&k, &h.asset, &h.project); err != nil {
			return nil, fmt.Errorf("running image assets: %w", err)
		}
		out[k] = append(out[k], h)
	}
	return out, rows.Err()
}
