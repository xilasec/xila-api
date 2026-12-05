// Package cloudroute files the findings of an organization-wide cloud
// posture export (Security Command Center) in the projects that own the
// resources they are about. The export is uploaded into a router project; a
// finding goes to the project an asset key of its resource belongs to (the
// image or machine that project scans), else to the project an admin route
// names for the resource's cloud project or folder, else it stays in the
// router.
package cloudroute

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Errors.
var (
	ErrNotFound     = errors.New("cloud route not found")
	ErrDuplicate    = errors.New("a route for that cloud project or folder already exists")
	ErrOtherOrg     = errors.New("a route's project must be in the router's organization")
	ErrSelf         = errors.New("a route must name another project than the router")
	ErrNoProject    = errors.New("project not found")
	ErrInvalidRoute = errors.New("invalid route")
)

// Route kinds: what of a finding's resource a route matches.
const (
	KindGCPProject = "gcp_project" // the resource's Google Cloud project (id or display name)
	KindGCPFolder  = "gcp_folder"  // a folder above the resource (display name)
)

// Route files the findings about one cloud project or folder in a project.
type Route struct {
	ID              string    `json:"id"`
	RouterProjectID string    `json:"router_project_id"`
	Kind            string    `json:"kind"`
	Value           string    `json:"value"`
	ProjectID       string    `json:"project_id"`
	CreatedAt       time.Time `json:"created_at"`
}

// Target is what one finding says about where its resource lives.
type Target struct {
	Keys       []string // the resource's asset keys (internal/assetkey)
	GCPProject string   // its Google Cloud project
	GCPFolders []string // the folders above it
}

// Repository stores routers and routes and decides owners.
type Repository struct {
	db *pgxpool.Pool
}

// NewRepository constructs a Repository.
func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

// IsRouter reports whether a project routes its cloud findings.
func (r *Repository) IsRouter(ctx context.Context, projectID string) (bool, error) {
	var on bool
	err := r.db.QueryRow(ctx, `SELECT cloud_router FROM projects WHERE id = $1`, projectID).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNoProject
	}
	if err != nil {
		return false, fmt.Errorf("cloud router: %w", err)
	}
	return on, nil
}

// SetRouter turns a project's routing on or off. Turning it off moves no
// finding back: later exports simply stay in the router.
func (r *Repository) SetRouter(ctx context.Context, projectID string, on bool) error {
	tag, err := r.db.Exec(ctx, `UPDATE projects SET cloud_router = $2 WHERE id = $1`, projectID, on)
	if err != nil {
		return fmt.Errorf("set cloud router: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNoProject
	}
	return nil
}

const routeColumns = `id::text, router_project_id::text, kind, value, project_id::text, created_at`

// List returns a router's routes.
func (r *Repository) List(ctx context.Context, routerID string) ([]Route, error) {
	rows, err := r.db.Query(ctx, `SELECT `+routeColumns+` FROM cloud_routes WHERE router_project_id = $1 ORDER BY kind, value`, routerID)
	if err != nil {
		return nil, fmt.Errorf("list cloud routes: %w", err)
	}
	defer rows.Close()
	out := []Route{}
	for rows.Next() {
		var rt Route
		if err := rows.Scan(&rt.ID, &rt.RouterProjectID, &rt.Kind, &rt.Value, &rt.ProjectID, &rt.CreatedAt); err != nil {
			return nil, fmt.Errorf("list cloud routes: %w", err)
		}
		out = append(out, rt)
	}
	return out, rows.Err()
}

// Validate checks a route before it is stored.
func (rt *Route) Validate() error {
	rt.Value = strings.TrimSpace(rt.Value)
	switch {
	case rt.Kind != KindGCPProject && rt.Kind != KindGCPFolder:
		return fmt.Errorf("%w: kind must be %s or %s", ErrInvalidRoute, KindGCPProject, KindGCPFolder)
	case rt.Value == "":
		return fmt.Errorf("%w: value is required", ErrInvalidRoute)
	case rt.ProjectID == "":
		return fmt.Errorf("%w: project_id is required", ErrInvalidRoute)
	case rt.ProjectID == rt.RouterProjectID:
		return ErrSelf
	}
	return nil
}

// Create stores a route.
func (r *Repository) Create(ctx context.Context, rt Route) (Route, error) {
	if err := rt.Validate(); err != nil {
		return Route{}, err
	}
	var out Route
	err := r.db.QueryRow(ctx, `
		INSERT INTO cloud_routes (router_project_id, kind, value, project_id)
		VALUES ($1, $2, $3, $4) RETURNING `+routeColumns,
		rt.RouterProjectID, rt.Kind, rt.Value, rt.ProjectID).
		Scan(&out.ID, &out.RouterProjectID, &out.Kind, &out.Value, &out.ProjectID, &out.CreatedAt)
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch {
		case pgErr.Code == "23505":
			return Route{}, ErrDuplicate
		case pgErr.Code == "23503":
			return Route{}, ErrNoProject
		case pgErr.ConstraintName == "cloud_routes_same_org":
			return Route{}, ErrOtherOrg
		case pgErr.Code == "22P02": // not a uuid
			return Route{}, ErrNoProject
		}
	}
	if err != nil {
		return Route{}, fmt.Errorf("create cloud route: %w", err)
	}
	return out, nil
}

// Delete removes a router's route.
func (r *Repository) Delete(ctx context.Context, routerID, id string) error {
	tag, err := r.db.Exec(ctx, `DELETE FROM cloud_routes WHERE router_project_id = $1 AND id = $2`, routerID, id)
	if err != nil {
		return fmt.Errorf("delete cloud route: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Owners returns the project each target's findings belong in (aligned with
// targets; "" = the router keeps them). An asset key wins: the one other
// live project of the router's organization holding any of the target's
// keys. Keys held by two or more projects decide nothing (the router keeps
// it rather than guess). Then a route for the target's cloud project, then
// one for a folder above it.
func (r *Repository) Owners(ctx context.Context, routerID string, targets []Target) ([]string, error) {
	out := make([]string, len(targets))
	if len(targets) == 0 {
		return out, nil
	}
	var keys []string
	for _, t := range targets {
		keys = append(keys, t.Keys...)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)

	holders := map[string][]string{} // key -> projects holding it
	rows, err := r.db.Query(ctx, `
		SELECT DISTINCT ak.key, ak.project_id::text
		FROM asset_keys ak
		JOIN projects p ON p.id = ak.project_id AND p.archived_at IS NULL
		JOIN teams t ON t.id = p.team_id
		WHERE ak.key = ANY($2) AND ak.project_id <> $1
		  AND t.org_id = (SELECT rt.org_id FROM projects rp JOIN teams rt ON rt.id = rp.team_id WHERE rp.id = $1)`,
		routerID, keys)
	if err != nil {
		return nil, fmt.Errorf("cloud route owners: %w", err)
	}
	for rows.Next() {
		var k, p string
		if err := rows.Scan(&k, &p); err != nil {
			rows.Close()
			return nil, fmt.Errorf("cloud route owners: %w", err)
		}
		holders[k] = append(holders[k], p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("cloud route owners: %w", err)
	}

	routes := map[[2]string]string{} // (kind, lower(value)) -> project
	rrows, err := r.db.Query(ctx, `
		SELECT cr.kind, cr.value, cr.project_id::text FROM cloud_routes cr
		JOIN projects p ON p.id = cr.project_id AND p.archived_at IS NULL
		WHERE cr.router_project_id = $1`, routerID)
	if err != nil {
		return nil, fmt.Errorf("cloud routes: %w", err)
	}
	for rrows.Next() {
		var kind, value, p string
		if err := rrows.Scan(&kind, &value, &p); err != nil {
			rrows.Close()
			return nil, fmt.Errorf("cloud routes: %w", err)
		}
		routes[[2]string{kind, strings.ToLower(value)}] = p
	}
	rrows.Close()
	if err := rrows.Err(); err != nil {
		return nil, fmt.Errorf("cloud routes: %w", err)
	}

	for i, t := range targets {
		out[i] = owner(t, holders, routes)
	}
	return out, nil
}

// owner decides one target's project (see Owners).
func owner(t Target, holders map[string][]string, routes map[[2]string]string) string {
	var byKey []string
	for _, k := range t.Keys {
		for _, p := range holders[k] {
			if !slices.Contains(byKey, p) {
				byKey = append(byKey, p)
			}
		}
	}
	switch len(byKey) {
	case 1:
		return byKey[0]
	case 0:
	default:
		return "" // two projects scan it: don't guess
	}
	if p, ok := routes[[2]string{KindGCPProject, strings.ToLower(t.GCPProject)}]; ok && t.GCPProject != "" {
		return p
	}
	for _, f := range t.GCPFolders {
		if p, ok := routes[[2]string{KindGCPFolder, strings.ToLower(f)}]; ok && f != "" {
			return p
		}
	}
	return ""
}

// RoutedProjects lists the projects holding live findings a router filed
// there with this scanner. Each gets the next export's share even when it is
// empty, so a fixed finding there is closed.
func (r *Repository) RoutedProjects(ctx context.Context, routerID, scanner string) ([]string, error) {
	rows, err := r.db.Query(ctx, `
		SELECT DISTINCT f.project_id::text FROM findings f
		JOIN scans s ON s.id = f.last_scan_id
		JOIN projects p ON p.id = f.project_id AND p.archived_at IS NULL
		WHERE s.routed_from = $1 AND f.scanner = $2 AND f.status IN ('open', 'confirmed') AND f.archived_at IS NULL`,
		routerID, scanner)
	if err != nil {
		return nil, fmt.Errorf("routed projects: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("routed projects: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
