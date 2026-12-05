package provenance

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xilasec/xila-api/internal/archive"
	"github.com/xilasec/xila-api/internal/ownership"
)

// Fetcher looks up the repository an image build came from.
type Fetcher interface {
	Name() string
	Handles(ref string) bool
	SourceRepo(ctx context.Context, ref, digest string) (string, error)
}

// Candidate is one image build to look up: the image asset, its repository
// (identifier) and the build's digest.
type Candidate struct {
	AssetID string
	Ref     string
	Digest  string
}

// Repository holds provenance_checks.
type Repository struct{ db *pgxpool.Pool }

// NewRepository constructs a Repository.
func NewRepository(db *pgxpool.Pool) *Repository { return &Repository{db: db} }

// Pending is up to limit image builds (current or running digests of live
// image assets) never looked up, or not since recheck.
func (r *Repository) Pending(ctx context.Context, recheck time.Duration, limit int) ([]Candidate, error) {
	rows, err := r.db.Query(ctx, `
		SELECT DISTINCT ON (d.digest) a.id::text, a.identifier, d.digest
		FROM assets a
		JOIN projects p ON p.id = a.project_id
		CROSS JOIN LATERAL unnest(a.current_digests || a.deployed_digests) AS d(digest)
		LEFT JOIN provenance_checks c ON c.digest = d.digest
		WHERE a.type = 'container_image' AND`+archive.Project("p")+`
		  AND (c.digest IS NULL OR c.checked_at < now() - make_interval(secs => $1))
		ORDER BY d.digest, c.checked_at NULLS FIRST
		LIMIT $2`, recheck.Seconds(), limit)
	if err != nil {
		return nil, fmt.Errorf("pending provenance: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Candidate, error) {
		var c Candidate
		return c, row.Scan(&c.AssetID, &c.Ref, &c.Digest)
	})
	if err != nil {
		return nil, fmt.Errorf("pending provenance: %w", err)
	}
	return out, nil
}

// Record stores a lookup's outcome.
func (r *Repository) Record(ctx context.Context, c Candidate, repoURL, source, failure string) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO provenance_checks (digest, asset_id, repo_url, source, error, checked_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (digest) DO UPDATE SET asset_id = EXCLUDED.asset_id, repo_url = EXCLUDED.repo_url,
		    source = EXCLUDED.source, error = EXCLUDED.error, checked_at = now()`,
		c.Digest, c.AssetID, repoURL, source, failure)
	if err != nil {
		return fmt.Errorf("record provenance: %w", err)
	}
	return nil
}

type store interface {
	Pending(ctx context.Context, recheck time.Duration, limit int) ([]Candidate, error)
	Record(ctx context.Context, c Candidate, repoURL, source, failure string) error
}

// claimer applies a provenance signal to an image asset
// (ownership.Service).
type claimer interface {
	ClaimAsset(ctx context.Context, assetID string, sig ownership.Signal) (bool, error)
}

// Service sweeps image builds for their provenance.
type Service struct {
	repo     store
	owners   claimer
	fetchers []Fetcher
	recheck  time.Duration
	batch    int
}

// NewService constructs a Service; fetchers are tried in order for each
// build (the first naming a repository wins).
func NewService(repo store, owners claimer, recheck time.Duration, batch int, fetchers ...Fetcher) *Service {
	return &Service{repo: repo, owners: owners, fetchers: fetchers, recheck: recheck, batch: batch}
}

// Result tallies one sweep.
type Result struct {
	Checked int `json:"checked"`
	Found   int `json:"found"`
	Moved   int `json:"moved"`
}

// Sweep looks up the pending builds and hands what their provenance says to
// ownership. A lookup that fails is recorded and retried after recheck; it
// never stops the sweep.
func (s *Service) Sweep(ctx context.Context) (Result, error) {
	var res Result
	pending, err := s.repo.Pending(ctx, s.recheck, s.batch)
	if err != nil {
		return res, err
	}
	for _, c := range pending {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		res.Checked++
		repo, source, failure := s.lookup(ctx, c)
		if err := s.repo.Record(ctx, c, repo, source, failure); err != nil {
			return res, err
		}
		if repo == "" {
			continue
		}
		res.Found++
		moved, err := s.owners.ClaimAsset(ctx, c.AssetID, ownership.Signal{Source: ownership.SourceProvenance, RepoURL: repo,
			Evidence: "build provenance of " + c.Digest + " (" + source + ") names " + repo})
		if err != nil {
			slog.WarnContext(ctx, "provenance: claiming the image failed", "asset_id", c.AssetID, "error", err)
			continue
		}
		if moved {
			res.Moved++
		}
	}
	return res, nil
}

// lookup asks each fetcher that handles the image; the first repository
// wins. failure is the last error, only when no fetcher answered at all (one
// that answered "no repository" is an answer).
func (s *Service) lookup(ctx context.Context, c Candidate) (repo, source, failure string) {
	answered := false
	for _, f := range s.fetchers {
		if !f.Handles(c.Ref) {
			continue
		}
		r, err := f.SourceRepo(ctx, c.Ref, c.Digest)
		if err != nil {
			failure = f.Name() + ": " + publicError(err)
			continue
		}
		if r != "" {
			return r, f.Name(), ""
		}
		answered = true
	}
	if answered {
		return "", "", ""
	}
	return "", "", failure
}

// publicError keeps a lookup error to what may be stored: the registry's own
// words stay in the log.
func publicError(err error) string {
	if errors.Is(err, errNeedsCredentials) {
		return errNeedsCredentials.Error()
	}
	return "lookup failed"
}

// Run sweeps every interval until ctx is done (0 = off).
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		res, err := s.Sweep(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			slog.WarnContext(ctx, "provenance sweep failed", "error", err)
		case err == nil:
			slog.InfoContext(ctx, "provenance sweep complete", "checked", res.Checked, "found", res.Found, "moved", res.Moved)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
