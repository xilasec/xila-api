package ownership

import (
	"context"
	"fmt"
	"log/slog"
)

type store interface {
	RepoKey(ctx context.Context, projectID string) (string, error)
	Owner(ctx context.Context, projectID, repoURL string) (string, bool, error)
	FillRepoURL(ctx context.Context, projectID, repoURL string) (bool, error)
	Holder(ctx context.Context, projectID string, keys []string) (assetID, source string, err error)
	OwnedElsewhere(ctx context.Context, projectID string, keys []string) (string, error)
	Mark(ctx context.Context, assetID string, sig Signal) error
	Move(ctx context.Context, assetID, toProject string, sig Signal, actor string, supersede bool) (MoveResult, error)
	AssetOwner(ctx context.Context, assetID string) (projectID, source string, err error)
}

// regrouper re-elects a project's dedup groups (finding.Repository): a move
// takes findings out of one project's groups and into another's.
type regrouper interface {
	Deduplicate(ctx context.Context, projectID string) (int, error)
}

// Service applies ownership.
type Service struct {
	repo    store
	regroup regrouper
}

// NewService constructs a Service.
func NewService(repo store, regroup regrouper) *Service {
	return &Service{repo: repo, regroup: regroup}
}

// Decision is where an image's report belongs, and the signal to record on
// its asset there (nil: nothing new to record).
type Decision struct {
	Project string
	Signal  *Signal
}

// FileImage decides where a report about an image (its identity keys)
// uploaded to projectID belongs, moving the image there first when a signal
// says it is built from another project's repository:
//
//   - the strongest signal names this project's repository: it stays, and the
//     signal is recorded;
//   - it names another project's repository and this project is no
//     repository project: the image moves there (this project's copy with its
//     findings), unless a person put it here;
//   - no signal acts, this project is no repository project, and another
//     project of the organization owns the image: the report goes there.
//
// Otherwise the report stays where it was uploaded.
func (s *Service) FileImage(ctx context.Context, projectID string, keys []string, signals []Signal) (Decision, error) {
	d := Decision{Project: projectID}
	repoKey, err := s.repo.RepoKey(ctx, projectID)
	if err != nil {
		return d, err
	}
	if sig, ok := Strongest(signals); ok {
		owner, found, err := s.repo.Owner(ctx, projectID, sig.RepoURL)
		if err != nil {
			return d, err
		}
		switch {
		case found && owner == projectID:
			d.Signal = &sig
			return d, nil
		case found && repoKey == "":
			if stay, err := s.moveHolder(ctx, projectID, owner, keys, sig); err != nil || stay {
				return d, err
			}
			d.Project, d.Signal = owner, &sig
			return d, nil
		}
	}
	if repoKey != "" {
		return d, nil
	}
	owner, err := s.repo.OwnedElsewhere(ctx, projectID, keys)
	if err != nil || owner == "" {
		return d, err
	}
	if stay, err := s.moveHolder(ctx, projectID, owner, keys, Signal{Evidence: "owned by another project"}); err != nil || stay {
		return d, err
	}
	d.Project = owner
	return d, nil
}

// moveHolder moves projectID's copy of the image (if any) to owner; stay is
// true when a person put it in projectID, which automation leaves alone.
func (s *Service) moveHolder(ctx context.Context, projectID, owner string, keys []string, sig Signal) (stay bool, err error) {
	holder, source, err := s.repo.Holder(ctx, projectID, keys)
	if err != nil || holder == "" {
		return false, err
	}
	if source == SourceManual {
		return true, nil
	}
	_, err = s.move(ctx, holder, owner, sig, "system", true)
	return false, err
}

func (s *Service) move(ctx context.Context, assetID, to string, sig Signal, actor string, supersede bool) (MoveResult, error) {
	res, err := s.repo.Move(ctx, assetID, to, sig, actor, supersede)
	if err != nil {
		return res, err
	}
	if res.From == res.To {
		return res, nil
	}
	slog.InfoContext(ctx, "asset moved to its owner", "asset_id", assetID, "from", res.From, "to", res.To,
		"source", sig.Source, "findings", res.Findings, "superseded", res.Superseded)
	if s.regroup != nil {
		for _, p := range []string{res.From, res.To} {
			if _, err := s.regroup.Deduplicate(ctx, p); err != nil {
				return res, fmt.Errorf("regroup after move: %w", err)
			}
		}
	}
	return res, nil
}

// ClaimAsset applies a signal learned about an image after the fact (its
// build provenance, internal/provenance): an image in a project without a
// repository moves to the project of the repository the signal names, by the
// same rules as FileImage. A weaker signal never overrides a stronger one
// that placed the asset (a CI job beats provenance), nor a person. Returns
// whether it moved.
func (s *Service) ClaimAsset(ctx context.Context, assetID string, sig Signal) (bool, error) {
	project, current, err := s.repo.AssetOwner(ctx, assetID)
	if err != nil || current == SourceManual || rank[current] > rank[sig.Source] {
		return false, err
	}
	owner, found, err := s.repo.Owner(ctx, project, sig.RepoURL)
	if err != nil || !found {
		return false, err
	}
	if owner == project {
		return false, s.repo.Mark(ctx, assetID, sig)
	}
	repoKey, err := s.repo.RepoKey(ctx, project)
	if err != nil || repoKey != "" {
		return false, err
	}
	res, err := s.move(ctx, assetID, owner, sig, "system", true)
	return err == nil && res.From != res.To, err
}

// Mark records on an asset the signal that keeps it in its project.
func (s *Service) Mark(ctx context.Context, assetID string, sig Signal) error {
	return s.repo.Mark(ctx, assetID, sig)
}

// NoteRepository fills a project's empty repo_url from a source scan's CI
// context (the repository its CI job ran in), when no other project of the
// organization claims that repository.
func (s *Service) NoteRepository(ctx context.Context, projectID, repoURL string) error {
	filled, err := s.repo.FillRepoURL(ctx, projectID, repoURL)
	if filled {
		slog.InfoContext(ctx, "project repository set from its CI", "project_id", projectID, "repo_url", repoURL)
	}
	return err
}

// MoveAsset moves an asset to another project by hand: the move is the
// asset's owner from now on, which automation never overrides. A project that
// already has its own asset for the image is refused (ErrTargetHasImage).
func (s *Service) MoveAsset(ctx context.Context, assetID, toProject, actor string) (MoveResult, error) {
	res, err := s.move(ctx, assetID, toProject, Signal{Source: SourceManual, Evidence: "moved by a person"}, actor, false)
	if err != nil {
		return res, err
	}
	if res.From == res.To {
		// Already there: pinning it is still the person's decision.
		return res, s.repo.Mark(ctx, assetID, Signal{Source: SourceManual, Evidence: "kept here by a person"})
	}
	return res, nil
}
