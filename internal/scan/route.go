package scan

import (
	"context"
	"log/slog"
	"maps"
	"slices"

	"github.com/xilasec/xila-api/internal/cloudroute"
	"github.com/xilasec/xila-api/internal/scanner"
)

// cloudRouter decides where a router project's cloud findings belong
// (cloudroute.Repository satisfies it).
type cloudRouter interface {
	IsRouter(ctx context.Context, projectID string) (bool, error)
	Owners(ctx context.Context, routerID string, targets []cloudroute.Target) ([]string, error)
	RoutedProjects(ctx context.Context, routerID, scanner string) ([]string, error)
}

// WithRouting lets a router project's split scans (an organization-wide
// cloud export) file each finding in the project that owns its resource
// (internal/cloudroute).
func (s *Service) WithRouting(r cloudRouter) *Service {
	s.routing = r
	return s
}

// route files a router project's split scan in the projects owning its
// resources: each gets its share as a scan of its own (routed_from = the
// router), run through the whole pipeline there, so dedup, auto-close, alerts
// and gates work per project. A project that holds findings this router
// filed earlier gets its share even when it is empty, so its fixed findings
// close. It returns the router's own share: findings no project owns. A
// share that fails is logged and left for the next export; the others go on.
func (s *Service) route(ctx context.Context, sc Scan, parser scanner.Parser, parsed []scanner.ParsedFinding, closeMissing, trySkip bool) ([]scanner.ParsedFinding, error) {
	if s.routing == nil || sc.RoutedFrom != nil || !(sc.SplitAssets || (sc.AssetID == nil && scanner.SplitsAssets(parser))) {
		return parsed, nil
	}
	on, err := s.routing.IsRouter(ctx, sc.ProjectID)
	if err != nil || !on {
		return parsed, err
	}
	targets := make([]cloudroute.Target, len(parsed))
	for i, pf := range parsed {
		if ident, t := scanner.AssetOf(pf); ident != "" {
			targets[i].Keys = identityOf(t, ident).Keys
		}
		targets[i].GCPProject, _ = pf.Metadata["gcp_project"].(string)
		targets[i].GCPFolders = metaStrings(pf.Metadata["gcp_folders"])
	}
	owners, err := s.routing.Owners(ctx, sc.ProjectID, targets)
	if err != nil {
		return nil, err
	}
	shares := map[string][]scanner.ParsedFinding{}
	var own []scanner.ParsedFinding
	for i, pf := range parsed {
		if owners[i] == "" {
			own = append(own, pf)
		} else {
			shares[owners[i]] = append(shares[owners[i]], pf)
		}
	}
	if closeMissing {
		earlier, err := s.routing.RoutedProjects(ctx, sc.ProjectID, sc.Scanner)
		if err != nil {
			return nil, err
		}
		for _, p := range earlier {
			if _, ok := shares[p]; !ok {
				shares[p] = nil
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(shares)) {
		child, err := s.scans.Create(ctx, Scan{
			ProjectID:   p,
			Scanner:     sc.Scanner,
			Category:    sc.Category,
			CommitSHA:   sc.CommitSHA,
			SplitAssets: true,
			RoutedFrom:  &sc.ProjectID,
		})
		if err != nil {
			slog.ErrorContext(ctx, "routed scan not created", "error", err, "router_scan_id", sc.ID, "project_id", p)
			continue
		}
		if _, err := s.processParsed(ctx, child, parser, shares[p], closeMissing, trySkip); err != nil {
			slog.ErrorContext(ctx, "routed scan failed", "error", err, "router_scan_id", sc.ID, "scan_id", child.ID)
		}
	}
	slog.InfoContext(ctx, "cloud findings routed", "scan_id", sc.ID, "projects", len(shares),
		"routed", len(parsed)-len(own), "kept", len(own))
	return own, nil
}

// metaStrings reads a metadata list (a []string, or a []any after a JSON
// round trip).
func metaStrings(v any) []string {
	switch l := v.(type) {
	case []string:
		return l
	case []any:
		out := make([]string, 0, len(l))
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
