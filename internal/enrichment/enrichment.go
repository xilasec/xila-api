// Package enrichment attaches exploit-aware signals (EPSS, KEV catalogs) to findings
// and recomputes their priority, so the backlog can be ordered by real risk
// rather than raw severity.
package enrichment

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/notify"
)

// exploitableEPSS is the EPSS probability at/above which a finding is considered
// newly exploitable (matching the portfolio threshold).
const exploitableEPSS = 0.5

// EPSSSource returns EPSS probabilities (0–1) for the given CVEs.
type EPSSSource interface {
	Scores(ctx context.Context, cves []string) (map[string]float64, error)
}

// kevStore keeps each KEV catalog's last successful download (KEVRepository).
type kevStore interface {
	Replace(ctx context.Context, source string, list KEVList) error
	Failed(ctx context.Context, source string, cause error) error
	Assertions(ctx context.Context, sources []string) (KEVAssertions, error)
	Status(ctx context.Context) ([]KEVCatalogStatus, error)
}

// findingStore is the slice of the finding repository enrichment needs.
type findingStore interface {
	ListEnrichable(ctx context.Context) ([]finding.Enrichable, error)
	ListEnrichableScan(ctx context.Context, scanID string) ([]finding.Enrichable, error)
	SetEnrichment(ctx context.Context, id string, epss *float64, kevSources []string, ransomware bool, kevDueDate *time.Time, priority float64) error
}

// epssCache keeps the last EPSS score fetched per CVE (EPSSRepository).
type epssCache interface {
	SaveEPSS(ctx context.Context, scores map[string]float64) error
	CachedEPSS(ctx context.Context, cves []string) (map[string]float64, error)
}

// eventNotifier dispatches events (notify.Service satisfies it). Optional.
type eventNotifier interface {
	Notify(ctx context.Context, e notify.Event)
}

// exploitedOpener opens EU CRA Article 14 reporting cases for findings that
// became actively exploited (cra.Service). Optional.
type exploitedOpener interface {
	OpenExploited(ctx context.Context, projectID string) (int, error)
}

// Service enriches findings from the configured exploit-intel sources.
type Service struct {
	findings findingStore
	epss     EPSSSource
	catalogs []KEVCatalog // the configured KEV catalogs (KEV_SOURCES)
	kev      kevStore
	notifier eventNotifier   // optional
	cra      exploitedOpener // optional
	cache    epssCache       // optional: without it ingest stamps KEV only
}

// NewService wires the enrichment dependencies. notifier may be nil.
func NewService(findings findingStore, epss EPSSSource, catalogs []KEVCatalog, kev kevStore, notifier eventNotifier) *Service {
	return &Service{findings: findings, epss: epss, catalogs: catalogs, kev: kev, notifier: notifier}
}

// WithCRA opens CRA reporting cases as soon as a finding lands on the KEV list.
func (s *Service) WithCRA(o exploitedOpener) *Service {
	s.cra = o
	return s
}

// WithEPSSCache keeps every run's EPSS scores, so ingest (ApplyToScan) can
// stamp them without a network call.
func (s *Service) WithEPSSCache(c epssCache) *Service {
	s.cache = c
	return s
}

// Name identifies the ingest pass in logs (scan.Applier).
func (s *Service) Name() string { return "enrichment" }

// Result reports one enrichment run.
type Result struct {
	Findings  int               `json:"enriched"`
	KEV       map[string]int    `json:"kev_sources"` // ids stored per catalog downloaded this run
	KEVFailed map[string]string `json:"kev_failed"`  // error per catalog that failed (its last list kept)
}

// KEVStatus lists each KEV catalog's sync state.
func (s *Service) KEVStatus(ctx context.Context) ([]KEVCatalogStatus, error) {
	return s.kev.Status(ctx)
}

// kevFreshFor is how long a catalog's last successful download is reused
// instead of fetched again. The catalogs change daily at most, while an
// "enrich now" (or a burst of them) would otherwise page through each one
// every time: ENISA's API answers 403 to a client that does that.
const kevFreshFor = 30 * time.Minute

// syncKEV downloads every configured catalog that wasn't synced within
// kevFreshFor and replaces the ones that succeeded. A failed catalog keeps the
// ids it last delivered: an outage never silently clears a finding's KEV flag.
func (s *Service) syncKEV(ctx context.Context, res *Result) error {
	fresh := map[string]bool{}
	if status, err := s.kev.Status(ctx); err == nil {
		for _, st := range status {
			fresh[st.Source] = st.SyncedAt != nil && time.Since(*st.SyncedAt) < kevFreshFor &&
				(st.FailedAt == nil || st.FailedAt.Before(*st.SyncedAt))
		}
	}
	for _, c := range s.catalogs {
		if fresh[c.Name()] {
			continue
		}
		list, err := c.Fetch(ctx)
		if err == nil {
			err = s.kev.Replace(ctx, c.Name(), list)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			res.KEVFailed[c.Name()] = err.Error()
			if ferr := s.kev.Failed(ctx, c.Name(), err); ferr != nil {
				return ferr
			}
			slog.WarnContext(ctx, "kev catalog failed", "source", c.Name(), "error", err)
			continue
		}
		res.KEV[c.Name()] = len(list.IDs)
	}
	return nil
}

// Enrich downloads the KEV catalogs, fetches EPSS for every CVE referenced by
// a finding, and updates each finding's signals and priority.
func (s *Service) Enrich(ctx context.Context) (Result, error) {
	res := Result{KEV: map[string]int{}, KEVFailed: map[string]string{}}
	if err := s.syncKEV(ctx, &res); err != nil {
		return res, err
	}
	findings, err := s.findings.ListEnrichable(ctx)
	if err != nil {
		return res, err
	}
	if len(findings) == 0 {
		return res, nil
	}
	epssMap, err := s.epss.Scores(ctx, cvesOf(findings))
	if err != nil {
		return res, err
	}
	if s.cache != nil {
		if err := s.cache.SaveEPSS(ctx, epssMap); err != nil {
			return res, err
		}
	}
	res.Findings, err = s.stamp(ctx, "", findings, epssMap, false)
	return res, err
}

// ApplyToScan stamps a scan's findings at ingest from what is already stored:
// the KEV catalogs' last downloads and the cached EPSS scores. No network:
// a new finding for a known-exploited CVE is flagged (and ranked, gated and
// alerted on) the moment it lands rather than at the next scheduled run. A
// CVE the cache has never seen keeps whatever EPSS the finding had; the
// schedule fills it in.
func (s *Service) ApplyToScan(ctx context.Context, projectID, scanID string) (int, error) {
	findings, err := s.findings.ListEnrichableScan(ctx, scanID)
	if err != nil || len(findings) == 0 {
		return 0, err
	}
	epssMap := map[string]float64{}
	if s.cache != nil {
		if epssMap, err = s.cache.CachedEPSS(ctx, cvesOf(findings)); err != nil {
			return 0, err
		}
	}
	return s.stamp(ctx, projectID, findings, epssMap, true)
}

// cvesOf lists the distinct CVE ids the findings reference.
func cvesOf(findings []finding.Enrichable) []string {
	seen := map[string]struct{}{}
	var cves []string
	for _, f := range findings {
		for _, cve := range f.CVE {
			if _, ok := seen[cve]; !ok {
				seen[cve] = struct{}{}
				cves = append(cves, cve)
			}
		}
	}
	return cves
}

// stamp writes each finding's EPSS, KEV facts and priority, then announces the
// findings that just became exploitable and opens CRA cases (projectID scopes
// that sweep; "" is every project). With keepMissing, a finding none of whose
// CVEs has a score keeps its current EPSS instead of losing it.
func (s *Service) stamp(ctx context.Context, projectID string, findings []finding.Enrichable, epssMap map[string]float64, keepMissing bool) (int, error) {
	names := make([]string, len(s.catalogs))
	for i, c := range s.catalogs {
		names[i] = c.Name()
	}
	assertions, err := s.kev.Assertions(ctx, names)
	if err != nil {
		return 0, err
	}

	var newlyExploitable []finding.Enrichable
	anyKEV := false
	n := 0
	for _, f := range findings {
		var epss *float64
		var maxEPSS float64
		scored := false
		for _, cve := range f.CVE {
			if v, ok := epssMap[cve]; ok {
				scored = true
				maxEPSS = max(maxEPSS, v)
			}
		}
		if !scored && keepMissing && f.EPSS != nil {
			maxEPSS = *f.EPSS
		}
		kevSources := KEVSourcesFor(f.IDs, assertions.Sources)
		ransomware := RansomwareFor(f.IDs, assertions.Ransomware)
		kevDueDate := KEVDueDateFor(f.IDs, assertions.DueDates)
		kev := len(kevSources) > 0
		if kev {
			anyKEV = true
		}
		if maxEPSS > 0 {
			epss = &maxEPSS
		}

		// A finding "becomes exploitable" when it newly lands on the KEV list or
		// crosses the high-EPSS threshold.
		oldEPSS := 0.0
		if f.EPSS != nil {
			oldEPSS = *f.EPSS
		}
		becameKEV := kev && !f.KEV
		becameHighEPSS := maxEPSS >= exploitableEPSS && oldEPSS < exploitableEPSS
		if becameKEV || becameHighEPSS {
			newlyExploitable = append(newlyExploitable, f)
		}

		x := domain.Exploitability{EPSS: maxEPSS, KEV: kev, Maturity: f.ExploitMaturity, Malicious: f.Malicious}
		if err := s.findings.SetEnrichment(ctx, f.ID, epss, kevSources, ransomware, kevDueDate,
			f.Weights.Priority(f.Severity, x, f.Reachability(), f.AssetExposure)); err != nil {
			return n, err
		}
		n++
	}

	s.notifyExploitable(ctx, newlyExploitable)
	// KEV-listed findings of in-scope products start the CRA reporting clock
	// now, not at the next sweep (a case already open is left alone).
	if s.cra != nil && anyKEV {
		if _, err := s.cra.OpenExploited(ctx, projectID); err != nil {
			return n, fmt.Errorf("open cra cases: %w", err)
		}
	}
	return n, nil
}

// KEVSourcesFor returns the catalogs (sorted) asserting any of a finding's
// vulnerability ids — its CVEs, its rule id and their known aliases — so a
// CISA entry for a CVE also flags the GHSA record of the same flaw.
func KEVSourcesFor(ids []string, assertions map[string][]string) []string {
	set := map[string]bool{}
	for _, id := range ids {
		for _, src := range assertions[strings.ToUpper(id)] {
			set[src] = true
		}
	}
	return sortedSources(set)
}

// RansomwareFor reports whether a KEV catalog marks any of a finding's
// vulnerability ids as used in ransomware campaigns.
func RansomwareFor(ids []string, ransomware map[string]bool) bool {
	for _, id := range ids {
		if ransomware[strings.ToUpper(id)] {
			return true
		}
	}
	return false
}

// KEVDueDateFor returns the earliest required-action due date any configured
// catalog publishes for any of a finding's vulnerability ids, or nil when
// none does.
func KEVDueDateFor(ids []string, dueDates map[string]time.Time) *time.Time {
	var best *time.Time
	for _, id := range ids {
		if d, ok := dueDates[strings.ToUpper(id)]; ok {
			if best == nil || d.Before(*best) {
				due := d
				best = &due
			}
		}
	}
	return best
}

// notifyExploitable fires one summary alert when findings newly become
// exploitable (KEV / high EPSS). Best-effort, async, portfolio-wide (global).
func (s *Service) notifyExploitable(ctx context.Context, findings []finding.Enrichable) {
	if s.notifier == nil || len(findings) == 0 {
		return
	}
	titles := make([]string, 0, 3)
	for _, f := range findings {
		if len(titles) < 3 {
			titles = append(titles, f.Title)
		}
	}
	go s.notifier.Notify(context.WithoutCancel(ctx), notify.Event{
		Type:     notify.EventExploitable,
		Title:    fmt.Sprintf("%d finding(s) newly exploitable (KEV / high EPSS)", len(findings)),
		Text:     strings.Join(titles, "\n"),
		Severity: "critical",
		Fields:   map[string]string{"count": strconv.Itoa(len(findings))},
	})
}
