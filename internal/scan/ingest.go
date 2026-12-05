package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xilasec/xila-api/internal/assetkey"
	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/notify"
	"github.com/xilasec/xila-api/internal/ownership"
	"github.com/xilasec/xila-api/internal/scanner"
)

// ErrProjectNotFound is returned when ingesting against a missing project.
var ErrProjectNotFound = errors.New("project not found")

// ErrUnknownScanner is returned when no parser is registered for the scanner.
var ErrUnknownScanner = errors.New("unknown scanner")

// ErrInvalidAsset is returned when an upload names its asset in a way that
// can't be resolved (unknown type, or combined with asset_id / split_assets).
var ErrInvalidAsset = errors.New("invalid asset")

// projectChecker verifies a project exists before ingestion.
type projectChecker interface {
	Exists(ctx context.Context, id string) (bool, error)
}

// findingWriter deduplicates/persists findings and can auto-close ones a
// scanner no longer reports.
type findingWriter interface {
	UpsertBatch(ctx context.Context, fs []finding.Finding, actor string) error
	CloseMissing(ctx context.Context, projectID, scanner, scanID string) ([]string, error)
	ListNewHighSeverity(ctx context.Context, scanID string) ([]finding.Finding, error)
	// ListNew is ListNewHighSeverity without the severity filter (EventNewFinding).
	ListNew(ctx context.Context, scanID string) ([]finding.Finding, error)
	DeduplicateScan(ctx context.Context, projectID, scanID string, closedIDs []string) (int, error)
	// CarryForward moves the target's live findings from a repeated scan onto
	// the new one that matched its content hash (see Service.runPipeline's
	// skip-unchanged path), refreshing last_seen_at without touching
	// first_scan_id.
	CarryForward(ctx context.Context, prevScanID, newScanID string, want int) (bool, error)
	// ChangedSince reports whether the earlier scan's findings (or its asset's
	// exposure) changed after it finished, which rules out skipping.
	ChangedSince(ctx context.Context, prevScanID string, since time.Time, assetID *string) (bool, error)
}

// eventNotifier dispatches events (notify.Service satisfies it). Optional.
type eventNotifier interface {
	Notify(ctx context.Context, e notify.Event)
}

// scanStore records and finalizes scans. *Repository satisfies it; tests use a fake.
type scanStore interface {
	Create(ctx context.Context, s Scan) (Scan, error)
	Get(ctx context.Context, id string) (Scan, error)
	Finalize(ctx context.Context, id string, status domain.ScanStatus, summary map[string]int, errMsg, contentHash string) (Scan, error)
	// LatestCompletedTarget finds the previous completed scan of the same
	// target (project, scanner, version, asset) — see Service.runPipeline.
	LatestCompletedTarget(ctx context.Context, projectID, scannerName, versionID string, assetID *string) (Scan, bool, error)
	// MarkUnchanged finalizes a scan as a skipped repeat of an earlier one.
	MarkUnchanged(ctx context.Context, id, repeatOf, contentHash string, summary map[string]int) (Scan, error)
	// SetAsset files a scan under the asset its report named.
	SetAsset(ctx context.Context, id, assetID string) error
	Retarget(ctx context.Context, id, toProject, from string) (Scan, error)
}

// IngestRequest carries the metadata accompanying a raw scan upload.
type IngestRequest struct {
	ProjectID string
	AssetID   string // optional: attribute the scan + its findings to an asset
	// Asset names the asset by identifier instead of id (exclusive with
	// AssetID): the project's asset of type AssetType with that identifier,
	// created on first use. This is how CI names an image (its repository,
	// without the tag, so every build of it is one asset with one auto-close
	// scope) without looking up ids.
	Asset     string
	AssetType domain.AssetType
	Scanner   string
	// Format selects the parser (e.g. "sarif") when the wire format differs from
	// the tool. Empty means the parser is keyed by Scanner (native formats).
	Format    string
	CommitSHA string
	// RepoURL is the repository the upload's CI job ran in (xila upload sends
	// it): a source scan fills its project's empty repo_url, an image scan
	// says which repository the image is built from (internal/ownership).
	RepoURL string
	// Branch or Release names the project version the scan belongs to (at most
	// one; neither = the project's default version).
	Branch  string
	Release string
	// EngagementID files the scan as a test of one of the project's
	// engagements (optional).
	EngagementID string
	// CloseMissing auto-remediates this scanner's findings that were not seen in
	// this scan (treating the scan as the scanner's complete current view).
	CloseMissing bool
	// Force bypasses skip-unchanged: always run the full pipeline even if this
	// report's content hash matches the target's previous scan.
	Force bool
	// SplitAssets attributes each finding to the host asset of the machine it
	// names (multi-host infrastructure scans); exclusive with AssetID.
	SplitAssets bool
	// SourceRoot is the directory the scanner ran in (optional). Absolute file
	// paths under it are stored relative to it.
	SourceRoot string
}

// assetResolver finds or creates a project's assets by identity
// (asset.Repository satisfies it).
type assetResolver interface {
	ResolveIdentities(ctx context.Context, projectID string, ids []assetkey.Identity) ([]assetkey.Resolved, error)
	RecordImage(ctx context.Context, projectID, assetID string, id assetkey.Identity) error
}

// parserKey selects the parser: an explicit format wins, else the scanner name.
func (r IngestRequest) parserKey() string {
	if r.Format != "" {
		return r.Format
	}
	return r.Scanner
}

// Service orchestrates ingestion: parse -> fingerprint -> dedup -> finalize.
type Service struct {
	scans    scanStore
	findings findingWriter
	projects projectChecker
	parsers  *scanner.Registry
	notifier eventNotifier // optional
	appliers []Applier     // optional, run in order after ingest
	// followUps run after dedup, on the scan's final findings (see WithFollowUps).
	followUps []Applier
	jobs      jobStore // optional (required for async Enqueue)
	// assets resolves split-assets scans' host assets and assets named by
	// identifier (optional; without it a split scan keeps every finding on its
	// own target and an upload naming an asset is refused).
	assets assetResolver
	// payloads is where a queued job's raw upload lives between Enqueue and
	// ProcessJob when INGEST_PAYLOAD_STORE=s3 (see WithPayloadStore). Nil
	// keeps payloads in scan_jobs.payload (the default).
	payloads PayloadStore
	// skipUnchanged short-circuits the pipeline when a report's content hash
	// matches its target's previous completed scan (INGEST_SKIP_UNCHANGED; see
	// WithSkipUnchanged and runPipeline). Off by default: callers that want it
	// opt in explicitly.
	skipUnchanged bool
	// customParsers resolves a scanner name to an admin-defined no-code parser
	// (internal/customparser.Service) when the static registry has no built-in
	// match (see WithCustomParsers and resolveParser). Optional: nil skips the
	// fallback entirely.
	customParsers customParserResolver
	// gate re-evaluates and stores a project version's CI gate result after
	// ingest (internal/gate.Evaluator). Optional.
	gate gateReevaluator
	// routing files a router project's cloud export in the projects owning
	// its resources (see WithRouting). Optional.
	routing cloudRouter
	// owners files images in the repository projects they are built from
	// (internal/ownership, see WithOwnership). Optional.
	owners imageOwner
}

// imageOwner decides which project an image belongs to (ownership.Service).
type imageOwner interface {
	FileImage(ctx context.Context, projectID string, keys []string, signals []ownership.Signal) (ownership.Decision, error)
	Mark(ctx context.Context, assetID string, sig ownership.Signal) error
	NoteRepository(ctx context.Context, projectID, repoURL string) error
}

// WithOwnership files an image scan in the repository project the image is
// built from (its CI context, its source label), and fills a project's
// empty repo_url from a source scan's CI context.
func (s *Service) WithOwnership(o imageOwner) *Service {
	s.owners = o
	return s
}

// gateReevaluator re-evaluates and stores a project version's gate state
// (internal/gate.Evaluator).
type gateReevaluator interface {
	Reevaluate(ctx context.Context, projectID, versionID string) error
}

// WithGate re-evaluates the ingested scan's gate (its project version) after
// every finished ingest.
func (s *Service) WithGate(g gateReevaluator) *Service {
	s.gate = g
	return s
}

// Applier is a post-ingest pass over the findings a scan just reported: auto-
// triage rules, VEX suppression, reachability. They all have the same shape, so
// the pipeline takes an ordered list instead of growing a constructor parameter
// per feature. Order matters — see finish.
type Applier interface {
	// Name identifies the pass in logs.
	Name() string
	// ApplyToScan mutates the scan's findings and reports how many changed.
	ApplyToScan(ctx context.Context, projectID, scanID string) (int, error)
}

// jobStore persists queued ingest jobs (scan.Repository satisfies it). Only used
// by the async Enqueue path.
type jobStore interface {
	EnqueueJob(ctx context.Context, scanID string, payload []byte, payloadRef, format string, closeMissing, force bool) error
}

// PayloadStore is where a queued job's raw upload lives between Enqueue and
// ProcessJob when INGEST_PAYLOAD_STORE=s3 (internal/objectstore.Client
// satisfies it structurally; M11 11.8). Keys are store-relative
// ("scan-jobs/<scan id>"). Nil (the default) keeps payloads in
// scan_jobs.payload instead.
type PayloadStore interface {
	Put(ctx context.Context, key string, payload []byte) error
	Get(ctx context.Context, key string) ([]byte, error)
	Delete(ctx context.Context, key string) error
}

// NewService wires the ingestion dependencies. notifier, appliers and jobs may be nil.
func NewService(scans scanStore, findings findingWriter, projects projectChecker, parsers *scanner.Registry, notifier eventNotifier, appliers []Applier, jobs jobStore) *Service {
	return &Service{scans: scans, findings: findings, projects: projects, parsers: parsers, notifier: notifier, appliers: appliers, jobs: jobs}
}

// WithFollowUps adds passes that run after dedup, over the scan's settled
// findings — for consumers of the backlog's final shape (which findings are
// duplicates, their final priority) rather than passes that change it.
// Like appliers they're best-effort: a failure is logged, never fatal.
func (s *Service) WithFollowUps(p ...Applier) *Service {
	s.followUps = append(s.followUps, p...)
	return s
}

// WithPayloadStore moves queued jobs' raw uploads out of scan_jobs.payload and
// into store (INGEST_PAYLOAD_STORE=s3): Enqueue uploads the payload and keeps
// only a reference, ProcessJob fetches it, and it is deleted once the job
// completes. A job that fails and exhausts its retries keeps its object so
// it stays inspectable — the failed-job retention sweep (LOG_RETENTION)
// deletes it alongside the row.
func (s *Service) WithPayloadStore(store PayloadStore) *Service {
	s.payloads = store
	return s
}

// customParserResolver resolves a scanner name to an admin-defined no-code
// parser (customparser.Service satisfies it structurally).
type customParserResolver interface {
	Resolve(ctx context.Context, name string) (scanner.Parser, bool, error)
}

// WithCustomParsers lets uploads for a name the static registry doesn't know
// fall back to an admin-defined no-code parser (M12 12.4). Optional: nil (the
// default) means ?scanner=<name> must always match a built-in parser.
func (s *Service) WithCustomParsers(r customParserResolver) *Service {
	s.customParsers = r
	return s
}

// WithSkipUnchanged enables the skip-unchanged short-circuit (see
// runPipeline): a report whose content hash matches its target's previous
// completed scan records the repeat cheaply instead of re-running the whole
// pipeline. Individual uploads can still force a full run (IngestRequest.Force).
func (s *Service) WithSkipUnchanged(enabled bool) *Service {
	s.skipUnchanged = enabled
	return s
}

// resolveParser looks up key in the static registry, falling back to an
// admin-defined no-code parser (WithCustomParsers) when configured and the
// registry has no match.
func (s *Service) resolveParser(ctx context.Context, key string) (scanner.Parser, bool, error) {
	if p, ok := s.parsers.Get(key); ok {
		return p, true, nil
	}
	if s.customParsers == nil {
		return nil, false, nil
	}
	return s.customParsers.Resolve(ctx, key)
}

// Ingest synchronously parses + processes a scan and returns the finalized scan.
func (s *Service) Ingest(ctx context.Context, req IngestRequest, raw io.Reader) (Scan, error) {
	sc, err := s.createScan(ctx, req)
	if err != nil {
		return Scan{}, err
	}
	return s.runPipeline(ctx, sc, raw, req.Format, req.CloseMissing, s.skipUnchanged && !req.Force)
}

// payloadKey is the PayloadStore key Enqueue/ProcessJob use for a scan's
// queued payload.
func payloadKey(scanID string) string { return "scan-jobs/" + scanID }

// Enqueue persists the raw payload + a scan row and returns immediately; a
// worker processes it later via ProcessJob. Used when async ingestion is
// enabled so uploads don't hold a request (or a DB connection) for the whole
// pipeline. With WithPayloadStore configured, the payload is uploaded there
// instead of scan_jobs.payload and only its key is persisted.
func (s *Service) Enqueue(ctx context.Context, req IngestRequest, payload []byte) (Scan, error) {
	sc, err := s.createScan(ctx, req)
	if err != nil {
		return Scan{}, err
	}
	dbPayload, ref := payload, ""
	if s.payloads != nil {
		ref = payloadKey(sc.ID)
		if err := s.payloads.Put(ctx, ref, payload); err != nil {
			err = fmt.Errorf("store queued payload: %w", err)
			_, _ = s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, nil, err.Error(), "")
			return Scan{}, err
		}
		dbPayload = nil
	}
	if err := s.jobs.EnqueueJob(ctx, sc.ID, dbPayload, ref, req.Format, req.CloseMissing, req.Force); err != nil {
		if ref != "" {
			_ = s.payloads.Delete(ctx, ref) // best-effort: don't orphan the object
		}
		_, _ = s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, nil, err.Error(), "")
		return Scan{}, err
	}
	return sc, nil
}

// ProcessJob runs a queued job through the pipeline. Called by worker
// goroutines. A job's PayloadRef (when set) is fetched from the configured
// PayloadStore and deleted once the pipeline completes successfully; on
// failure the object is left in place for the retry, or — once retries are
// exhausted — for the failed-job retention sweep to remove alongside the row.
func (s *Service) ProcessJob(ctx context.Context, job Job) (err error) {
	defer func(start time.Time) { observeJob(ctx, start, err) }(time.Now())

	sc, err := s.scans.Get(ctx, job.ScanID)
	if err != nil {
		return err
	}
	payload := job.Payload
	if job.PayloadRef != "" {
		if s.payloads == nil {
			return fmt.Errorf("scan job %s references payload %q but no payload store is configured", job.ID, job.PayloadRef)
		}
		if payload, err = s.payloads.Get(ctx, job.PayloadRef); err != nil {
			return fmt.Errorf("fetch queued payload: %w", err)
		}
	}
	if _, err = s.runPipeline(ctx, sc, bytes.NewReader(payload), job.Format, job.CloseMissing, s.skipUnchanged && !job.Force); err != nil {
		return err
	}
	if job.PayloadRef != "" {
		if derr := s.payloads.Delete(ctx, job.PayloadRef); derr != nil {
			slog.WarnContext(ctx, "delete queued payload", "ref", job.PayloadRef, "error", derr)
		}
	}
	return nil
}

// createScan validates the scanner + project and inserts the scan row.
func (s *Service) createScan(ctx context.Context, req IngestRequest) (Scan, error) {
	parser, ok, err := s.resolveParser(ctx, req.parserKey())
	if err != nil {
		return Scan{}, err
	}
	if !ok {
		return Scan{}, fmt.Errorf("%w: %q", ErrUnknownScanner, req.parserKey())
	}
	exists, err := s.projects.Exists(ctx, req.ProjectID)
	if err != nil {
		return Scan{}, err
	}
	if !exists {
		return Scan{}, ErrProjectNotFound
	}
	var assetID *string
	if req.AssetID != "" {
		assetID = &req.AssetID
	}
	if req.Asset != "" {
		id, err := s.namedAsset(ctx, req)
		if err != nil {
			return Scan{}, err
		}
		assetID = &id
	}
	name, kind := req.Branch, "branch"
	if req.Release != "" {
		name, kind = req.Release, "release"
	}
	var engagementID *string
	if req.EngagementID != "" {
		engagementID = &req.EngagementID
	}
	return s.scans.Create(ctx, Scan{
		ProjectID:    req.ProjectID,
		AssetID:      assetID,
		Scanner:      req.Scanner,
		Category:     parser.PrimaryCategory(),
		CommitSHA:    req.CommitSHA,
		Branch:       name,
		Kind:         kind,
		EngagementID: engagementID,
		SplitAssets:  req.SplitAssets,
		SourceRoot:   req.SourceRoot,
		RepoURL:      req.RepoURL,
	})
}

// runPipeline parses the payload, upserts findings, auto-closes/triages/dedups,
// finalizes the scan and fires alerts. Shared by the sync and async paths.
//
// trySkip is INGEST_SKIP_UNCHANGED (Service.skipUnchanged) with the upload's
// own force=false — when true, a report whose content hash matches its
// target's previous completed scan short-circuits: no upsert, no auto-close,
// no appliers, no dedup, no follow-ups, no alert. The scan is recorded
// completed with the previous summary and unchanged_of set, and the target's
// live findings are carried onto it (see findingWriter.CarryForward) so they
// look seen by this scan without counting as newly introduced by it.
func (s *Service) runPipeline(ctx context.Context, sc Scan, raw io.Reader, format string, closeMissing, trySkip bool) (Scan, error) {
	parser, ok, perr := s.resolveParser(ctx, IngestRequest{Scanner: sc.Scanner, Format: format}.parserKey())
	if perr == nil && !ok {
		perr = fmt.Errorf("%w: %q", ErrUnknownScanner, sc.Scanner)
	}
	if perr != nil {
		_, _ = s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, nil, "unknown scanner", "")
		return Scan{}, perr
	}

	var parsed []scanner.ParsedFinding
	var ident scanner.ReportIdentity
	var err error
	if ip, ok := parser.(scanner.IdentityParser); ok {
		parsed, ident, err = ip.ParseIdentity(raw)
	} else {
		parsed, err = parser.Parse(raw)
	}
	if err != nil {
		if _, ferr := s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, nil, err.Error(), ""); ferr != nil {
			return Scan{}, errors.Join(err, ferr)
		}
		return Scan{}, fmt.Errorf("parse scan: %w", err)
	}

	// Before anything keys on the path (the fingerprint, the content hash).
	for i := range parsed {
		parsed[i].FilePath = relativePath(parsed[i].FilePath, sc.SourceRoot)
	}

	// Before anything keys on the scan's asset (skip-unchanged, auto-close,
	// the fingerprint).
	if err := s.noteRepository(ctx, sc, ident); err != nil {
		slog.WarnContext(ctx, "filling the project repository from its CI failed", "scan_id", sc.ID, "error", err)
	}
	if err := s.fileUnderImage(ctx, &sc, ident); err != nil {
		if _, ferr := s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, nil, err.Error(), ""); ferr != nil {
			return Scan{}, errors.Join(err, ferr)
		}
		return Scan{}, err
	}

	// A router project's export is filed in the projects owning its
	// resources; this scan keeps the router's own share.
	parsed, err = s.route(ctx, sc, parser, parsed, closeMissing, trySkip)
	if err != nil {
		if _, ferr := s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, nil, err.Error(), ""); ferr != nil {
			return Scan{}, errors.Join(err, ferr)
		}
		return Scan{}, err
	}
	return s.processParsed(ctx, sc, parser, parsed, closeMissing, trySkip)
}

// processParsed is the pipeline from parsed findings on: assets, stale image
// builds, skip-unchanged, upsert, then finish.
func (s *Service) processParsed(ctx context.Context, sc Scan, parser scanner.Parser, parsed []scanner.ParsedFinding, closeMissing, trySkip bool) (Scan, error) {
	split, err := s.splitAssets(ctx, sc, parser, parsed)
	if err != nil {
		if _, ferr := s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, nil, err.Error(), ""); ferr != nil {
			return Scan{}, errors.Join(err, ferr)
		}
		return Scan{}, err
	}
	if len(split.stale) > 0 {
		kept := parsed[:0:0]
		for i, pf := range parsed {
			if !split.stale[i] {
				kept = append(kept, pf)
			}
		}
		slog.InfoContext(ctx, "findings about image builds that aren't current skipped",
			"scan_id", sc.ID, "skipped", len(parsed)-len(kept))
		parsed = kept
	}
	summary := map[string]int{}
	findings := make([]finding.Finding, 0, len(parsed))
	for _, pf := range parsed {
		assetID := sc.AssetID
		if ident, t := scanner.AssetOf(pf); ident != "" {
			if id, ok := split.assets[assetKey{t, ident}]; ok {
				assetID = &id
			}
		}
		findings = append(findings, toFinding(sc.ProjectID, sc.Scanner, sc.ID, assetID, pf))
		summary[string(pf.Severity)]++
	}

	// Hashing the parsed findings rather than the raw bytes means a report that
	// differs only in a scanner-embedded timestamp (e.g. Trivy's top-level
	// CreatedAt, which we never parse into a ParsedFinding) still counts as
	// unchanged. A hashing failure (should not happen — it's pure encoding) just
	// disables the optimization for this scan; it still runs and finalizes
	// normally, just without a content_hash for future comparisons.
	hash, hashErr := contentHash(sc.Scanner, parsed, closeMissing)
	if hashErr != nil {
		slog.WarnContext(ctx, "content hash failed; processing normally", "error", hashErr, "scan_id", sc.ID)
		hash = ""
	}

	if trySkip && hashErr == nil {
		prev, ok, err := s.scans.LatestCompletedTarget(ctx, sc.ProjectID, sc.Scanner, sc.VersionID, sc.AssetID)
		if err != nil {
			slog.WarnContext(ctx, "latest completed scan lookup failed; processing normally", "error", err, "scan_id", sc.ID)
		} else if ok && prev.ContentHash != nil && *prev.ContentHash == hash && prev.FinishedAt != nil {
			if final, skipped, err := s.repeat(ctx, sc, prev, hash, summary, findings); err != nil || skipped {
				return final, err
			}
		}
	}

	if err := s.findings.UpsertBatch(ctx, findings, ""); err != nil {
		_, _ = s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, summary, err.Error(), "")
		return Scan{}, err
	}

	return s.finish(ctx, sc, summary, closeMissing, hash)
}

// repeat records sc as an unchanged repeat of prev when that is safe: nobody
// changed prev's findings or its asset's exposure since it finished (a reset
// field, a manually closed finding or a cleared exposure all need the full
// pipeline to restore the scanner's view), and every one of this report's
// findings is still there to carry forward. skipped is false when the caller
// should run the full pipeline.
func (s *Service) repeat(ctx context.Context, sc, prev Scan, hash string, summary map[string]int, findings []finding.Finding) (Scan, bool, error) {
	changed, err := s.findings.ChangedSince(ctx, prev.ID, *prev.FinishedAt, sc.AssetID)
	if err != nil {
		slog.WarnContext(ctx, "change check failed; processing normally", "error", err, "scan_id", sc.ID)
		return Scan{}, false, nil
	}
	if changed {
		return Scan{}, false, nil
	}
	distinct := map[string]struct{}{}
	for _, f := range findings {
		distinct[f.Fingerprint] = struct{}{}
	}
	moved, err := s.findings.CarryForward(ctx, prev.ID, sc.ID, len(distinct))
	if err != nil {
		_, _ = s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, summary, err.Error(), "")
		return Scan{}, true, err
	}
	if !moved {
		slog.InfoContext(ctx, "unchanged report but its findings moved; processing normally", "scan_id", sc.ID, "repeats", prev.ID)
		return Scan{}, false, nil
	}
	final, err := s.scans.MarkUnchanged(ctx, sc.ID, prev.ID, hash, prev.Summary)
	if err != nil {
		return Scan{}, true, err
	}
	slog.InfoContext(ctx, "scan unchanged; pipeline skipped",
		"scan_id", sc.ID, "repeats", prev.ID, "scanner", sc.Scanner, "project_id", sc.ProjectID)
	return final, true, nil
}

// ApplyFindings records findings produced *without* a raw scanner report — e.g.
// the OSV matcher re-evaluating stored SBOM inventory as new advisories land — as
// a scan by scannerName on one project version. It runs the same pipeline as a
// normal ingest: upsert, auto-close what's no longer affected, auto-triage,
// dedup, finalize and alert.
func (s *Service) ApplyFindings(ctx context.Context, projectID, versionID, scannerName string, category domain.Category, findings []finding.Finding) (Scan, error) {
	// This run is the complete current view for this producer, so anything it no
	// longer reports (dependency upgraded/removed) is auto-remediated.
	return s.applyFindings(ctx, Target{ProjectID: projectID, VersionID: versionID}, scannerName, category, findings, true)
}

// AddFindings is ApplyFindings for a producer that knows its view is
// incomplete — e.g. the advisory matcher when one of several sources failed:
// the findings are upserted and run through the whole pipeline, but nothing
// the producer didn't report is auto-closed.
func (s *Service) AddFindings(ctx context.Context, projectID, versionID, scannerName string, category domain.Category, findings []finding.Finding) (Scan, error) {
	return s.applyFindings(ctx, Target{ProjectID: projectID, VersionID: versionID}, scannerName, category, findings, false)
}

// Target is where AddFindingsTo records findings: a project, optionally one
// of its versions (empty = the default), one of its engagements and one of
// its assets.
type Target struct {
	ProjectID    string
	VersionID    string
	EngagementID string
	// AssetID files the findings under that asset (an SBOM's image): part of
	// their identity, and the scope auto-close compares them in.
	AssetID string
	// Actor is the user the findings' history attributes them to ("" = system).
	Actor string
}

// ApplyFindingsTo is ApplyFindings into an explicit target: the complete
// current view of the producer there, so what it no longer reports there
// closes (and nothing elsewhere does).
func (s *Service) ApplyFindingsTo(ctx context.Context, t Target, scannerName string, category domain.Category, findings []finding.Finding) (Scan, error) {
	return s.applyFindings(ctx, t, scannerName, category, findings, true)
}

// AddFindingsTo is AddFindings into an explicit target — how manual findings
// are filed under an engagement. Nothing is auto-closed.
func (s *Service) AddFindingsTo(ctx context.Context, t Target, scannerName string, category domain.Category, findings []finding.Finding) (Scan, error) {
	return s.applyFindings(ctx, t, scannerName, category, findings, false)
}

func (s *Service) applyFindings(ctx context.Context, t Target, scannerName string, category domain.Category, findings []finding.Finding, closeMissing bool) (Scan, error) {
	exists, err := s.projects.Exists(ctx, t.ProjectID)
	if err != nil {
		return Scan{}, err
	}
	if !exists {
		return Scan{}, ErrProjectNotFound
	}
	sc := Scan{ProjectID: t.ProjectID, VersionID: t.VersionID, Scanner: scannerName, Category: category}
	if t.EngagementID != "" {
		sc.EngagementID = &t.EngagementID
	}
	if t.AssetID != "" {
		sc.AssetID = &t.AssetID
	}
	sc, err = s.scans.Create(ctx, sc)
	if err != nil {
		return Scan{}, err
	}
	projectID := t.ProjectID
	summary := map[string]int{}
	for i := range findings {
		findings[i].ProjectID = projectID
		findings[i].Scanner = scannerName
		findings[i].VersionID = sc.VersionID
		findings[i].LastScanID = &sc.ID
		if t.AssetID != "" {
			assetScoped(&findings[i], t.AssetID)
		}
		summary[string(findings[i].Severity)]++
	}
	if err := s.findings.UpsertBatch(ctx, findings, t.Actor); err != nil {
		_, _ = s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, summary, err.Error(), "")
		return Scan{}, err
	}
	return s.finish(ctx, sc, summary, closeMissing, "")
}

// finish runs the shared pipeline tail: auto-close, auto-triage, cross-tool dedup,
// finalize, and the new-critical alert. contentHash ("" when the scan has no raw
// report, e.g. ApplyFindings) is stored on the completed scan for the *next*
// upload of the same target to compare against.
func (s *Service) finish(ctx context.Context, sc Scan, summary map[string]int, closeMissing bool, contentHash string) (Scan, error) {
	// Closing a finding empties its slot in a correlation group, so dedup below
	// has to revisit those groups too.
	var closed []string
	if closeMissing {
		var err error
		closed, err = s.findings.CloseMissing(ctx, sc.ProjectID, sc.Scanner, sc.ID)
		if err != nil {
			_, _ = s.scans.Finalize(ctx, sc.ID, domain.ScanFailed, summary, err.Error(), "")
			return Scan{}, err
		}
		if len(closed) > 0 {
			slog.InfoContext(ctx, "auto-closed findings no longer reported",
				"count", len(closed), "scanner", sc.Scanner, "project_id", sc.ProjectID, "scan_id", sc.ID)
		}
	}

	// Post-ingest passes, in order, over this scan's findings only — the rest of
	// the backlog was already processed by the ingest that reported it. They run
	// before the alert (so suppressed/downgraded findings don't page) and before
	// dedup (so a group's primary is elected on final priorities). A pass that
	// fails is logged, not fatal: the scan's findings are already stored, and the
	// next ingest re-runs the pass.
	for _, a := range s.appliers {
		if n, err := a.ApplyToScan(ctx, sc.ProjectID, sc.ID); err != nil {
			slog.WarnContext(ctx, "post-ingest pass failed",
				"pass", a.Name(), "error", err, "project_id", sc.ProjectID)
		} else if n > 0 {
			slog.InfoContext(ctx, "post-ingest pass changed findings",
				"pass", a.Name(), "count", n, "project_id", sc.ProjectID)
		}
	}

	// Collapse the same CVE+package reported by multiple scanners, in the groups
	// this scan could have disturbed. Triage runs first because it can change a
	// severity, and severity decides which report of a CVE becomes the primary.
	if n, err := s.findings.DeduplicateScan(ctx, sc.ProjectID, sc.ID, closed); err != nil {
		slog.WarnContext(ctx, "dedup failed", "error", err, "project_id", sc.ProjectID)
	} else if n > 0 {
		slog.InfoContext(ctx, "regrouped cross-tool duplicates", "count", n, "project_id", sc.ProjectID)
	}
	for _, p := range s.followUps {
		if _, err := p.ApplyToScan(ctx, sc.ProjectID, sc.ID); err != nil {
			slog.WarnContext(ctx, "post-dedup pass failed", "pass", p.Name(), "error", err, "project_id", sc.ProjectID)
		}
	}

	final, err := s.scans.Finalize(ctx, sc.ID, domain.ScanCompleted, summary, "", contentHash)
	if err != nil {
		return Scan{}, err
	}
	s.notifyNewCritical(ctx, sc.ProjectID, sc.Scanner, sc.ID)
	s.notifyNewFindings(ctx, sc.ProjectID, sc.Scanner, sc.ID)
	if s.gate != nil {
		if err := s.gate.Reevaluate(ctx, sc.ProjectID, sc.VersionID); err != nil {
			slog.WarnContext(ctx, "gate re-evaluation failed", "error", err, "project_id", sc.ProjectID)
		}
	}
	return final, nil
}

// notifyNewCritical alerts (best-effort, async) when a scan introduces new
// critical/high findings — the "scary stuff" worth hearing about immediately.
func (s *Service) notifyNewCritical(ctx context.Context, projectID, scanner, scanID string) {
	if s.notifier == nil {
		return
	}
	newHigh, err := s.findings.ListNewHighSeverity(ctx, scanID)
	if err != nil || len(newHigh) == 0 {
		return
	}
	var critical int
	titles := make([]string, 0, 3)
	for _, f := range newHigh {
		if f.Severity == domain.SeverityCritical {
			critical++
		}
		if len(titles) < 3 {
			titles = append(titles, string(f.Severity)+": "+f.Title)
		}
	}
	sev := "high"
	if critical > 0 {
		sev = "critical"
	}
	go s.notifier.Notify(context.WithoutCancel(ctx), notify.Event{
		Type:      notify.EventCriticalFinding,
		Title:     fmt.Sprintf("%d new critical/high finding(s) from %s", len(newHigh), scanner),
		Text:      strings.Join(titles, "\n"),
		Severity:  sev,
		ProjectID: projectID,
		Fields: map[string]string{
			"critical": strconv.Itoa(critical),
			"total":    strconv.Itoa(len(newHigh)),
			"scanner":  scanner,
		},
	})
}

// maxNewFindingTitles caps how many titles notifyNewFindings lists inline.
const maxNewFindingTitles = 10

// notifyNewFindings raises EventNewFinding (best-effort, async) once per
// scan when it introduced findings of any severity on the default version —
// unlike notifyNewCritical, which only fires for critical/high.
func (s *Service) notifyNewFindings(ctx context.Context, projectID, scanner, scanID string) {
	if s.notifier == nil {
		return
	}
	fresh, err := s.findings.ListNew(ctx, scanID)
	if err != nil || len(fresh) == 0 {
		return
	}
	titles := make([]string, 0, maxNewFindingTitles)
	for _, f := range fresh {
		if len(titles) >= maxNewFindingTitles {
			break
		}
		titles = append(titles, string(f.Severity)+": "+f.Title)
	}
	go s.notifier.Notify(context.WithoutCancel(ctx), notify.Event{
		Type:      notify.EventNewFinding,
		Title:     fmt.Sprintf("%d new finding(s) from %s", len(fresh), scanner),
		Text:      strings.Join(titles, "\n"),
		ProjectID: projectID,
		Fields: map[string]string{
			"total":   strconv.Itoa(len(fresh)),
			"scanner": scanner,
		},
	})
}

// ApplyOrder orders the assets a producer applies to, one target each
// ("" = no asset): distinct, sorted, with "" last. An asset's findings adopt
// their asset-less copies (assetScoped), so the asset-less target must come
// after them: applied first, its auto-close would close the copies they are
// about to adopt, reopening them and losing their triage.
func ApplyOrder(assets []string) []string {
	out := slices.Clone(assets)
	slices.SortFunc(out, func(a, b string) int {
		if (a == "") != (b == "") {
			if a == "" {
				return 1
			}
			return -1
		}
		return strings.Compare(a, b)
	})
	return slices.Compact(out)
}

// assetScoped files a producer's finding under an asset: the asset joins its
// identity (as in fingerprint), and an asset-less copy of it, from before the
// producer knew the asset, is adopted rather than duplicated.
func assetScoped(f *finding.Finding, assetID string) {
	f.AssetID = &assetID
	if f.AdoptFingerprint == "" {
		f.AdoptFingerprint = f.Fingerprint
	}
	sum := sha256.Sum256([]byte(f.Fingerprint + "|asset:" + assetID))
	f.Fingerprint = hex.EncodeToString(sum[:])
}

// toFinding converts a parsed finding into a persistable finding, assigning the
// dedup fingerprint.
func toFinding(projectID, scannerName, scanID string, assetID *string, pf scanner.ParsedFinding) finding.Finding {
	metadata := pf.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	return finding.Finding{
		ProjectID:   projectID,
		AssetID:     assetID,
		Fingerprint: fingerprint(scannerName, assetID, pf),
		// An asset-less (or pre-upgrade) copy of it is adopted, not duplicated.
		AdoptFingerprint: fingerprint(scannerName, nil, pf),
		Scanner:          scannerName,
		Category:         pf.Category,
		RuleID:           pf.RuleID,
		Title:            pf.Title,
		Description:      pf.Description,
		Severity:         pf.Severity,
		CWE:              pf.CWE,
		CVE:              pf.CVE,
		FilePath:         pf.FilePath,
		Line:             pf.Line,
		PackageName:      pf.Package,
		PackageVersion:   pf.PackageVersion,
		FixedVersion:     pf.FixedVersion,
		Purl:             pf.Purl,
		CVSS:             pf.CVSS,
		URL:              pf.URL,
		Metadata:         metadata,
		LastScanID:       &scanID,
	}
}

// relativePath strips root (the directory the scanner ran in) from an
// absolute path under it: osv-scanner, ESLint, gosec, tfsec and others report
// absolute paths, which would otherwise make the checkout's location part of
// every finding's identity. Paths outside root, relative paths and an empty
// root are returned unchanged; a file:// URI (SARIF) is handled like a path.
func relativePath(p, root string) string {
	root = strings.TrimRight(strings.ReplaceAll(root, `\`, "/"), "/")
	if root == "" || p == "" {
		return p
	}
	for _, prefix := range []string{"", "file://"} {
		cand := strings.ReplaceAll(strings.TrimPrefix(p, prefix), `\`, "/")
		if prefix != "" && cand == strings.ReplaceAll(p, `\`, "/") {
			continue // no such prefix
		}
		if rest, ok := strings.CutPrefix(cand, root+"/"); ok && rest != "" {
			return rest
		}
	}
	return p
}

// fingerprint is the stable identity of a finding within a project. It is
// intentionally independent of the installed package version and line content
// so that a finding persists across scans until it is actually fixed (which
// changes location/rule and thus stops it reappearing).
func fingerprint(scannerName string, assetID *string, pf scanner.ParsedFinding) string {
	parts := []string{
		scannerName,
		string(pf.Category),
		pf.RuleID,
		pf.FilePath,
		pf.Package,
	}
	if assetID != nil {
		// The same package CVE in two images of one project is two findings,
		// each closed by its own image's rebuild: the asset is part of the
		// identity. (Findings with no asset keep the original formula.)
		parts = append(parts, "asset:"+*assetID)
	}
	switch {
	case pf.MatchKey != "":
		// The tool's own match identity survives code moving; the line doesn't.
		parts = append(parts, "match:"+pf.MatchKey)
	case pf.Line != nil:
		parts = append(parts, strconv.Itoa(*pf.Line))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

// contentHash is a deterministic digest of a parsed report: every field the
// upsert would write for each finding, keyed by its dedup fingerprint and
// sorted, plus closeMissing (which changes what the scan does to findings it
// did NOT report). Hashing the parsed findings rather than the raw bytes means
// a report that differs only in a scanner-embedded value we never read (e.g.
// Trivy's top-level CreatedAt) still hashes the same, while a parser upgrade
// that changes what we extract counts as a change.
func contentHash(scannerName string, parsed []scanner.ParsedFinding, closeMissing bool) (string, error) {
	type canonicalFinding struct {
		Fingerprint    string          `json:"fp"`
		Category       domain.Category `json:"category"`
		RuleID         string          `json:"rule_id"`
		Title          string          `json:"title"`
		Description    string          `json:"description"`
		Severity       domain.Severity `json:"severity"`
		CWE            *int            `json:"cwe"`
		CVE            []string        `json:"cve"`
		FilePath       string          `json:"file_path"`
		Line           *int            `json:"line"`
		Package        string          `json:"package"`
		PackageVersion string          `json:"package_version"`
		FixedVersion   string          `json:"fixed_version"`
		Purl           string          `json:"purl"`
		CVSS           *float64        `json:"cvss"`
		URL            string          `json:"url"`
		Metadata       map[string]any  `json:"metadata"`
	}
	canon := make([]canonicalFinding, len(parsed))
	for i, pf := range parsed {
		cve := append([]string(nil), pf.CVE...)
		sort.Strings(cve)
		canon[i] = canonicalFinding{
			// The target's asset is the same for every finding of the scan
			// (the hash is only compared within one target), so it is left out.
			Fingerprint:    fingerprint(scannerName, nil, pf),
			Category:       pf.Category,
			RuleID:         pf.RuleID,
			Title:          pf.Title,
			Description:    pf.Description,
			Severity:       pf.Severity,
			CWE:            pf.CWE,
			CVE:            cve,
			FilePath:       pf.FilePath,
			Line:           pf.Line,
			Package:        pf.Package,
			PackageVersion: pf.PackageVersion,
			FixedVersion:   pf.FixedVersion,
			Purl:           pf.Purl,
			CVSS:           pf.CVSS,
			URL:            pf.URL,
			Metadata:       pf.Metadata,
		}
	}
	sort.SliceStable(canon, func(i, j int) bool { return canon[i].Fingerprint < canon[j].Fingerprint })

	payload := struct {
		CloseMissing bool               `json:"close_missing"`
		Findings     []canonicalFinding `json:"findings"`
	}{closeMissing, canon}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal content hash payload: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// assetKey names an asset by type and identifier.
type assetKey struct {
	t     domain.AssetType
	ident string
}

// splitResult is where a split scan's findings go.
type splitResult struct {
	// assets is the asset of each machine or cloud resource the findings name.
	assets map[assetKey]string
	// stale are the indexes of findings about an image build that isn't the
	// image's current one (see staleBuilds); they are not recorded.
	stale map[int]bool
}

// splitAssets resolves the asset of every machine or cloud resource a split
// scan's findings name (scanner.AssetOf), by identity (internal/assetkey): a
// registry's report of an image lands on the image asset a CI scan filed
// under, a VM's on the host its scanner named, creating the missing ones. A
// scan is split when the upload asked (split_assets) or the parser always
// names each finding's resource (scanner.SplitsAssets) and the upload named
// no asset of its own. Findings that name none stay on the scan's own
// target. Empty when the scan isn't split.
func (s *Service) splitAssets(ctx context.Context, sc Scan, parser scanner.Parser, parsed []scanner.ParsedFinding) (splitResult, error) {
	split := sc.SplitAssets || (sc.AssetID == nil && scanner.SplitsAssets(parser))
	if !split || s.assets == nil {
		return splitResult{}, nil
	}
	identity := map[assetKey]assetkey.Identity{}
	var ids []assetkey.Identity
	for _, pf := range parsed {
		ident, t := scanner.AssetOf(pf)
		k := assetKey{t, ident}
		if _, seen := identity[k]; ident == "" || seen {
			continue
		}
		id := identityOf(t, ident)
		identity[k] = id
		ids = append(ids, id)
	}
	merged := assetkey.Merge(ids)
	resolved, err := s.assets.ResolveIdentities(ctx, sc.ProjectID, merged)
	if err != nil {
		return splitResult{}, fmt.Errorf("split assets: %w", err)
	}
	type typed struct {
		t     domain.AssetType
		ident string
	}
	byIdentity := make(map[typed]assetkey.Resolved, len(merged))
	for i, m := range merged {
		byIdentity[typed{m.Type, m.Identifier}] = resolved[i]
	}
	out := splitResult{assets: make(map[assetKey]string, len(identity))}
	current := map[string][]string{}
	for k, id := range identity {
		r := byIdentity[typed{id.Type, id.Identifier}]
		out.assets[k] = r.ID
		current[r.ID] = r.CurrentDigests
	}
	var builds []build
	for i, pf := range parsed {
		ident, t := scanner.AssetOf(pf)
		if id := identity[assetKey{t, ident}]; id.Digest != "" {
			seen, _ := pf.Metadata["event_time"].(string)
			builds = append(builds, build{finding: i, asset: out.assets[assetKey{t, ident}], digest: id.Digest, seen: seen})
		}
	}
	out.stale = staleBuilds(builds, current)
	return out, nil
}

// identityOf is the identity of the machine or resource a finding names.
func identityOf(t domain.AssetType, ident string) assetkey.Identity {
	switch t {
	case domain.AssetCloudResource:
		if id := assetkey.GCPResource(ident); id.Valid() {
			return id
		}
	case domain.AssetHost:
		return assetkey.Host(ident)
	}
	return assetkey.For(t, ident)
}

// build is a finding about one build of an image, as a registry reports
// every build it still holds.
type build struct {
	finding int
	asset   string
	digest  string
	seen    string // when the registry last looked at it (RFC 3339)
}

// staleBuilds returns the findings about image builds that don't count. Per
// image asset, the builds that count are its current ones (the digests its
// latest image scan saw, and the builds running in a cluster) that the
// report covers, else the newest build in the report: a registry keeps reporting old builds it still holds, whose
// findings would otherwise keep the image's findings open.
func staleBuilds(builds []build, current map[string][]string) map[int]bool {
	byAsset := map[string][]build{}
	for _, b := range builds {
		byAsset[b.asset] = append(byAsset[b.asset], b)
	}
	stale := map[int]bool{}
	for asset, bs := range byAsset {
		keep := map[string]bool{}
		for _, b := range bs {
			if slices.Contains(current[asset], b.digest) {
				keep[b.digest] = true
			}
		}
		if len(keep) == 0 {
			newest := bs[0]
			for _, b := range bs[1:] {
				if b.seen > newest.seen || (b.seen == newest.seen && b.digest > newest.digest) {
					newest = b
				}
			}
			keep[newest.digest] = true
		}
		for _, b := range bs {
			if !keep[b.digest] {
				stale[b.finding] = true
			}
		}
	}
	return stale
}

// fileUnderImage files an image scan under its image's asset when the
// upload named none (resolved by the image's repository or digest, created
// on first use), and records the image's keys and current digests on the
// scan's asset. With ownership, the scan first moves to the project owning
// the image (the image too, when a signal says so; internal/ownership).
// Nothing for a report that names no image or a split scan.
func (s *Service) fileUnderImage(ctx context.Context, sc *Scan, ident scanner.ReportIdentity) error {
	if s.assets == nil || ident.Image == "" || sc.SplitAssets {
		return nil
	}
	id := assetkey.Image(ident.Image, ident.Digests...)
	if !id.Valid() {
		return nil
	}
	sig, err := s.fileWithOwner(ctx, sc, id, ident)
	if err != nil {
		return err
	}
	if sc.AssetID == nil {
		resolved, err := s.assets.ResolveIdentities(ctx, sc.ProjectID, []assetkey.Identity{id})
		if err != nil {
			return fmt.Errorf("resolve image asset: %w", err)
		}
		if err := s.scans.SetAsset(ctx, sc.ID, resolved[0].ID); err != nil {
			return err
		}
		sc.AssetID = &resolved[0].ID
	}
	if err := s.assets.RecordImage(ctx, sc.ProjectID, *sc.AssetID, id); err != nil {
		return fmt.Errorf("record image: %w", err)
	}
	if sig != nil {
		if err := s.owners.Mark(ctx, *sc.AssetID, *sig); err != nil {
			return err
		}
	}
	return nil
}

// fileWithOwner moves an image scan to the project owning the image, from
// the upload's CI context and the image's source label. A scan that moves
// resolves its asset there afresh. It returns the signal to record on the
// image's asset.
func (s *Service) fileWithOwner(ctx context.Context, sc *Scan, id assetkey.Identity, ident scanner.ReportIdentity) (*ownership.Signal, error) {
	if s.owners == nil || sc.EngagementID != nil || sc.RoutedFrom != nil {
		return nil, nil
	}
	var signals []ownership.Signal
	if sc.RepoURL != "" {
		signals = append(signals, ownership.Signal{Source: ownership.SourceCI, RepoURL: sc.RepoURL,
			Evidence: "scanned by the CI of " + sc.RepoURL + " (scan " + sc.ID + ")"})
	}
	if ident.Source != "" {
		signals = append(signals, ownership.Signal{Source: ownership.SourceLabel, RepoURL: ident.Source,
			Evidence: "image label " + scanner.OCISourceLabel + "=" + ident.Source})
	}
	d, err := s.owners.FileImage(ctx, sc.ProjectID, id.Keys, signals)
	if err != nil {
		return nil, fmt.Errorf("image owner: %w", err)
	}
	if d.Project != sc.ProjectID {
		moved, err := s.scans.Retarget(ctx, sc.ID, d.Project, sc.ProjectID)
		if err != nil {
			return nil, fmt.Errorf("file the scan with the image's owner: %w", err)
		}
		slog.InfoContext(ctx, "image scan filed with the image's owner", "scan_id", sc.ID,
			"uploaded_to", sc.ProjectID, "owner", d.Project)
		moved.AssetID = nil // resolved in the owner by identity
		*sc = moved
	}
	return d.Signal, nil
}

// noteRepository fills the project's empty repo_url from a source scan's CI
// context: a scan of no image and no asset, uploaded by a repository's CI.
func (s *Service) noteRepository(ctx context.Context, sc Scan, ident scanner.ReportIdentity) error {
	if s.owners == nil || sc.RepoURL == "" || ident.Image != "" || sc.AssetID != nil || sc.SplitAssets ||
		sc.EngagementID != nil || sc.RoutedFrom != nil {
		return nil
	}
	return s.owners.NoteRepository(ctx, sc.ProjectID, sc.RepoURL)
}

// namedAsset resolves the asset an upload names by identifier (by identity:
// an image named by any tag of it is the same asset), creating it on first
// use.
func (s *Service) namedAsset(ctx context.Context, req IngestRequest) (string, error) {
	if req.AssetID != "" {
		return "", fmt.Errorf("%w: give asset or asset_id, not both", ErrInvalidAsset)
	}
	if req.SplitAssets {
		return "", fmt.Errorf("%w: give asset or split_assets, not both", ErrInvalidAsset)
	}
	if !req.AssetType.Valid() {
		return "", fmt.Errorf("%w: unknown asset type %q", ErrInvalidAsset, req.AssetType)
	}
	if s.assets == nil {
		return "", fmt.Errorf("%w: naming an asset is not configured", ErrInvalidAsset)
	}
	id := assetkey.For(req.AssetType, req.Asset)
	if !id.Valid() {
		return "", fmt.Errorf("%w: empty asset identifier", ErrInvalidAsset)
	}
	resolved, err := s.assets.ResolveIdentities(ctx, req.ProjectID, []assetkey.Identity{id})
	if err != nil {
		return "", fmt.Errorf("resolve asset: %w", err)
	}
	return resolved[0].ID, nil
}

// WithAssets lets split-assets scans find and create host assets, and
// uploads name their asset by identifier.
func (s *Service) WithAssets(a assetResolver) *Service {
	s.assets = a
	return s
}
