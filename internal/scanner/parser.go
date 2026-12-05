// Package scanner normalizes third-party scanner output into findings.
//
// Adding support for a new tool means implementing Parser and registering it —
// nothing else in the system needs to change.
package scanner

import (
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/xilasec/xila-api/internal/domain"
)

// ParsedFinding is a scanner-agnostic finding produced by a Parser. It carries
// no persistence concerns (no IDs, no fingerprint) — the ingestion service
// derives those. JSON tags exist only for internal/customparser's dry-run
// preview endpoint (no other caller serializes a ParsedFinding).
type ParsedFinding struct {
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
	URL            string          `json:"url"`
	CVSS           *float64        `json:"cvss"`
	Metadata       map[string]any  `json:"metadata,omitempty"`
	// MatchKey is the tool's own stable identity for the match, when it
	// gives one (Semgrep/Opengrep extra.fingerprint, SARIF
	// partialFingerprints). It replaces Line in the finding's fingerprint:
	// a line number moves whenever code is added above the finding, which
	// would close it and open a "new" one, losing its triage. Line is still
	// recorded (and updated) for display.
	MatchKey string `json:"match_key,omitempty"`
}

// Parser converts one tool's raw output into normalized findings.
type Parser interface {
	// Scanner is the stable identifier used in the API (e.g. "trivy").
	Scanner() string
	// PrimaryCategory is the scan-level category recorded for this tool.
	PrimaryCategory() domain.Category
	// Parse reads raw output and returns normalized findings.
	Parse(r io.Reader) ([]ParsedFinding, error)
}

// ReportIdentity is what a report says about the thing it scanned, even when
// it found nothing there: the image of a container image scan and the
// digests it was pulled as.
type ReportIdentity struct {
	Image   string
	Digests []string
	// Source is the repository the image says it is built from: its
	// org.opencontainers.image.source label (internal/ownership). Labels are
	// inherited from the base image, so it is a hint, not proof.
	Source string
}

// OCISourceLabel names an image's source repository.
const OCISourceLabel = "org.opencontainers.image.source"

// IdentityParser is a Parser whose reports name what they scanned. Ingest
// uses it to file an image scan under its image's asset when the upload
// names none, and to record which build of the image is current.
type IdentityParser interface {
	Parser
	ParseIdentity(r io.Reader) ([]ParsedFinding, ReportIdentity, error)
}

// Registry maps scanner identifiers to their parsers.
type Registry struct {
	parsers map[string]Parser
}

// NewRegistry builds a Registry from the given parsers.
func NewRegistry(parsers ...Parser) *Registry {
	reg := &Registry{parsers: make(map[string]Parser, len(parsers))}
	for _, p := range parsers {
		reg.parsers[p.Scanner()] = p
	}
	return reg
}

// Get returns the parser for a scanner identifier.
func (r *Registry) Get(scanner string) (Parser, bool) {
	p, ok := r.parsers[scanner]
	return p, ok
}

// Supported lists the registered scanner identifiers.
func (r *Registry) Supported() []string {
	out := make([]string, 0, len(r.parsers))
	for name := range r.parsers {
		out = append(out, name)
	}
	return out
}

// normalizeSeverity maps the severity vocabularies tools actually emit onto our
// enum. Every scanner spells this differently ("moderate", "negligible", "note",
// "warning", "informational"), so the mapping lives here once rather than being
// re-guessed in each parser.
//
// An unrecognized value becomes medium, not info: a finding we can't rank must
// stay visible. Silently dropping it to info is how real issues get missed.
func normalizeSeverity(s string) domain.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit", "fatal":
		return domain.SeverityCritical
	case "high", "important", "error":
		return domain.SeverityHigh
	case "medium", "moderate", "warning", "warn":
		return domain.SeverityMedium
	case "low", "minor", "note", "negligible":
		return domain.SeverityLow
	case "info", "informational", "information", "none", "unknown":
		return domain.SeverityInfo
	}
	return domain.SeverityMedium
}

// severityFromCVSS derives a severity from a CVSS base score, for tools that
// report a score but no rating.
func severityFromCVSS(score float64) domain.Severity {
	switch {
	case score >= 9.0:
		return domain.SeverityCritical
	case score >= 7.0:
		return domain.SeverityHigh
	case score >= 4.0:
		return domain.SeverityMedium
	case score > 0:
		return domain.SeverityLow
	}
	return domain.SeverityInfo
}

// cweFrom extracts the numeric id from the many ways tools write a CWE:
// "CWE-79", "79", "cwe-79".
func cweFrom(s string) *int {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "CWE-")
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return &n
	}
	return nil
}

// cvesFrom keeps only the entries that look like CVE ids (tools mix CVEs with
// GHSA/OSV/vendor ids in the same alias list, and the CVE is what dedup and
// enrichment key on).
func cvesFrom(ids ...string) []string {
	var out []string
	for _, id := range ids {
		if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
			out = append(out, strings.ToUpper(id))
		}
	}
	return out
}

// decodeJSONLines walks a newline-delimited JSON stream, calling fn per object.
// Several tools (TruffleHog, Nuclei, govulncheck) stream one object per line.
func decodeJSONLines(r io.Reader, fn func(json.RawMessage) error) error {
	dec := json.NewDecoder(r)
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := fn(raw); err != nil {
			return err
		}
	}
}

// MetaCloudResource is the metadata key a parser sets to the full cloud
// resource name a finding is about (//compute.googleapis.com/projects/…):
// a split-assets scan files the finding under that resource's asset.
const MetaCloudResource = "cloud_resource"

// MetaSourcePackage is the metadata key a parser sets to an OS package's
// source package (openssl for libssl3 and libcrypto3) when the report names
// it. OS findings deduplicate on the CVE plus the source package (SQL
// finding_package_key): one upgrade fixes every binary built from it, and
// SCC names Debian/Ubuntu packages by source while Trivy and Grype name the
// binary.
const MetaSourcePackage = "source_package"

// osPackageTypes are the package types (Grype's artifact.type, the purl
// type) of a distribution's packages, the ones keyed on their source.
var osPackageTypes = map[string]bool{"apk": true, "deb": true, "rpm": true, "alpm": true}

// AssetOf is the asset a finding names, for a split-assets scan: its cloud
// resource, else its host (HostOf). "" when it names neither.
func AssetOf(pf ParsedFinding) (identifier string, t domain.AssetType) {
	if v, ok := pf.Metadata[MetaCloudResource].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), domain.AssetCloudResource
	}
	if h := HostOf(pf); h != "" {
		return h, domain.AssetHost
	}
	return "", ""
}

// SplitsAssets reports a parser whose every finding names the resource it is
// about (a cloud security posture export spanning many machines), so its
// scans are split per asset even when the upload didn't ask: otherwise the
// same CVE on two VMs is one finding and dedup hides the second machine.
func SplitsAssets(p Parser) bool {
	s, ok := p.(interface{ SplitsAssets() bool })
	return ok && s.SplitsAssets()
}

// HostOf is the machine a finding is about, as infrastructure parsers record
// it (metadata host, else hostname, else ip; lowercased), or "" when the
// finding names none. A split-assets scan files the finding under that host's
// asset.
func HostOf(pf ParsedFinding) string {
	for _, k := range []string{"host", "hostname", "ip"} {
		if v, ok := pf.Metadata[k].(string); ok {
			if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
				return v
			}
		}
	}
	return ""
}
