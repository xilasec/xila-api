package scanner

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/xilasec/xila-api/internal/domain"
)

// GCPSCC parses Google Cloud Security Command Center findings, as exported by
// `gcloud scc findings list organizations/<id> --format=json` (an array of
// {finding, resource}), the ListFindings API response
// (`{"listFindingsResults": [...]}`), or a newline-delimited stream of
// notification messages (`{"finding": …, "resource": …}` per line, the
// Pub/Sub export shape). A bare finding (no wrapper) is accepted too.
//
// Each SCC finding class maps differently:
//
//   - VULNERABILITY with a CVE (VM Manager / Vulnerability Assessment, GKE,
//     Artifact Analysis): one SCA finding per vulnerable package on a
//     resource, RuleID = the CVE, so it deduplicates with what Trivy or Grype
//     report for the same package. On a container image resource it is a
//     container finding.
//   - MISCONFIGURATION, and VULNERABILITY without a CVE (Security Health
//     Analytics, Web Security Scanner): one cloud (CSPM) finding per resource,
//     RuleID = the SCC category (OPEN_SSH_PORT).
//   - THREAT, OBSERVATION and every other class (Event/Container Threat
//     Detection, Cloud Armor, Sensitive Actions): a cloud finding on the
//     resource, RuleID = the category.
//
// The location is the resource's full name (a Web Security Scanner finding's
// page URL), so the same issue on another
// resource is another finding and a fixed resource auto-closes on the next
// export. INACTIVE findings (SCC's own "resolved") are skipped, so they close
// the same way. A MUTED finding is carried as a risk acceptance.
type GCPSCC struct{}

// NewGCPSCC constructs a Security Command Center parser.
func NewGCPSCC() GCPSCC { return GCPSCC{} }

// Scanner returns the tool identifier.
func (GCPSCC) Scanner() string { return "gcp-scc" }

// PrimaryCategory is the scan-level category for SCC exports.
// SplitsAssets files each finding under its resource's asset: one export
// covers every VM, bucket and cluster in the organization.
func (GCPSCC) SplitsAssets() bool { return true }

func (GCPSCC) PrimaryCategory() domain.Category { return domain.CategoryCloud }

type sccResult struct {
	Finding  *sccFinding `json:"finding"`
	Resource sccResource `json:"resource"`
}

type sccResource struct {
	Name               string `json:"name"`
	DisplayName        string `json:"displayName"`
	Type               string `json:"type"`
	ProjectDisplayName string `json:"projectDisplayName"`
	ProjectName        string `json:"projectName"`
	Location           string `json:"location"`
	Folders            []struct {
		DisplayName string `json:"resourceFolderDisplayName"`
	} `json:"folders"`
}

type sccFinding struct {
	Name              string         `json:"name"`
	CanonicalName     string         `json:"canonicalName"`
	Parent            string         `json:"parent"`
	ParentDisplayName string         `json:"parentDisplayName"`
	ResourceName      string         `json:"resourceName"`
	State             string         `json:"state"`
	Category          string         `json:"category"`
	FindingClass      string         `json:"findingClass"`
	Severity          string         `json:"severity"`
	Description       string         `json:"description"`
	NextSteps         string         `json:"nextSteps"`
	ExternalURI       string         `json:"externalUri"`
	EventTime         string         `json:"eventTime"`
	CreateTime        string         `json:"createTime"`
	Mute              string         `json:"mute"`
	SourceProperties  map[string]any `json:"sourceProperties"`
	Compliances       []struct {
		Standard string   `json:"standard"`
		Version  string   `json:"version"`
		IDs      []string `json:"ids"`
	} `json:"compliances"`
	Files []struct {
		Path     string `json:"path"`
		DiskPath *struct {
			RelativePath string `json:"relativePath"`
		} `json:"diskPath"`
	} `json:"files"`
	Vulnerability *struct {
		CVE *struct {
			ID     string `json:"id"`
			CVSSv3 *struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"cvssv3"`
			ExploitationActivity string `json:"exploitationActivity"`
			References           []struct {
				URI string `json:"uri"`
			} `json:"references"`
		} `json:"cve"`
		OffendingPackage *sccPackage `json:"offendingPackage"`
		FixedPackage     *sccPackage `json:"fixedPackage"`
	} `json:"vulnerability"`
}

type sccPackage struct {
	PackageName    string `json:"packageName"`
	PackageVersion string `json:"packageVersion"`
	PackageType    string `json:"packageType"`
	CPEURI         string `json:"cpeUri"`
}

// Parse converts an SCC export into findings.
func (GCPSCC) Parse(r io.Reader) ([]ParsedFinding, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read security command center export: %w", err)
	}
	results, err := sccResults(data)
	if err != nil {
		return nil, err
	}
	out := []ParsedFinding{}
	for _, res := range results {
		f := res.Finding
		if f == nil || f.Category == "" || (f.Name == "" && f.CanonicalName == "") {
			return nil, errors.New("security command center export: an entry has no finding name/category (expected gcloud scc findings list --format=json)")
		}
		if strings.EqualFold(f.State, "INACTIVE") {
			continue
		}
		out = append(out, sccFindings(*f, res.Resource)...)
	}
	return sccFoldVersions(out), nil
}

// sccFoldVersions merges SCC's one-finding-per-version reports into one
// finding per location: a VM running binaries built by Go 1.21.0 and 1.22.4
// has the same stdlib CVE twice, which is one thing to fix. The entries are
// sorted first so the one kept (its version, fix and purl together) doesn't
// depend on the export's order, which would otherwise change the finding on
// every re-import; every affected version is kept in package_versions.
func sccFoldVersions(fs []ParsedFinding) []ParsedFinding {
	type loc struct{ cat, rule, path, pkg string }
	key := func(f ParsedFinding) loc { return loc{string(f.Category), f.RuleID, f.FilePath, f.Package} }
	slices.SortStableFunc(fs, func(a, b ParsedFinding) int {
		ka, kb := key(a), key(b)
		return cmp.Or(cmp.Compare(ka.cat, kb.cat), cmp.Compare(ka.rule, kb.rule), cmp.Compare(ka.path, kb.path),
			cmp.Compare(ka.pkg, kb.pkg), cmp.Compare(a.PackageVersion, b.PackageVersion))
	})
	versions := map[loc][]string{}
	for _, f := range fs {
		if k := key(f); f.PackageVersion != "" && !slices.Contains(versions[k], f.PackageVersion) {
			versions[k] = append(versions[k], f.PackageVersion)
		}
	}
	out := mergeSameLocation(fs)
	for i := range out {
		if vs := versions[key(out[i])]; len(vs) > 1 {
			if out[i].Metadata == nil {
				out[i].Metadata = map[string]any{}
			}
			out[i].Metadata["package_versions"] = vs
		}
	}
	return out
}

// sccResults reads any of the accepted shapes into {finding, resource} pairs.
func sccResults(data []byte) ([]sccResult, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("security command center export is empty")
	}
	if trimmed[0] == '[' {
		var list []json.RawMessage
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("decode security command center export: %w", err)
		}
		out := make([]sccResult, 0, len(list))
		for _, raw := range list {
			res, err := sccEntry(raw)
			if err != nil {
				return nil, err
			}
			out = append(out, res)
		}
		return out, nil
	}
	var page struct {
		Results *[]sccResult `json:"listFindingsResults"`
	}
	if err := json.Unmarshal(trimmed, &page); err == nil && page.Results != nil {
		return *page.Results, nil
	}
	// One object per line (notifications), or a single object.
	var out []sccResult
	err := decodeJSONLines(bytes.NewReader(trimmed), func(raw json.RawMessage) error {
		res, err := sccEntry(raw)
		if err != nil {
			return err
		}
		out = append(out, res)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("decode security command center export: %w", err)
	}
	return out, nil
}

// sccEntry decodes one {finding, resource} wrapper, or a bare finding.
func sccEntry(raw json.RawMessage) (sccResult, error) {
	var res sccResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return sccResult{}, fmt.Errorf("decode security command center finding: %w", err)
	}
	if res.Finding == nil {
		var f sccFinding
		if err := json.Unmarshal(raw, &f); err != nil {
			return sccResult{}, fmt.Errorf("decode security command center finding: %w", err)
		}
		res.Finding = &f
	}
	return res, nil
}

func sccFindings(f sccFinding, res sccResource) []ParsedFinding {
	resourceName := firstNonEmpty(f.ResourceName, res.Name)
	meta := map[string]any{
		"finding_name":  firstNonEmpty(f.CanonicalName, f.Name),
		"finding_class": f.FindingClass,
		"category":      f.Category,
		"resource_name": resourceName,
	}
	setIf := func(k, v string) {
		if v != "" {
			meta[k] = v
		}
	}
	setIf(MetaCloudResource, resourceName)
	setIf("source", f.ParentDisplayName)
	setIf("resource_type", res.Type)
	setIf("resource_display_name", res.DisplayName)
	setIf("gcp_project", res.ProjectDisplayName)
	var folders []string
	for _, f := range res.Folders {
		if f.DisplayName != "" {
			folders = append(folders, f.DisplayName)
		}
	}
	if len(folders) > 0 {
		meta["gcp_folders"] = folders
	}
	setIf("location", res.Location)
	setIf("event_time", f.EventTime)
	setIf("create_time", f.CreateTime)
	setIf("mitigation", firstNonEmpty(f.NextSteps, sccString(f.SourceProperties, "Recommendation")))
	if reqs := sccCompliance(f); len(reqs) > 0 {
		meta["compliance_requirements"] = reqs
	}
	if strings.EqualFold(f.Mute, "MUTED") {
		setImportedStatus(meta, domain.FindingRiskAccepted, "muted in Security Command Center", zeroTime)
	}

	base := ParsedFinding{
		Category:    domain.CategoryCloud,
		RuleID:      f.Category,
		Title:       sccTitle(f.Category),
		Description: f.Description,
		Severity:    sccSeverity(f.Severity),
		FilePath:    resourceName,
		URL:         f.ExternalURI,
		Metadata:    meta,
	}

	// Web Security Scanner reports a page of the app: two pages with the
	// same issue are two findings.
	if u := sccString(f.SourceProperties, "finalUrl"); u != "" {
		base.FilePath = u
	}
	// An image is reported per build (…/dockerImages/api@sha256:…): located
	// at the build, every push would close and recreate the image's findings.
	// The finding is located at the image; the build stays in metadata and in
	// the cloud resource its asset is resolved from.
	if sccIsImage(res.Type, resourceName) {
		if at := strings.Index(resourceName, "@sha256:"); at > 0 {
			base.FilePath = resourceName[:at]
			meta["image_digest"] = resourceName[at+1:]
		}
	}

	v := f.Vulnerability
	if v == nil || v.CVE == nil || v.CVE.ID == "" {
		return []ParsedFinding{base}
	}
	cve := v.CVE
	pf := base
	pf.Category = domain.CategorySCA
	if sccIsImage(res.Type, resourceName) {
		pf.Category = domain.CategoryContainer
	}
	pf.RuleID = cve.ID
	pf.CVE = cvesFrom(cve.ID)
	if cve.CVSSv3 != nil && cve.CVSSv3.BaseScore > 0 {
		// The API stores a float32: 7.800000190734863 is 7.8.
		pf.CVSS = new(math.Round(cve.CVSSv3.BaseScore*10) / 10)
	}
	if pf.Severity == domain.SeverityInfo && pf.CVSS != nil {
		pf.Severity = severityFromCVSS(*pf.CVSS)
	}
	setIf("exploitation_activity", cve.ExploitationActivity)
	var refs []string
	for _, ref := range cve.References {
		if ref.URI != "" {
			refs = append(refs, ref.URI)
		}
	}
	if len(refs) > 0 {
		meta["references"] = refs
	}
	if paths := sccFilePaths(f); len(paths) > 0 {
		meta["files"] = paths
	}
	if p := v.OffendingPackage; p != nil {
		name, eco := sccPackageName(*p)
		pf.Package = name
		pf.PackageVersion = p.PackageVersion
		pf.Purl = ecosystemPurl(eco, name, p.PackageVersion)
		if eco == "" {
			var bySource bool
			pf.Purl, bySource = sccOSPurl(*p)
			if bySource {
				setIf(MetaSourcePackage, name)
			}
		}
		setIf("package_type", p.PackageType)
		setIf("cpe", p.CPEURI)
		pf.Title = cve.ID + " in " + name
	}
	if p := v.FixedPackage; p != nil && p.PackageVersion != "" {
		pf.FixedVersion = p.PackageVersion
	}
	return []ParsedFinding{pf}
}

// sccPackageName maps SCC's package naming onto the ecosystem other tools
// use, so the CVE deduplicates with their reports: the Go standard library
// is "stdlib" (as Trivy, Grype and govulncheck name it), not "go".
func sccPackageName(p sccPackage) (name, ecosystem string) {
	switch strings.ToUpper(p.PackageType) {
	case "GO_STDLIB":
		return "stdlib", "go"
	case "GO":
		return p.PackageName, "go"
	case "MAVEN":
		return p.PackageName, "maven"
	case "NPM":
		return p.PackageName, "npm"
	case "PYPI":
		return p.PackageName, "pypi"
	case "COMPOSER":
		return p.PackageName, "composer"
	case "RUBYGEMS":
		return p.PackageName, "rubygems"
	case "NUGET":
		return p.PackageName, "nuget"
	case "RUST", "CARGO":
		return p.PackageName, "cargo"
	}
	return p.PackageName, "" // an OS package: its distro comes from the CPE (sccOSPurl)
}

// sccDistros maps an OS CPE's vendor to the distribution's purl type and
// namespace, and whether SCC names its packages by source package. It does
// for Debian and Ubuntu (openssl, where the binaries are libssl3 and openssl)
// and doesn't for RPM distributions (openssl-libs, built from openssl), whose
// findings take the source from another report on the same asset.
var sccDistros = map[string]struct {
	typ, namespace string
	bySource       bool
}{
	"debian":        {"deb", "debian", true},
	"canonical":     {"deb", "ubuntu", true},
	"redhat":        {"rpm", "redhat", false},
	"centos":        {"rpm", "centos", false},
	"rocky":         {"rpm", "rocky", false},
	"almalinux":     {"rpm", "almalinux", false},
	"oracle":        {"rpm", "oracle", false},
	"amazon":        {"rpm", "amazon", false},
	"fedoraproject": {"rpm", "fedora", false},
	"suse":          {"rpm", "suse", false},
	"opensuse":      {"rpm", "opensuse", false},
	"alpinelinux":   {"apk", "alpine", false},
}

// sccOSPurl is the purl of an OS package from its CPE
// (cpe:/o:debian:debian_linux:12 -> pkg:deb/debian/openssl@3.0.15-1?distro=debian-12),
// and whether the package name is its source package. "" for a distribution
// it doesn't know.
func sccOSPurl(p sccPackage) (purl string, bySource bool) {
	parts := strings.Split(strings.TrimPrefix(strings.ToLower(p.CPEURI), "cpe:/o:"), ":")
	if p.PackageName == "" || !strings.HasPrefix(strings.ToLower(p.CPEURI), "cpe:/o:") || len(parts) < 2 {
		return "", false
	}
	d, ok := sccDistros[parts[0]]
	if !ok {
		return "", false
	}
	purl = "pkg:" + d.typ + "/" + d.namespace + "/" + url.PathEscape(p.PackageName)
	if p.PackageVersion != "" {
		purl += "@" + url.PathEscape(p.PackageVersion)
	}
	if len(parts) > 2 && parts[2] != "" {
		purl += "?distro=" + d.namespace + "-" + url.QueryEscape(parts[2])
	}
	return purl, d.bySource
}

// sccIsImage reports a container image resource (Artifact Registry /
// Container Registry / Artifact Analysis).
func sccIsImage(resourceType, resourceName string) bool {
	t := strings.ToLower(resourceType)
	return strings.Contains(t, "dockerimage") || strings.Contains(t, "containeranalysis") ||
		strings.Contains(resourceName, "-docker.pkg.dev/") || strings.Contains(resourceName, "gcr.io/")
}

// sccSeverity maps SCC's severity; SEVERITY_UNSPECIFIED (common for
// observations) is informational.
func sccSeverity(s string) domain.Severity {
	if s == "" || strings.EqualFold(s, "SEVERITY_UNSPECIFIED") {
		return domain.SeverityInfo
	}
	return normalizeSeverity(s)
}

// sccTitle turns an upper-snake category (OPEN_SSH_PORT) into a title
// ("Open SSH port"); categories already in prose ("Allowed Traffic Spike",
// "Defense Evasion: …") are kept.
func sccTitle(category string) string {
	if strings.IndexFunc(category, unicode.IsLower) >= 0 {
		return category
	}
	words := strings.Split(strings.ToLower(category), "_")
	for i, w := range words {
		switch w {
		case "ssh", "rdp", "sql", "dns", "ip", "iam", "kms", "gke", "vpc", "api", "tls", "ssl", "os", "http", "https", "cmek", "mfa", "ftp", "smtp", "ldap", "nfs", "mysql", "rbac":
			words[i] = strings.ToUpper(w)
		}
	}
	if len(words) > 0 && words[0] != "" && words[0] == strings.ToLower(words[0]) {
		words[0] = strings.ToUpper(words[0][:1]) + words[0][1:]
	}
	return strings.Join(words, " ")
}

// sccCompliance flattens the compliance mappings ("cis 2.0: 3.6").
func sccCompliance(f sccFinding) []string {
	var out []string
	for _, c := range f.Compliances {
		std := strings.TrimSpace(c.Standard + " " + c.Version)
		for _, id := range c.IDs {
			out = append(out, std+": "+id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// sccFilePaths lists where the vulnerable package was found (capped: a node
// image can name the same binary in dozens of overlay layers).
func sccFilePaths(f sccFinding) []string {
	var out []string
	for _, file := range f.Files {
		p := file.Path
		if p == "" && file.DiskPath != nil {
			p = file.DiskPath.RelativePath
		}
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
		if len(out) == 10 {
			break
		}
	}
	return out
}

func sccString(props map[string]any, key string) string {
	s, _ := props[key].(string)
	return s
}
