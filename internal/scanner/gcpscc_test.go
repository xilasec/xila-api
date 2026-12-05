package scanner

import (
	"slices"
	"strings"
	"testing"

	"github.com/xilasec/xila-api/internal/domain"
)

// gcp-scc.json is a synthetic export in `gcloud scc findings list
// --format=json` shape, modelled on a real organization's findings (every
// name, id and address replaced): a Security Health Analytics
// misconfiguration, two Web Security Scanner pages, Go stdlib / Maven / OS
// package CVEs (one muted), a Cloud Armor threat, an unspecified-severity
// observation and an INACTIVE finding.
func TestGCPSCC(t *testing.T) {
	fs := parseFixture(t, NewGCPSCC(), "gcp-scc.json")
	if len(fs) != 8 {
		t.Fatalf("got %d findings, want 8 (the INACTIVE one skipped): %v", len(fs), ruleIDs(fs))
	}

	ssh := findRule(t, fs, "OPEN_SSH_PORT")
	if ssh.Category != domain.CategoryCloud || ssh.Severity != domain.SeverityHigh || ssh.Title != "Open SSH port" ||
		ssh.FilePath != "//compute.googleapis.com/projects/acme-prod/global/firewalls/default-allow-ssh" ||
		ssh.URL != "https://console.cloud.google.com/networking/firewalls/details/default-allow-ssh?project=acme-prod" ||
		ssh.Metadata["source"] != "Security Health Analytics" || ssh.Metadata["gcp_project"] != "acme-prod" ||
		!strings.HasPrefix(ssh.Metadata["mitigation"].(string), "Restrict the firewall rules") {
		t.Errorf("OPEN_SSH_PORT = %+v", ssh)
	}
	if reqs, _ := ssh.Metadata["compliance_requirements"].([]string); !slices.Equal(reqs, []string{"cis 2.0: 3.6", "nist800-53 r5: CA-9", "nist800-53 r5: SC-7", "pci-dss 4.0: 1.2.1"}) {
		t.Errorf("compliance = %v", ssh.Metadata["compliance_requirements"])
	}

	// Two pages with the same issue are two findings, located at the page.
	var pages []string
	for _, f := range fs {
		if f.RuleID == "Clickjacking" {
			pages = append(pages, f.FilePath)
		}
	}
	slices.Sort(pages)
	if !slices.Equal(pages, []string{"https://shop.example.com/cart", "https://shop.example.com/login"}) {
		t.Errorf("Clickjacking locations = %v", pages)
	}

	// The Go standard library is "stdlib", as Trivy and Grype name it.
	gov := findRule(t, fs, "CVE-2025-0001")
	if gov.Category != domain.CategorySCA || gov.Package != "stdlib" || gov.PackageVersion != "1.25.9" || gov.FixedVersion != "1.25.10" ||
		gov.Purl != "pkg:golang/stdlib@1.25.9" || gov.CVSS == nil || *gov.CVSS != 7.5 || gov.Title != "CVE-2025-0001 in stdlib" ||
		gov.FilePath != "//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/build-1" ||
		!slices.Equal(gov.CVE, []string{"CVE-2025-0001"}) {
		t.Errorf("stdlib CVE = %+v", gov)
	}
	if files, _ := gov.Metadata["files"].([]string); len(files) != 2 {
		t.Errorf("files = %v", gov.Metadata["files"])
	}

	log4j := findRule(t, fs, "CVE-2022-23305")
	if log4j.Purl != "pkg:maven/log4j/log4j@1.2.17" || *log4j.CVSS != 9.8 || log4j.Severity != domain.SeverityCritical ||
		log4j.Metadata["exploitation_activity"] != "AVAILABLE" {
		t.Errorf("log4j = %+v (cvss %v)", log4j, *log4j.CVSS)
	}

	// An RPM package gets its distro purl from the CPE; SCC names RPM
	// packages by binary, so no source package.
	kernel := findRule(t, fs, "CVE-2025-0002")
	if kernel.Purl != "pkg:rpm/redhat/kernel-tools-libs@5.14.0-741.28.1.el9_9?distro=redhat-9" ||
		kernel.Metadata["cpe"] != "cpe:/o:redhat:enterprise_linux:9" || kernel.Metadata[MetaSourcePackage] != nil ||
		kernel.Metadata["remote_triage"] != string(domain.FindingRiskAccepted) {
		t.Errorf("muted OS CVE = %+v", kernel)
	}

	if armor := findRule(t, fs, "Increasing Deny Ratio"); armor.Category != domain.CategoryCloud || armor.Title != "Increasing Deny Ratio" {
		t.Errorf("Cloud Armor threat = %+v", armor)
	}

	if obs := findRule(t, fs, "Defense Evasion: Organization Policy Changed"); obs.Severity != domain.SeverityInfo {
		t.Errorf("unspecified severity = %s, want info", obs.Severity)
	}
}

// SCC names Debian and Ubuntu packages by source, RPM and Alpine packages by
// binary; an unknown distribution or a missing CPE gets no purl.
func TestSCCOSPurl(t *testing.T) {
	for _, tc := range []struct {
		pkg      sccPackage
		purl     string
		bySource bool
	}{
		{sccPackage{PackageName: "openssl", PackageVersion: "3.0.15-1~deb12u1", CPEURI: "cpe:/o:debian:debian_linux:12"},
			"pkg:deb/debian/openssl@3.0.15-1~deb12u1?distro=debian-12", true},
		{sccPackage{PackageName: "openssl", PackageVersion: "3.0.2-0ubuntu1.18", CPEURI: "cpe:/o:canonical:ubuntu_linux:22.04"},
			"pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.18?distro=ubuntu-22.04", true},
		{sccPackage{PackageName: "openssl-libs", PackageVersion: "1:3.0.7-27.el9", CPEURI: "cpe:/o:redhat:enterprise_linux:9"},
			"pkg:rpm/redhat/openssl-libs@1:3.0.7-27.el9?distro=redhat-9", false},
		{sccPackage{PackageName: "musl", CPEURI: "cpe:/o:alpinelinux:alpine_linux:3.20"},
			"pkg:apk/alpine/musl?distro=alpine-3.20", false},
		{sccPackage{PackageName: "bash", PackageVersion: "5.2", CPEURI: "cpe:/o:google:cos:117"}, "", false},
		{sccPackage{PackageName: "openssl", PackageVersion: "3.0.7"}, "", false},
	} {
		purl, bySource := sccOSPurl(tc.pkg)
		if purl != tc.purl || bySource != tc.bySource {
			t.Errorf("sccOSPurl(%s, %s) = %q, %v; want %q, %v", tc.pkg.PackageName, tc.pkg.CPEURI, purl, bySource, tc.purl, tc.bySource)
		}
	}
}

// The ListFindings API page and a notification stream (one message per
// line) parse like the gcloud array.
func TestGCPSCCOtherShapes(t *testing.T) {
	const one = `{"finding":{"name":"organizations/1/sources/2/findings/3","category":"PUBLIC_BUCKET_ACL","findingClass":"MISCONFIGURATION","severity":"HIGH","state":"ACTIVE","resourceName":"//storage.googleapis.com/b"},"resource":{"name":"//storage.googleapis.com/b"}}`
	for name, doc := range map[string]string{
		"api page":      `{"listFindingsResults":[` + one + `],"totalSize":1}`,
		"notifications": one + "\n" + strings.Replace(one, "findings/3", "findings/4", 1) + "\n",
		"bare finding":  `{"name":"organizations/1/sources/2/findings/3","category":"PUBLIC_BUCKET_ACL","severity":"HIGH","resourceName":"//storage.googleapis.com/b"}`,
	} {
		fs, err := NewGCPSCC().Parse(strings.NewReader(doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(fs) != 1 || fs[0].RuleID != "PUBLIC_BUCKET_ACL" || fs[0].FilePath != "//storage.googleapis.com/b" {
			t.Errorf("%s: %+v", name, fs)
		}
	}
	if _, err := NewGCPSCC().Parse(strings.NewReader(`[{"foo":1}]`)); err == nil {
		t.Error("an array of non-findings parsed")
	}
}

// SCC reports a CVE once per affected version on a resource (a VM with
// binaries built by two Go releases); that is one finding, and which entry
// it keeps must not depend on the export's order.
func TestGCPSCCFoldsVersions(t *testing.T) {
	entry := func(n, version, fixed string) string {
		return `{"finding":{"name":"organizations/1/sources/2/findings/` + n + `","category":"SOFTWARE_VULNERABILITY","findingClass":"VULNERABILITY","severity":"HIGH","state":"ACTIVE",` +
			`"resourceName":"//compute.googleapis.com/projects/p/zones/z/instances/vm","vulnerability":{"cve":{"id":"CVE-2025-0001"},` +
			`"offendingPackage":{"packageName":"go","packageType":"GO_STDLIB","packageVersion":"` + version + `"},` +
			`"fixedPackage":{"packageName":"go","packageType":"GO_STDLIB","packageVersion":"` + fixed + `"}}}}`
	}
	older, newer := entry("a", "1.21.0", "1.21.13"), entry("b", "1.22.4", "1.22.12")
	var got []ParsedFinding
	for _, doc := range []string{"[" + older + "," + newer + "]", "[" + newer + "," + older + "]"} {
		fs, err := NewGCPSCC().Parse(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) != 1 {
			t.Fatalf("got %d findings, want 1", len(fs))
		}
		f := fs[0]
		if f.PackageVersion != "1.21.0" || f.FixedVersion != "1.21.13" || f.Purl != "pkg:golang/stdlib@1.21.0" {
			t.Errorf("kept %s (fix %s, %s), want the 1.21.0 entry whole", f.PackageVersion, f.FixedVersion, f.Purl)
		}
		if vs, _ := f.Metadata["package_versions"].([]string); !slices.Equal(vs, []string{"1.21.0", "1.22.4"}) {
			t.Errorf("package_versions = %v", f.Metadata["package_versions"])
		}
		got = append(got, f)
	}
	if got[0].Description != got[1].Description || got[0].Metadata["occurrences"] != got[1].Metadata["occurrences"] {
		t.Errorf("order changed the finding: %+v vs %+v", got[0], got[1])
	}
}

// Each SCC finding names its resource as its asset; host scanners' findings
// still name their host.
func TestAssetOf(t *testing.T) {
	fs := parseFixture(t, NewGCPSCC(), "gcp-scc.json")
	ssh := findRule(t, fs, "OPEN_SSH_PORT")
	if id, typ := AssetOf(ssh); id != "//compute.googleapis.com/projects/acme-prod/global/firewalls/default-allow-ssh" || typ != domain.AssetCloudResource {
		t.Errorf("AssetOf(scc) = %q %q", id, typ)
	}
	if id, typ := AssetOf(ParsedFinding{Metadata: map[string]any{"host": " Web-1 "}}); id != "web-1" || typ != domain.AssetHost {
		t.Errorf("AssetOf(host) = %q %q", id, typ)
	}
	if id, _ := AssetOf(ParsedFinding{}); id != "" {
		t.Errorf("AssetOf(none) = %q", id)
	}
	if !SplitsAssets(NewGCPSCC()) || SplitsAssets(NewTrivy()) {
		t.Error("only the SCC parser splits by default")
	}
}

// A finding about an image is located at the image, not the build: the
// next push must not recreate it. The build stays in metadata and in the
// cloud resource the image's asset is resolved from.
func TestGCPSCCImageLocation(t *testing.T) {
	const res = "//artifactregistry.googleapis.com/projects/acme-prod/locations/us-east1/repositories/apps/dockerImages/api@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	doc := `[{"finding":{"canonicalName":"projects/1/sources/9/findings/f1","category":"CONTAINER_IMAGE_VULNERABILITY","findingClass":"VULNERABILITY",
	  "severity":"HIGH","state":"ACTIVE","resourceName":"` + res + `",
	  "vulnerability":{"cve":{"id":"CVE-2025-22871"},"offendingPackage":{"cpeUri":"cpe:/a:golang:go","packageName":"go","packageType":"GO_STDLIB","packageVersion":"1.23.1"}}},
	 "resource":{"name":"` + res + `","type":"google.artifactregistry.DockerImage"}}]`
	fs, err := NewGCPSCC().Parse(strings.NewReader(doc))
	if err != nil || len(fs) != 1 {
		t.Fatalf("parse = %v, %v", fs, err)
	}
	f := fs[0]
	if f.Category != domain.CategoryContainer || f.Package != "stdlib" ||
		f.FilePath != "//artifactregistry.googleapis.com/projects/acme-prod/locations/us-east1/repositories/apps/dockerImages/api" ||
		f.Metadata["image_digest"] != "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ||
		f.Metadata[MetaCloudResource] != res {
		t.Errorf("image finding = %+v", f)
	}
}
