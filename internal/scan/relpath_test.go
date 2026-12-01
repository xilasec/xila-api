package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/scanner"
)

func TestRelativePath(t *testing.T) {
	for _, tc := range []struct{ path, root, want string }{
		{"/home/runner/work/app/app/package-lock.json", "/home/runner/work/app/app", "package-lock.json"},
		{"/home/runner/work/app/app/web/yarn.lock", "/home/runner/work/app/app/", "web/yarn.lock"},
		{"file:///builds/g/p/src/a.go", "/builds/g/p", "src/a.go"},
		{`C:\agent\_work\1\s\src\a.cs`, `C:\agent\_work\1\s`, "src/a.cs"},
		{"/var/lib/jenkins/workspace/job@2/x.tf", "/var/lib/jenkins/workspace/job@2", "x.tf"},
		// Unchanged: no root, a relative path, a path outside the root, a
		// sibling directory sharing the root's prefix, the root itself.
		{"/src/a.js", "", "/src/a.js"},
		{"src/a.js", "/src", "src/a.js"},
		{"/usr/lib/node_modules/x/package.json", "/src", "/usr/lib/node_modules/x/package.json"},
		{"/src-old/a.js", "/src", "/src-old/a.js"},
		{"/src", "/src", "/src"},
	} {
		if got := relativePath(tc.path, tc.root); got != tc.want {
			t.Errorf("relativePath(%q, %q) = %q, want %q", tc.path, tc.root, got, tc.want)
		}
	}
}

// The same report scanned from two checkouts fingerprints the same once each
// upload names its root: the location of the checkout is not part of a
// finding's identity.
func TestFingerprintIndependentOfCheckoutLocation(t *testing.T) {
	at := func(dir string) string {
		pf := scanner.ParsedFinding{Category: domain.CategorySCA, RuleID: "GHSA-x", Package: "lodash",
			FilePath: relativePath(dir+"/package-lock.json", dir)}
		return fingerprint("osv-scanner", nil, pf)
	}
	if a, b := at("/home/runner/work/app/app"), at("/var/lib/jenkins/workspace/app@2"); a != b {
		t.Errorf("fingerprints differ across checkouts: %s vs %s", a, b)
	}
}

// A SAST match the tool identifies keeps its fingerprint when code is added
// above it (the line moves); without a tool identity, the line still counts.
func TestFingerprintUsesMatchKeyOverLine(t *testing.T) {
	at := func(line int, key string) string {
		return fingerprint("semgrep", nil, scanner.ParsedFinding{Category: domain.CategorySAST, RuleID: "r.xss",
			FilePath: "a.go", Line: &line, MatchKey: key})
	}
	if at(311, "910a55_5") != at(315, "910a55_5") {
		t.Error("same tool match on a moved line must keep its fingerprint")
	}
	if at(311, "910a55_5") == at(311, "910a55_6") {
		t.Error("two tool matches on one line must stay distinct")
	}
	if at(311, "") == at(315, "") {
		t.Error("without a tool identity the line distinguishes matches")
	}
}

// The same package CVE on two assets of one project is two findings; with no
// asset the fingerprint is the one findings always had.
func TestFingerprintIncludesTheAsset(t *testing.T) {
	pf := scanner.ParsedFinding{Category: domain.CategorySCA, RuleID: "CVE-2023-0001", FilePath: "alpine", Package: "openssl"}
	api, web := "a1", "a2"
	if fingerprint("trivy", &api, pf) == fingerprint("trivy", &web, pf) {
		t.Error("two assets share a fingerprint")
	}
	if fingerprint("trivy", &api, pf) == fingerprint("trivy", nil, pf) {
		t.Error("an asset-scoped finding shares a fingerprint with an unscoped one")
	}
	sum := sha256.Sum256([]byte("trivy|sca|CVE-2023-0001|alpine|openssl"))
	if got := fingerprint("trivy", nil, pf); got != hex.EncodeToString(sum[:]) {
		t.Errorf("no-asset fingerprint changed: %s", got)
	}
}
