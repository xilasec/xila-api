package vulnpolicy

import (
	"context"
	"os"
	"regexp"
	"testing"

	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/finding"
)

// The built-in kernel-headers policy (migration 000138) is seeded as SQL, so
// this compiles its condition exactly as stored and checks what it matches:
// every OS kernel header package under its distro's name, never the kernel
// itself, another package, or a library package that happens to share the name.
func TestKernelHeadersPolicy(t *testing.T) {
	sql, err := os.ReadFile("../database/migrations/000138_kernel_headers_policy.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\$cel\$(.*?)\$cel\$`).FindSubmatch(sql)
	if m == nil {
		t.Fatal("no $cel$ condition in the migration")
	}
	p := mustPolicy(t, Policy{Name: "kernel headers", Enabled: true, Scope: ScopeGlobal, Mode: ModeApply,
		Condition: string(m[1]), Analysis: &Analysis{State: AnalysisNotAffected, Justification: "code_not_present"}})

	for purl, want := range map[string]bool{
		"pkg:deb/debian/linux-libc-dev@6.1.38-4?arch=amd64":        true,
		"pkg:deb/ubuntu/linux-libc-dev@5.15.0-91.101":              true,
		"pkg:deb/ubuntu/linux-headers-5.15.0-91-generic@5.15.0-91": true,
		"pkg:apk/alpine/linux-headers@6.6-r0":                      true,
		"pkg:rpm/redhat/kernel-headers@5.14.0-362.el9":             true,
		"pkg:deb/debian/linux-image-6.1.0-13-amd64@6.1.55-1":       false, // the kernel itself
		"pkg:rpm/redhat/kernel@5.14.0-362.el9":                     false,
		"pkg:rpm/redhat/kernel-tools-libs@5.14.0-362.el9":          false,
		"pkg:deb/debian/libc6@2.36-9":                              false,
		"pkg:npm/linux-headers-parser@1.0.0":                       false, // OS packages only
	} {
		f := finding.Finding{Purl: purl, Severity: domain.SeverityHigh, CVE: []string{"CVE-2024-1"}}
		if got := p.Match(context.Background(), pairDoc(f, ProjectFacts{Custom: map[string]any{}})); got != want {
			t.Errorf("%s: match = %v, want %v", purl, got, want)
		}
	}
	// Security Command Center names a VM's OS package without a purl.
	vm := finding.Finding{PackageName: "kernel-headers", Severity: domain.SeverityHigh, CVE: []string{"CVE-2024-1"}}
	if !p.Match(context.Background(), pairDoc(vm, ProjectFacts{Custom: map[string]any{}})) {
		t.Error("a purl-less kernel-headers finding (SCC on a VM) did not match")
	}
	// A finding with no package (a cloud misconfiguration) never matches.
	if p.Match(context.Background(), pairDoc(finding.Finding{Severity: domain.SeverityHigh}, ProjectFacts{Custom: map[string]any{}})) {
		t.Error("a package-less finding matched")
	}
}
