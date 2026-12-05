package vulnpolicy_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/vulnpolicy"

	"github.com/jackc/pgx/v5/pgxpool"
)

func countSQL(t *testing.T, pool *pgxpool.Pool, q string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", q, err)
	}
	return n
}

// TestBatchAppliesAndRevertsAtScaleLikePerFindingSemantics applies an
// apply-mode policy to N matching findings in one backlog sweep (the
// kernel-headers built-in policy's real shape: an Analysis-only policy
// matching tens of thousands at ingest) and checks the batched write path
// produces exactly the same end state the old one-SetStatus-call-per-finding
// code did: every finding claimed, one tracking row and one finding_events
// row per finding attributed to the policy's actor — then reverts (the
// policy is disabled) and checks every finding and tracking row is restored
// exactly, with a second finding_events row per finding. Timings are logged,
// not asserted — see perf(vulnpolicy): batch policy writes for before/after
// numbers measured with this same shape.
func TestBatchAppliesAndRevertsAtScaleLikePerFindingSemantics(t *testing.T) {
	const n = 3000

	pool := pgtest.Pool(t)
	ctx := context.Background()
	findingRepo := finding.NewRepository(pool)
	policyRepo := vulnpolicy.NewRepository(pool)
	policySvc := vulnpolicy.NewService(policyRepo, findingRepo, findingRepo)

	projectID := seedProject(t, pool, "vp-batch-scale")

	fs := make([]finding.Finding, n)
	for i := range fs {
		fs[i] = finding.Finding{
			ProjectID: projectID, Fingerprint: fmt.Sprintf("fp-batch-scale-%d", i), Scanner: "trivy",
			Category: domain.CategorySCA, RuleID: "CVE-2024-1", Title: "Kernel CVE", Severity: domain.SeverityHigh,
			CVE: []string{"CVE-2024-1"}, PackageName: "linux-libc-dev", PackageVersion: "6.1.0",
			Purl: fmt.Sprintf("pkg:deb/debian/linux-libc-dev@6.1.%d", i),
		}
	}
	if err := findingRepo.UpsertBatch(ctx, fs, ""); err != nil {
		t.Fatalf("seed findings: %v", err)
	}
	if got := countSQL(t, pool, `SELECT count(*) FROM findings WHERE project_id = $1 AND status = 'open'`, projectID); got != n {
		t.Fatalf("precondition: %d findings seeded open, want %d", got, n)
	}

	name := "kernel headers batch test"
	actor := "vuln-policy:" + name
	p := vulnpolicy.Draft()
	p.Name = name
	p.Condition = `vulnerability.id == "CVE-2024-1"`
	p.Analysis = &vulnpolicy.Analysis{State: vulnpolicy.AnalysisNotAffected, Justification: "code_not_present"}
	if err := p.Validate(vulnpolicy.Schema); err != nil {
		t.Fatalf("validate: %v", err)
	}
	created, err := policyRepo.Create(ctx, p, "admin")
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}

	start := time.Now()
	changed, err := policySvc.ApplyToProject(ctx, projectID)
	applyElapsed := time.Since(start)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	t.Logf("ApplyToProject claimed %d/%d findings in %v", changed, n, applyElapsed)
	if changed != n {
		t.Fatalf("changed = %d, want %d", changed, n)
	}

	// Every finding claimed: false_positive, attributed to the policy.
	if got := countSQL(t, pool, `
		SELECT count(*) FROM findings
		WHERE project_id = $1 AND status = 'false_positive' AND exception_by = $2`, projectID, actor); got != n {
		t.Errorf("claimed findings = %d, want %d", got, n)
	}
	// One tracking row per finding, recording exactly what per-finding code would.
	if got := countSQL(t, pool, `
		SELECT count(*) FROM vuln_policy_matches m JOIN findings f ON f.id = m.finding_id
		WHERE f.project_id = $1 AND m.applied_status = 'false_positive' AND m.prior_status = 'open'
		  AND m.policy_name = $2 AND m.applied_severity = '' `, projectID, name); got != n {
		t.Errorf("tracking rows = %d, want %d", got, n)
	}
	// One finding_events status row per finding, attributed to the policy's actor.
	if got := countSQL(t, pool, `SELECT count(*) FROM finding_events WHERE project_id = $1 AND kind = 'status'`, projectID); got != n {
		t.Errorf("status events after apply = %d, want %d", got, n)
	}
	if got := countSQL(t, pool, `
		SELECT count(*) FROM finding_events WHERE project_id = $1 AND kind = 'status' AND actor != $2`, projectID, actor); got != 0 {
		t.Errorf("%d status events have the wrong actor, want 0 (all %q)", got, actor)
	}

	// The policy is turned off: the next evaluation must revert exactly what
	// it set, and nothing else.
	created.Enabled = false
	if _, err := policyRepo.Update(ctx, created); err != nil {
		t.Fatalf("disable policy: %v", err)
	}

	start = time.Now()
	changed, err = policySvc.ApplyToProject(ctx, projectID)
	revertElapsed := time.Since(start)
	if err != nil {
		t.Fatalf("revert apply: %v", err)
	}
	t.Logf("ApplyToProject reverted %d/%d findings in %v", changed, n, revertElapsed)
	if changed != n {
		t.Fatalf("reverted changed = %d, want %d", changed, n)
	}

	if got := countSQL(t, pool, `
		SELECT count(*) FROM findings
		WHERE project_id = $1 AND status = 'open' AND exception_by = '' AND exception_reason = ''`, projectID); got != n {
		t.Errorf("reverted findings = %d, want %d back to the exact pre-policy state", got, n)
	}
	if got := countSQL(t, pool, `SELECT count(*) FROM vuln_policy_matches m JOIN findings f ON f.id = m.finding_id WHERE f.project_id = $1`, projectID); got != 0 {
		t.Errorf("tracking rows left after revert = %d, want 0", got)
	}
	if got := countSQL(t, pool, `SELECT count(*) FROM finding_events WHERE project_id = $1 AND kind = 'status'`, projectID); got != 2*n {
		t.Errorf("status events after revert = %d, want %d (claim + revert per finding)", got, 2*n)
	}
	if got := countSQL(t, pool, `
		SELECT count(*) FROM finding_events WHERE project_id = $1 AND kind = 'status' AND actor != $2`, projectID, actor); got != 0 {
		t.Errorf("%d status events have the wrong actor, want 0 (all %q)", got, actor)
	}
}
