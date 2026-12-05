package finding

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/xilasec/xila-api/internal/domain"
)

// batchChunk bounds one UPDATE ... WHERE id = ANY($1) in SetStatusBatch /
// SetSeverityBatch, so a pass over tens of thousands of findings (e.g. a
// vulnerability policy's backlog sweep) stays a handful of statements
// instead of one call per finding, without an unbounded parameter array.
const batchChunk = 2000

// RunTx runs fn inside one transaction against the shared database,
// committing on success and rolling back on error or panic. It exists so a
// caller that must write finding status/severity together with another
// package's own tracking rows — in one transaction, so a tracking-row
// failure can't leave a finding changed but untracked — can get a
// transaction to pass to both: fn's tx works with SetStatusBatch /
// SetSeverityBatch below and with any other repository's own tx-taking
// writes, since every repository in this codebase wraps the same pool.
func (r *Repository) RunTx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit
	if err := fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// StatusWrite is one status change SetStatusBatch applies to every finding in
// IDs, attributed like SetStatus's Triage. Never risk_accepted
// (ErrRiskAcceptanceRequired, like SetStatus); ExpiresAt isn't supported —
// callers that need it use SetStatus.
type StatusWrite struct {
	IDs              []string
	Status           domain.FindingStatus
	Actor            string
	Reason           string
	VexJustification domain.VexJustification
}

// SetStatusBatch writes every w in writes, in order, inside tx (see RunTx) —
// so a later write sees an earlier one's effect, which a caller needs when
// the same finding is reverted then reclaimed in one pass (a vulnerability
// policy backlog sweep). It mirrors setStatusTx's columns, exception audit
// row and risk-acceptance exit as set-based statements: a handful of
// statements for the whole set instead of one SetStatus call per finding.
// Only findings whose status actually differs are written (and, for an
// exception status, audited), so repeated calls are idempotent.
func (r *Repository) SetStatusBatch(ctx context.Context, tx pgx.Tx, writes []StatusWrite) error {
	for _, w := range writes {
		if w.Status == domain.FindingRiskAccepted {
			return ErrRiskAcceptanceRequired
		}
	}
	for _, w := range writes {
		if len(w.IDs) == 0 {
			continue
		}
		if err := withActor(ctx, tx, w.Actor, w.Reason); err != nil {
			return err
		}
		reason, by := "", ""
		justification := domain.VexJustification("")
		if isExceptionStatus(w.Status) {
			reason, by, justification = w.Reason, w.Actor, w.VexJustification
		}
		for start := 0; start < len(w.IDs); start += batchChunk {
			ids := w.IDs[start:min(start+batchChunk, len(w.IDs))]
			if err := leaveAcceptances(ctx, tx, ids, w.Actor, "status set to "+string(w.Status)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				WITH updated AS (
					UPDATE findings
					SET status               = $2,
					    resolved_at          = CASE
					        WHEN $2 IN ('false_positive', 'remediated', 'wont_fix')
					        THEN now() ELSE NULL END,
					    exception_reason     = $3,
					    exception_by         = $4,
					    exception_expires_at = NULL,
					    vex_justification    = $5,
					    vex_response         = '{}',
					    updated_at           = now()
					WHERE id = ANY($1) AND status IS DISTINCT FROM $2
					RETURNING id, project_id
				)
				INSERT INTO finding_exceptions (finding_id, project_id, status, reason, actor, expires_at)
				SELECT id, project_id, $2, $3, $4, NULL FROM updated WHERE $6`,
				ids, w.Status, reason, by, justification, isExceptionStatus(w.Status)); err != nil {
				return fmt.Errorf("batch status: %w", err)
			}
		}
	}
	return nil
}

// SeverityWrite is one severity override SetSeverityBatch applies to every
// finding in IDs.
type SeverityWrite struct {
	IDs      []string
	Severity domain.Severity
}

// SetSeverityBatch is SetSeverity's write batched and run inside tx (see
// RunTx): a severity a person set (severity_manual) is left alone, the same
// guard SetSeverity has. It returns the ids that actually changed, so the
// caller can recompute their priority (Reprioritize) once after the
// transaction commits — Reprioritize was never part of SetSeverity's own
// transaction either; only the severity write itself needs to share a
// transaction with a caller's other tracking writes.
func (r *Repository) SetSeverityBatch(ctx context.Context, tx pgx.Tx, writes []SeverityWrite) ([]string, error) {
	var changed []string
	for _, w := range writes {
		for start := 0; start < len(w.IDs); start += batchChunk {
			ids := w.IDs[start:min(start+batchChunk, len(w.IDs))]
			rows, err := tx.Query(ctx, `
				UPDATE findings SET severity = $2, updated_at = now()
				WHERE id = ANY($1) AND NOT severity_manual AND severity IS DISTINCT FROM $2
				RETURNING id`, ids, w.Severity)
			if err != nil {
				return nil, fmt.Errorf("batch severity: %w", err)
			}
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return nil, fmt.Errorf("scan batch severity: %w", err)
			}
			changed = append(changed, got...)
		}
	}
	return changed, nil
}
