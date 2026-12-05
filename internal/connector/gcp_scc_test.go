package connector

import "testing"

// A person's credentials name the project their API calls bill to in the
// credentials file; GOOGLE_CLOUD_QUOTA_PROJECT overrides it. Without either
// there is none to send.
func TestQuotaProject(t *testing.T) {
	file := []byte(`{"type":"authorized_user","quota_project_id":"acme-billing"}`)
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "")
	if got := quotaProject(file); got != "acme-billing" {
		t.Errorf("from the file = %q, want acme-billing", got)
	}
	if got := quotaProject([]byte(`{"type":"service_account"}`)); got != "" {
		t.Errorf("none named = %q, want empty", got)
	}
	if got := quotaProject(nil); got != "" {
		t.Errorf("no file (metadata server) = %q, want empty", got)
	}
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "acme-ops")
	if got := quotaProject(file); got != "acme-ops" {
		t.Errorf("with the override = %q, want acme-ops", got)
	}
}
