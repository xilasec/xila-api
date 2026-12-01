package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/xilasec/xila-api/internal/pgtest"
)

// The built-in kernel-headers vulnerability policy (migration 000138), on by
// default: a Debian image's kernel CVEs on linux-libc-dev are not affected,
// its libc CVE stays open, and turning the policy off in Settings reopens
// exactly what it set.
func TestKernelHeadersPolicyIsOnByDefault(t *testing.T) {
	pool := pgtest.Pool(t)
	seed, err := os.ReadFile("../database/migrations/000138_kernel_headers_policy.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(context.Background(), string(seed)); err != nil { // the tables are emptied between tests
		t.Fatalf("seed: %v", err)
	}
	app := newTestAppOn(t, pool)
	admin := rbacUser(t, app, "admin@xila.io")
	_, o := req(t, app, http.MethodPost, "/api/v1/orgs", admin, `{"slug":"acme","name":"Acme"}`)
	_, tm := req(t, app, http.MethodPost, "/api/v1/orgs/"+o["id"].(string)+"/teams", admin, `{"slug":"core","name":"Core"}`)
	_, p := req(t, app, http.MethodPost, "/api/v1/teams/"+tm["id"].(string)+"/projects", admin, `{"slug":"py","name":"py"}`)
	pid := p["id"].(string)

	const report = `{"ArtifactName":"python:3.11-slim","ArtifactType":"container_image","Results":[
  {"Target":"python:3.11-slim (debian 12.1)","Class":"os-pkgs","Type":"debian","Vulnerabilities":[
    {"VulnerabilityID":"CVE-2024-0001","PkgName":"linux-libc-dev","InstalledVersion":"6.1.38-4","Severity":"HIGH",
     "PkgIdentifier":{"PURL":"pkg:deb/debian/linux-libc-dev@6.1.38-4?arch=amd64&distro=debian-12.1"}},
    {"VulnerabilityID":"CVE-2024-0002","PkgName":"libc6","InstalledVersion":"2.36-9","Severity":"HIGH",
     "PkgIdentifier":{"PURL":"pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=debian-12.1"}}]}]}`
	if resp, body := req(t, app, http.MethodPost, "/api/v1/projects/"+pid+"/scans?scanner=trivy", admin, report); resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload = %d %v", resp.StatusCode, body)
	}
	statuses := func() map[string]string {
		t.Helper()
		_, fl := req(t, app, http.MethodGet, "/api/v1/projects/"+pid+"/findings?limit=100", admin, "")
		out := map[string]string{}
		for _, f := range fl["findings"].([]any) {
			m := f.(map[string]any)
			out[m["package_name"].(string)] = m["status"].(string)
		}
		return out
	}
	if got := statuses(); got["linux-libc-dev"] != "false_positive" || got["libc6"] != "open" {
		t.Fatalf("after ingest = %v, want linux-libc-dev false_positive and libc6 open", got)
	}

	// Settings: the policy is listed, and turning it off reopens the finding.
	_, list := req(t, app, http.MethodGet, "/api/v1/vuln-policies", admin, "")
	var policy map[string]any
	for _, x := range list["policies"].([]any) {
		if m := x.(map[string]any); m["name"] == "Kernel headers are not the running kernel" && m["enabled"] == true {
			policy = m
		}
	}
	if policy == nil {
		t.Fatalf("built-in policy not listed as enabled: %v", list)
	}
	policy["enabled"] = false // the Settings toggle sends the policy back with enabled flipped
	body, _ := json.Marshal(policy)
	if resp, body := req(t, app, http.MethodPatch, "/api/v1/vuln-policies/"+policy["id"].(string), admin, string(body)); resp.StatusCode != http.StatusOK {
		t.Fatalf("disable = %d %v", resp.StatusCode, body)
	}
	if resp, body := req(t, app, http.MethodPost, "/api/v1/vuln-policies/evaluate", admin, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate = %d %v", resp.StatusCode, body)
	}
	if got := statuses(); got["linux-libc-dev"] != "open" || got["libc6"] != "open" {
		t.Errorf("after turning it off = %v, want both open", got)
	}
}
