package server

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/xilasec/xila-api/internal/pgtest"
)

// imageReport is a Trivy image scan of one OS package.
func imageReport(image, pkg, version string) string {
	return `{"ArtifactName":"` + image + `","ArtifactType":"container_image","Results":[
  {"Target":"` + image + ` (alpine 3.18.0)","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[
    {"VulnerabilityID":"CVE-2023-0001","PkgName":"` + pkg + `","InstalledVersion":"` + version + `","FixedVersion":"9.9","Severity":"HIGH"}]}]}`
}

// Two images in one project, each scan naming its image by identifier: the
// asset is created on first use and reused, scanning one image never closes
// the other's findings, and a rebuild that dropped the package closes its own.
func TestScanNamesItsAsset(t *testing.T) {
	app := newTestAppOn(t, pgtest.Pool(t))
	admin := rbacUser(t, app, "admin@xila.io")
	_, o := req(t, app, http.MethodPost, "/api/v1/orgs", admin, `{"slug":"acme","name":"Acme"}`)
	_, tm := req(t, app, http.MethodPost, "/api/v1/orgs/"+o["id"].(string)+"/teams", admin, `{"slug":"core","name":"Core"}`)
	_, p := req(t, app, http.MethodPost, "/api/v1/teams/"+tm["id"].(string)+"/projects", admin, `{"slug":"shop","name":"shop"}`)
	pid := p["id"].(string)

	upload := func(asset, report string) {
		t.Helper()
		path := "/api/v1/projects/" + pid + "/scans?scanner=trivy&asset=" + url.QueryEscape(asset)
		if resp, body := req(t, app, http.MethodPost, path, admin, report); resp.StatusCode != http.StatusCreated {
			t.Fatalf("upload %s = %d %v", asset, resp.StatusCode, body)
		}
	}
	// status of the CVE finding on each asset, by asset name.
	statuses := func() map[string]string {
		t.Helper()
		_, as := req(t, app, http.MethodGet, "/api/v1/projects/"+pid+"/assets", admin, "")
		names := map[string]string{}
		for _, a := range as["assets"].([]any) {
			m := a.(map[string]any)
			if m["type"] != "container_image" {
				t.Errorf("asset %v, want type container_image", m)
			}
			names[m["id"].(string)] = m["name"].(string)
		}
		_, fl := req(t, app, http.MethodGet, "/api/v1/projects/"+pid+"/findings?limit=100", admin, "")
		out := map[string]string{}
		for _, f := range fl["findings"].([]any) {
			m := f.(map[string]any)
			id, _ := m["asset_id"].(string)
			out[names[id]] = m["status"].(string)
		}
		return out
	}

	upload("registry.example.com/shop/api", imageReport("registry.example.com/shop/api:1.0", "openssl", "3.0.1"))
	upload("registry.example.com/shop/web", imageReport("registry.example.com/shop/web:1.0", "openssl", "3.0.1"))
	got := statuses()
	if len(got) != 2 || got["registry.example.com/shop/api"] != "open" || got["registry.example.com/shop/web"] != "open" {
		t.Fatalf("after scanning both images = %v, want one open finding on each", got)
	}

	// web 1.1 no longer has the package: web's finding closes, api's stays.
	upload("registry.example.com/shop/web", `{"ArtifactName":"registry.example.com/shop/web:1.1","ArtifactType":"container_image","Results":[]}`)
	got = statuses()
	if got["registry.example.com/shop/api"] != "open" || got["registry.example.com/shop/web"] != "remediated" {
		t.Errorf("after web 1.1 = %v, want api open and web remediated", got)
	}
	_, as := req(t, app, http.MethodGet, "/api/v1/projects/"+pid+"/assets", admin, "")
	if n := len(as["assets"].([]any)); n != 2 {
		t.Errorf("assets = %d, want 2 (a rescan reuses its asset)", n)
	}

	for name, path := range map[string]string{
		"unknown type":    "&asset=x&asset_type=spaceship",
		"with asset_id":   "&asset=x&asset_id=00000000-0000-0000-0000-000000000000",
		"with split mode": "&asset=x&split_assets=true",
	} {
		if resp, _ := req(t, app, http.MethodPost, "/api/v1/projects/"+pid+"/scans?scanner=trivy"+path, admin, imageReport("x", "a", "1")); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, resp.StatusCode)
		}
	}
}
