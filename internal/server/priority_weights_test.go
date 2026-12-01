package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/xilasec/xila-api/internal/pgtest"
)

// Per-project priority weights: an owner sets them, the project's findings
// are re-ranked at once and new ones are scored with them; an editor can't,
// an override that breaks an invariant is refused, and a reset goes back to
// the defaults. Another project is untouched.
func TestProjectPriorityWeights(t *testing.T) {
	pool := pgtest.Pool(t)
	app := newTestAppOn(t, pool)
	lead := rbacUser(t, app, "lead@xila.io")
	editor := rbacUser(t, app, "editor@xila.io")
	_, o := req(t, app, http.MethodPost, "/api/v1/orgs", lead, `{"slug":"acme","name":"Acme"}`)
	_, tm := req(t, app, http.MethodPost, "/api/v1/orgs/"+o["id"].(string)+"/teams", lead, `{"slug":"core","name":"Core"}`)
	project := func(slug string) string {
		_, p := req(t, app, http.MethodPost, "/api/v1/teams/"+tm["id"].(string)+"/projects", lead, `{"slug":"`+slug+`","name":"`+slug+`"}`)
		pid := p["id"].(string)
		if resp, _ := req(t, app, http.MethodPost, "/api/v1/projects/"+pid+"/scans?scanner=trivy", lead, smokeTrivyReport); resp.StatusCode != http.StatusCreated {
			t.Fatalf("scan = %d", resp.StatusCode)
		}
		return pid
	}
	web, other := project("web"), project("other")
	req(t, app, http.MethodPost, "/api/v1/projects/"+web+"/members", lead, `{"email":"editor@xila.io","role":"editor"}`)

	// Priority of each finding by severity.
	prios := func(pid string) map[string]float64 {
		t.Helper()
		_, list := req(t, app, http.MethodGet, "/api/v1/projects/"+pid+"/findings", lead, "")
		out := map[string]float64{}
		for _, f := range list["findings"].([]any) {
			m := f.(map[string]any)
			out[m["severity"].(string)] = m["priority"].(float64)
		}
		return out
	}
	before := prios(web)
	if before["critical"] != 15 {
		t.Fatalf("default critical priority = %v, want 15", before)
	}

	path := "/api/v1/projects/" + web + "/priority-weights"
	if resp, _ := req(t, app, http.MethodPut, path, editor, `{"critical": 30}`); resp.StatusCode != http.StatusForbidden {
		t.Errorf("editor setting weights = %d, want 403", resp.StatusCode)
	}
	resp, body := req(t, app, http.MethodPut, path, lead, `{"dev": 1.5}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body["error"].(string), "dev") {
		t.Errorf("a discount above 1 = %d %v, want 400 naming dev", resp.StatusCode, body)
	}
	if resp, _ := req(t, app, http.MethodPut, path, lead, `{"criticl": 30}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a misspelled factor = %d, want 400", resp.StatusCode)
	}
	resp, body = req(t, app, http.MethodPut, path, lead, `{"critical": 30, "high": 10}`)
	if resp.StatusCode != http.StatusOK || body["custom"] != true || body["reprioritized"] == float64(0) {
		t.Fatalf("set weights = %d %v", resp.StatusCode, body)
	}
	after := prios(web)
	if after["critical"] != 30 {
		t.Errorf("critical after critical: 30 = %v, want 30", after["critical"])
	}
	if p, ok := after["high"]; ok && p != 10 {
		t.Errorf("high after high: 10 = %v, want 10", p)
	}
	if prios(other)["critical"] != 15 {
		t.Errorf("another project changed: %v", prios(other))
	}

	// New findings start with the project's weights: a project that set them
	// before its first scan.
	_, fresh := req(t, app, http.MethodPost, "/api/v1/teams/"+tm["id"].(string)+"/projects", lead, `{"slug":"fresh","name":"fresh"}`)
	freshID := fresh["id"].(string)
	if resp, _ := req(t, app, http.MethodPut, "/api/v1/projects/"+freshID+"/priority-weights", lead, `{"critical": 40}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("set weights on an empty project = %d", resp.StatusCode)
	}
	req(t, app, http.MethodPost, "/api/v1/projects/"+freshID+"/scans?scanner=trivy", lead, smokeTrivyReport)
	if p := prios(freshID)["critical"]; p != 40 {
		t.Errorf("a new critical in a project with critical: 40 = %v, want 40", p)
	}

	resp, body = req(t, app, http.MethodDelete, path, lead, "")
	if resp.StatusCode != http.StatusOK || body["custom"] != false || prios(web)["critical"] != 15 {
		t.Errorf("reset = %d %v, priorities %v", resp.StatusCode, body, prios(web))
	}
}

// Instance priority weights: an admin overrides the shipped defaults for
// every project; a project's own override refines them field by field (and
// keeps only the fields it sets, so a later instance change still reaches
// the rest). "Exploited first" is one of those fields. A change that would
// make some project's override invalid is refused, naming the project.
func TestInstancePriorityWeights(t *testing.T) {
	pool := pgtest.Pool(t)
	app := newTestAppOn(t, pool)
	admin := rbacUser(t, app, "admin@xila.io") // the first user: instance owner
	member := rbacUser(t, app, "member@xila.io")
	_, o := req(t, app, http.MethodPost, "/api/v1/orgs", admin, `{"slug":"acme","name":"Acme"}`)
	_, tm := req(t, app, http.MethodPost, "/api/v1/orgs/"+o["id"].(string)+"/teams", admin, `{"slug":"core","name":"Core"}`)
	project := func(slug string) string {
		_, p := req(t, app, http.MethodPost, "/api/v1/teams/"+tm["id"].(string)+"/projects", admin, `{"slug":"`+slug+`","name":"`+slug+`"}`)
		pid := p["id"].(string)
		if resp, _ := req(t, app, http.MethodPost, "/api/v1/projects/"+pid+"/scans?scanner=trivy", admin, smokeTrivyReport); resp.StatusCode != http.StatusCreated {
			t.Fatalf("scan = %d", resp.StatusCode)
		}
		return pid
	}
	web, api := project("web"), project("api")
	prio := func(pid, sev string) float64 {
		t.Helper()
		_, list := req(t, app, http.MethodGet, "/api/v1/projects/"+pid+"/findings", admin, "")
		for _, f := range list["findings"].([]any) {
			if m := f.(map[string]any); m["severity"] == sev {
				return m["priority"].(float64)
			}
		}
		t.Fatalf("no %s finding in %s", sev, pid)
		return 0
	}

	if resp, _ := req(t, app, http.MethodGet, "/api/v1/priority-weights", member, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("non-admin reading instance weights = %d, want 403", resp.StatusCode)
	}
	if resp, _ := req(t, app, http.MethodPut, "/api/v1/priority-weights", admin, `{"high": 30}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("high above critical = %d, want 400", resp.StatusCode)
	}

	// The instance raises critical for everyone; web refines high on top.
	resp, body := req(t, app, http.MethodPut, "/api/v1/priority-weights", admin, `{"critical": 20}`)
	if resp.StatusCode != http.StatusOK || body["custom"] != true {
		t.Fatalf("set instance weights = %d %v", resp.StatusCode, body)
	}
	if prio(web, "critical") != 20 || prio(api, "critical") != 20 {
		t.Errorf("critical after instance critical: 20 = %v / %v, want 20", prio(web, "critical"), prio(api, "critical"))
	}
	resp, body = req(t, app, http.MethodPut, "/api/v1/projects/"+web+"/priority-weights", admin, `{"high": 9}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("project override = %d %v", resp.StatusCode, body)
	}
	if ov, _ := body["override"].(map[string]any); len(ov) != 1 || ov["high"] != float64(9) {
		t.Errorf("stored override = %v, want just high: 9", body["override"])
	}
	if d, _ := body["defaults"].(map[string]any); d["critical"] != float64(20) {
		t.Errorf("inherited defaults = %v, want the instance's critical 20", body["defaults"])
	}
	if prio(web, "critical") != 20 || prio(web, "high") != 9 {
		t.Errorf("web: critical %v high %v, want 20 (instance) and 9 (own)", prio(web, "critical"), prio(web, "high"))
	}

	// The instance can't move critical below web's high.
	resp, body = req(t, app, http.MethodPut, "/api/v1/priority-weights", admin, `{"critical": 8.5}`)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body["error"].(string), "web") {
		t.Errorf("instance change breaking web's override = %d %v, want 400 naming web", resp.StatusCode, body)
	}

	// Exploited first: after enrichment flags CVE-2020-1 as KEV, the KEV
	// critical is lifted by critical × (1 + epss slope) × internet = 20×3×1.25.
	req(t, app, http.MethodPost, "/api/v1/enrich", admin, "")
	kevCritical := prio(api, "critical") // 20 × KEV 3
	if kevCritical != 60 {
		t.Fatalf("KEV critical = %v, want 60", kevCritical)
	}
	resp, body = req(t, app, http.MethodPut, "/api/v1/priority-weights", admin, `{"critical": 20, "exploited_first": true}`)
	if resp.StatusCode != http.StatusOK || body["weights"].(map[string]any)["exploited_first"] != true {
		t.Fatalf("exploited first = %d %v", resp.StatusCode, body)
	}
	if got := prio(api, "critical"); got != 60+75 {
		t.Errorf("KEV critical with exploited first = %v, want 135", got)
	}
	if got := prio(api, "high"); got != 7 {
		t.Errorf("the non-exploited high = %v, want 7 (unchanged)", got)
	}
	// A project can opt out of the instance's choice.
	req(t, app, http.MethodPut, "/api/v1/projects/"+api+"/priority-weights", admin, `{"exploited_first": false}`)
	if got := prio(api, "critical"); got != 60 {
		t.Errorf("KEV critical in a project that opted out = %v, want 60", got)
	}

	resp, body = req(t, app, http.MethodDelete, "/api/v1/priority-weights", admin, "")
	if resp.StatusCode != http.StatusOK || body["custom"] != false || prio(web, "critical") != 45 {
		t.Errorf("instance reset = %d %v, web critical %v; want the shipped 15 × KEV 3", resp.StatusCode, body, prio(web, "critical"))
	}
}
