package server

import (
	"net/http"
	"testing"

	"github.com/xilasec/xila-api/internal/pgtest"
)

// Cloud routing is an instance admin's: it files an export's findings in
// other projects, so even the router project's owner can't see or change it.
// Routes stay inside the router's organization.
func TestCloudRoutingAPI(t *testing.T) {
	app := newTestAppOn(t, pgtest.Pool(t))
	admin := rbacUser(t, app, "admin@xila.io")
	owner := rbacUser(t, app, "owner@xila.io")
	_, o := req(t, app, http.MethodPost, "/api/v1/orgs", admin, `{"slug":"acme","name":"Acme"}`)
	_, tm := req(t, app, http.MethodPost, "/api/v1/orgs/"+o["id"].(string)+"/teams", admin, `{"slug":"core","name":"Core"}`)
	project := func(slug string) string {
		_, p := req(t, app, http.MethodPost, "/api/v1/teams/"+tm["id"].(string)+"/projects", admin, `{"slug":"`+slug+`","name":"`+slug+`"}`)
		return p["id"].(string)
	}
	router, data := project("cloud"), project("data")
	_, o2 := req(t, app, http.MethodPost, "/api/v1/orgs", admin, `{"slug":"other","name":"Other"}`)
	_, tm2 := req(t, app, http.MethodPost, "/api/v1/orgs/"+o2["id"].(string)+"/teams", admin, `{"slug":"t2","name":"T2"}`)
	_, p2 := req(t, app, http.MethodPost, "/api/v1/teams/"+tm2["id"].(string)+"/projects", admin, `{"slug":"x","name":"x"}`)
	if resp, b := req(t, app, http.MethodPost, "/api/v1/projects/"+router+"/members", admin, `{"email":"owner@xila.io","role":"owner"}`); resp.StatusCode >= 300 {
		t.Fatalf("grant owner = %d %v", resp.StatusCode, b)
	}

	base := "/api/v1/projects/" + router + "/cloud-routing"
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, base, ""},
		{http.MethodPut, base, `{"enabled":true}`},
		{http.MethodPost, base + "/routes", `{"kind":"gcp_project","value":"acme-data","project_id":"` + data + `"}`},
	} {
		if resp, _ := req(t, app, c.method, c.path, owner, c.body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("project owner %s %s = %d, want 403", c.method, c.path, resp.StatusCode)
		}
	}

	if resp, b := req(t, app, http.MethodGet, base, admin, ""); resp.StatusCode != http.StatusOK || b["enabled"] != false || len(b["routes"].([]any)) != 0 {
		t.Errorf("get = %d %v, want off with no routes", resp.StatusCode, b)
	}
	if resp, b := req(t, app, http.MethodPut, base, admin, `{}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("put without enabled = %d %v, want 400", resp.StatusCode, b)
	}
	if resp, b := req(t, app, http.MethodPut, base, admin, `{"enabled":true}`); resp.StatusCode != http.StatusOK || b["enabled"] != true {
		t.Errorf("enable = %d %v", resp.StatusCode, b)
	}
	resp, rt := req(t, app, http.MethodPost, base+"/routes", admin, `{"kind":"gcp_project","value":" acme-data ","project_id":"`+data+`"}`)
	if resp.StatusCode != http.StatusCreated || rt["value"] != "acme-data" || rt["router_project_id"] != router {
		t.Fatalf("create route = %d %v", resp.StatusCode, rt)
	}
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"duplicate":       {`{"kind":"gcp_project","value":"acme-data","project_id":"` + data + `"}`, http.StatusConflict},
		"other org":       {`{"kind":"gcp_project","value":"acme-x","project_id":"` + p2["id"].(string) + `"}`, http.StatusBadRequest},
		"itself":          {`{"kind":"gcp_folder","value":"Prod","project_id":"` + router + `"}`, http.StatusBadRequest},
		"unknown kind":    {`{"kind":"aws_account","value":"1","project_id":"` + data + `"}`, http.StatusBadRequest},
		"missing project": {`{"kind":"gcp_folder","value":"Prod","project_id":"00000000-0000-0000-0000-000000000000"}`, http.StatusNotFound},
	} {
		if resp, b := req(t, app, http.MethodPost, base+"/routes", admin, c.body); resp.StatusCode != c.want {
			t.Errorf("%s = %d %v, want %d", name, resp.StatusCode, b, c.want)
		}
	}
	if resp, b := req(t, app, http.MethodGet, base, admin, ""); resp.StatusCode != http.StatusOK || len(b["routes"].([]any)) != 1 {
		t.Errorf("routes after create = %v", b)
	}
	if resp, _ := req(t, app, http.MethodDelete, base+"/routes/"+rt["id"].(string), admin, ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete = %d, want 204", resp.StatusCode)
	}
	if resp, _ := req(t, app, http.MethodDelete, base+"/routes/"+rt["id"].(string), admin, ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("second delete = %d, want 404", resp.StatusCode)
	}
}
