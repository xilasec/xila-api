package cloudroute

import "testing"

// An asset key decides when exactly one project holds the resource's keys;
// two projects holding them decide nothing (the router keeps it rather than
// guess). Then a route for the cloud project, then for a folder above it.
func TestOwner(t *testing.T) {
	holders := map[string][]string{
		"image:registry.example/team/api": {"api"},
		"digest:sha256:a":                 {"api"},
		"image:registry.example/base":     {"api", "web"},
		"gce:acme-data/us-central1-a/vm":  {"data-ops"},
	}
	routes := map[[2]string]string{
		{KindGCPProject, "acme-data"}: "data",
		{KindGCPFolder, "platform"}:   "platform",
	}
	for name, c := range map[string]struct {
		t    Target
		want string
	}{
		"key":                 {Target{Keys: []string{"digest:sha256:a", "image:registry.example/team/api"}}, "api"},
		"key beats route":     {Target{Keys: []string{"gce:acme-data/us-central1-a/vm"}, GCPProject: "acme-data"}, "data-ops"},
		"two holders":         {Target{Keys: []string{"image:registry.example/base"}, GCPProject: "acme-data"}, ""},
		"project route":       {Target{Keys: []string{"resource:x"}, GCPProject: "ACME-DATA"}, "data"},
		"folder route":        {Target{GCPProject: "acme-web", GCPFolders: []string{"Teams", "Platform"}}, "platform"},
		"project over folder": {Target{GCPProject: "acme-data", GCPFolders: []string{"platform"}}, "data"},
		"nothing":             {Target{GCPProject: "acme-misc"}, ""},
		"empty":               {Target{}, ""},
	} {
		if got := owner(c.t, holders, routes); got != c.want {
			t.Errorf("%s: owner = %q, want %q", name, got, c.want)
		}
	}
}
