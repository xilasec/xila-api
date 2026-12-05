package assetkey

import (
	"slices"
	"strings"
	"testing"

	"github.com/xilasec/xila-api/internal/domain"
)

const (
	hexA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hexB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestImageRepository(t *testing.T) {
	for _, tc := range []struct {
		ref, repo, digest string
		ok                bool
	}{
		{"python:3.11-slim", "docker.io/library/python", "", true},
		{"python", "docker.io/library/python", "", true},
		{"docker.io/library/python:3.11", "docker.io/library/python", "", true},
		{"index.docker.io/library/python@sha256:" + hexA, "docker.io/library/python", "sha256:" + hexA, true},
		{"bitnami/nginx:1.27", "docker.io/bitnami/nginx", "", true},
		{"registry.example/team/api:1.4", "registry.example/team/api", "", true},
		{"Registry.Example/Team/API:1.4", "registry.example/team/api", "", true},
		{"registry.example:5000/team/api", "registry.example:5000/team/api", "", true},
		{"registry.example:5000/team/api:1.4@sha256:" + hexB, "registry.example:5000/team/api", "sha256:" + hexB, true},
		{"localhost/api:dev", "localhost/api", "", true},
		{"us-docker.pkg.dev/acme-prod/apps/api:v2", "us-docker.pkg.dev/acme-prod/apps/api", "", true},
		{"registry:registry.example/team/api:1.4", "registry.example/team/api", "", true},
		{"", "", "", false},
		{"not an image", "", "", false},
		{"registry.example//api", "", "", false},
	} {
		repo, digest, ok := ImageRepository(tc.ref)
		if repo != tc.repo || digest != tc.digest || ok != tc.ok {
			t.Errorf("ImageRepository(%q) = %q, %q, %v; want %q, %q, %v", tc.ref, repo, digest, ok, tc.repo, tc.digest, tc.ok)
		}
	}
}

// The repository key is the same however the image is named, so a CI scan
// of a tag and a registry's report of a digest meet.
func TestImageKeys(t *testing.T) {
	id := Image("registry.example/team/api:1.4", "api@sha256:"+hexA, "sha256:"+hexB, "garbage")
	want := []string{"digest:sha256:" + hexA, "digest:sha256:" + hexB, "image:registry.example/team/api"}
	if id.Type != domain.AssetContainerImage || id.Identifier != "registry.example/team/api" || !slices.Equal(id.Keys, want) {
		t.Errorf("Image = %+v, want keys %v", id, want)
	}
	if Image("").Valid() {
		t.Error("an empty reference names nothing")
	}
}

func TestGCPResource(t *testing.T) {
	img := GCPResource("//artifactregistry.googleapis.com/projects/acme-prod/locations/us-east1/repositories/apps/dockerImages/team%2Fapi@sha256:" + hexA)
	if img.Type != domain.AssetContainerImage || img.Identifier != "us-east1-docker.pkg.dev/acme-prod/apps/team/api" ||
		img.Digest != "sha256:"+hexA ||
		!slices.Equal(img.Keys, []string{"digest:sha256:" + hexA, "image:us-east1-docker.pkg.dev/acme-prod/apps/team/api"}) {
		t.Errorf("artifact registry image = %+v", img)
	}
	// It is the same repository a CI scan of the pulled image names.
	if ci := Image("us-east1-docker.pkg.dev/acme-prod/apps/team/api:v2"); ci.Identifier != img.Identifier {
		t.Errorf("CI image %q != registry image %q", ci.Identifier, img.Identifier)
	}

	vm := GCPResource("//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/app-1")
	if vm.Type != domain.AssetCloudResource || vm.Identifier != "//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/app-1" ||
		!slices.Contains(vm.Keys, "gce:acme-prod/us-central1-a/app-1") {
		t.Errorf("instance = %+v", vm)
	}
	bucket := GCPResource("//storage.googleapis.com/acme-logs")
	if bucket.Type != domain.AssetCloudResource || !slices.Equal(bucket.Keys, []string{"resource://storage.googleapis.com/acme-logs"}) {
		t.Errorf("bucket = %+v", bucket)
	}
	if GCPResource(" ").Valid() {
		t.Error("an empty name names nothing")
	}
}

// A Compute Engine internal hostname is the same machine as its instance.
func TestHostKeysGCE(t *testing.T) {
	h := Host("App-1.us-central1-a.c.acme-prod.internal.")
	if h.Identifier != "app-1.us-central1-a.c.acme-prod.internal" || !slices.Contains(h.Keys, "gce:acme-prod/us-central1-a/app-1") {
		t.Errorf("GCE host = %+v", h)
	}
	vm := GCPResource("//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/app-1")
	shared := false
	for _, k := range h.Keys {
		shared = shared || slices.Contains(vm.Keys, k)
	}
	if !shared {
		t.Errorf("host %v and instance %v share no key", h.Keys, vm.Keys)
	}
	if plain := Host("db01.corp.example"); len(plain.Keys) != 1 || !strings.HasPrefix(plain.Keys[0], PrefixHost) {
		t.Errorf("plain host = %+v", plain)
	}
}

func TestForAndMerge(t *testing.T) {
	if id := For(domain.AssetContainerImage, "registry.example/team/api:1.4"); id.Identifier != "registry.example/team/api" {
		t.Errorf("image asset = %+v", id)
	}
	if id := For(domain.AssetRepository, "github.com/acme/api"); !slices.Equal(id.Keys, []string{"repository:github.com/acme/api"}) {
		t.Errorf("repository asset = %+v", id)
	}
	if id := For(domain.AssetCloudResource, "arn:aws:s3:::acme-logs"); !slices.Equal(id.Keys, []string{"resource:arn:aws:s3:::acme-logs"}) {
		t.Errorf("non-GCP cloud resource = %+v", id)
	}
	merged := Merge([]Identity{
		Image("registry.example/team/api@sha256:" + hexA),
		Image("registry.example/team/api@sha256:" + hexB),
		{},
		Host("db01"),
	})
	if len(merged) != 2 || !slices.Equal(merged[0].Keys, []string{"digest:sha256:" + hexA, "image:registry.example/team/api", "digest:sha256:" + hexB}) {
		t.Errorf("Merge = %+v", merged)
	}
}
