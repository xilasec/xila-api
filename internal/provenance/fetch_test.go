package provenance

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xilasec/xila-api/internal/gcpauth"
)

const (
	testIndex = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	testAtt   = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	testBlob  = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// fakeRegistry serves one image whose index carries a BuildKit attestation,
// behind an anonymous bearer challenge, the way ghcr.io and Docker Hub do.
func fakeRegistry(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if r.URL.Query().Get("scope") != "repository:acme/api:pull" {
				http.Error(w, "bad scope", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "pull-token"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer pull-token" {
			w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token",service="test",scope="repository:acme/api:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/acme/api/manifests/" + testIndex:
			_ = json.NewEncoder(w).Encode(map[string]any{"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []any{
				map[string]any{"digest": "sha256:aaaa", "platform": map[string]string{"architecture": "amd64"}},
				map[string]any{"digest": testAtt, "annotations": map[string]string{"vnd.docker.reference.type": "attestation-manifest"}},
			}})
		case "/v2/acme/api/manifests/" + testAtt:
			_ = json.NewEncoder(w).Encode(map[string]any{"layers": []any{
				map[string]any{"digest": "sha256:spdx", "annotations": map[string]string{"in-toto.io/predicate-type": "https://spdx.dev/Document"}},
				map[string]any{"digest": testBlob, "mediaType": "application/vnd.in-toto+json",
					"annotations": map[string]string{"in-toto.io/predicate-type": "https://slsa.dev/provenance/v1"}},
			}})
		case "/v2/acme/api/blobs/" + testBlob:
			_, _ = w.Write([]byte(`{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"runDetails":{"metadata":{"buildkit_metadata":{"vcs":{"source":"https://github.com/acme/api"}}}}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The registry's anonymous token opens the index, its attestation manifest
// and the SLSA layer (not the SBOM one), which names the repository. A
// missing image has none.
func TestOCISourceRepo(t *testing.T) {
	srv := fakeRegistry(t)
	o := &OCI{hc: srv.Client(), scheme: "http"}
	host := strings.TrimPrefix(srv.URL, "http://")
	repo, err := o.SourceRepo(context.Background(), host+"/acme/api:1.4", testIndex)
	if err != nil || repo != "https://github.com/acme/api" {
		t.Errorf("SourceRepo = %q, %v; want the attested repository", repo, err)
	}
	if repo, err := o.SourceRepo(context.Background(), host+"/acme/api", "sha256:missing"); err != nil || repo != "" {
		t.Errorf("missing image = %q, %v; want none", repo, err)
	}
}

// A registry that wants credentials answers nothing the server can use.
func TestOCINeedsCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Www-Authenticate", `Basic realm="registry"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	o := &OCI{hc: srv.Client(), scheme: "http"}
	_, err := o.SourceRepo(context.Background(), strings.TrimPrefix(srv.URL, "http://")+"/acme/api", testIndex)
	if !errors.Is(err, errNeedsCredentials) {
		t.Errorf("err = %v, want errNeedsCredentials", err)
	}
}

// Container Analysis is asked, in the image's own project, for the build's
// BUILD occurrences; their provenance names the repository. Only Artifact
// Registry and Container Registry images are its to answer.
func TestContainerAnalysisSourceRepo(t *testing.T) {
	var filter string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"access_token":"ca-token","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer ca-token" || r.URL.Path != "/v1/projects/acme-prod/occurrences" {
			http.Error(w, "unexpected "+r.URL.String(), http.StatusBadRequest)
			return
		}
		filter = r.URL.Query().Get("filter")
		_, _ = w.Write([]byte(`{"occurrences":[{"build":{"inTotoSlsaProvenanceV1":{"predicate":{"buildDefinition":{"externalParameters":{"sourceToBuild":{"repository":"https://github.com/acme/api"}}}}}}}]}`))
	}))
	t.Cleanup(srv.Close)
	g := NewContainerAnalysis(srv.URL, srv.Client())
	g.creds = gcpauth.Credentials{KeyJSON: testServiceAccountKey(t, srv.URL+"/token"), HC: srv.Client()}

	const ref = "us-east1-docker.pkg.dev/acme-prod/apps/api"
	if !g.Handles(ref) || !g.Handles("gcr.io/acme-prod/api") || g.Handles("ghcr.io/acme/api") {
		t.Error("Handles: want Artifact Registry and gcr.io, not ghcr.io")
	}
	repo, err := g.SourceRepo(context.Background(), ref+":1.4", testIndex)
	if err != nil || repo != "https://github.com/acme/api" {
		t.Errorf("SourceRepo = %q, %v", repo, err)
	}
	if want := `kind="BUILD" AND resourceUrl="https://` + ref + `@` + testIndex + `"`; filter != want {
		t.Errorf("filter = %q, want %q", filter, want)
	}
}

// testServiceAccountKey is a throwaway key whose token exchange goes to
// tokenURI.
func testServiceAccountKey(t *testing.T, tokenURI string) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "acme-prod", "private_key_id": "test",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "xila@acme-prod.iam.gserviceaccount.com", "token_uri": tokenURI,
	})
	return string(b)
}

// stubFetcher answers every image the same way.
type stubFetcher struct {
	repo string
	err  error
}

func (stubFetcher) Name() string        { return "stub" }
func (stubFetcher) Handles(string) bool { return true }
func (f stubFetcher) SourceRepo(context.Context, string, string) (string, error) {
	return f.repo, f.err
}

// A registry that wants credentials, then a source that answers "no
// repository", is an answer, not a failure; a failure alone is recorded.
func TestLookupFailureOnlyWithoutAnswer(t *testing.T) {
	c := Candidate{Ref: "registry.example.com/acme/api", Digest: testIndex}
	failing := stubFetcher{err: errNeedsCredentials}
	s := NewService(nil, nil, 0, 0, failing, stubFetcher{})
	if repo, _, failure := s.lookup(context.Background(), c); repo != "" || failure != "" {
		t.Errorf("failing then answered = %q, %q; want no repository, no failure", repo, failure)
	}
	s = NewService(nil, nil, 0, 0, failing)
	if _, _, failure := s.lookup(context.Background(), c); failure != "stub: the registry needs credentials" {
		t.Errorf("failing alone: failure = %q", failure)
	}
}
