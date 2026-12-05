package provenance

import "testing"

// Every provenance format names its repository in its own place; a build
// from a local directory or an upload names none.
func TestSourceRepo(t *testing.T) {
	for name, c := range map[string]struct{ statement, want string }{
		"buildkit v1 vcs metadata": {`{"predicateType":"https://slsa.dev/provenance/v1","predicate":{"runDetails":{"metadata":{"buildkit_metadata":{"vcs":{"source":"https://github.com/acme/api","revision":"0123"}}}}}}`,
			"https://github.com/acme/api"},
		"buildkit v1 request arg": {`{"predicate":{"buildDefinition":{"externalParameters":{"request":{"args":{"vcs:source":"https://github.com/acme/api.git"}}}}}}`,
			"https://github.com/acme/api.git"},
		"buildkit git context": {`{"predicate":{"buildDefinition":{"externalParameters":{"configSource":{"uri":"https://github.com/acme/api.git#refs/heads/main"}}}}}`,
			"https://github.com/acme/api.git"},
		"github attestation": {`{"predicate":{"buildDefinition":{"externalParameters":{"workflow":{"repository":"https://github.com/acme/api","ref":"refs/heads/main"}}}}}`,
			"https://github.com/acme/api"},
		"github event, credentials dropped": {`{"predicate":{"buildDefinition":{"internalParameters":{"github_event_payload":{"repository":{"html_url":"https://ci:tok3n@github.com/acme/api"}}}}}}`, // gitleaks:allow -- fake credential: the test drops it
			"https://github.com/acme/api"},
		"cloud build v1": {`{"predicate":{"buildDefinition":{"externalParameters":{"sourceToBuild":{"repository":"git+https://github.com/acme/api","ref":"refs/heads/main"}}}}}`,
			"git+https://github.com/acme/api"},
		"slsa v0.2":        {`{"predicate":{"invocation":{"configSource":{"uri":"https://gitlab.example.com/acme/api.git#main"}}}}`, "https://gitlab.example.com/acme/api.git"},
		"local build":      {`{"predicate":{"buildDefinition":{"externalParameters":{"request":{"args":{"vcs:localdir:context":"."}}}}}}`, ""},
		"package, no repo": {`{"predicate":{"invocation":{"configSource":{"uri":"pkg:docker/alpine@3.20"}}}}`, ""},
		"not json":         {`nope`, ""},
	} {
		if got := SourceRepo([]byte(c.statement)); got != c.want {
			t.Errorf("%s: SourceRepo = %q, want %q", name, got, c.want)
		}
	}
}

// A Cloud Build occurrence: the v1 statement, else the v0.1 materials' git
// source with its ref dropped; an uploaded source names none.
func TestCloudBuildSourceRepo(t *testing.T) {
	for name, c := range map[string]struct{ build, want string }{
		"v1": {`{"inTotoSlsaProvenanceV1":{"predicate":{"buildDefinition":{"externalParameters":{"buildConfigSource":{"repository":"https://github.com/acme/api"}}}}}}`,
			"https://github.com/acme/api"},
		"v0.1 git material": {`{"intotoStatement":{"slsaProvenance":{"materials":[{"uri":"gs://bucket/source.tgz"},{"uri":"git+https://github.com/acme/api@refs/heads/main"}]}}}`,
			"git+https://github.com/acme/api"},
		"uploaded source": {`{"inTotoSlsaProvenanceV1":{"predicate":{"buildDefinition":{"externalParameters":{"buildConfig":{},"substitutions":{}}}}},"intotoStatement":{"slsaProvenance":{"materials":[]}}}`, ""},
	} {
		if got := CloudBuildSourceRepo([]byte(c.build)); got != c.want {
			t.Errorf("%s: CloudBuildSourceRepo = %q, want %q", name, got, c.want)
		}
	}
}
