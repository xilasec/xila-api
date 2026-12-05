// Package provenance reads an image build's provenance (SLSA, as BuildKit,
// GitHub artifact attestations and Cloud Build record it) to learn which
// repository the image was built from, a signal for internal/ownership. It
// never runs anything from the provenance; it only reads repository URLs.
package provenance

import (
	"encoding/json"
	"net/url"
	"strings"
)

// sourcePaths are where a provenance names its source repository, most
// specific first, across the formats seen:
//
//   - BuildKit (docker build, docker/build-push-action) SLSA v1: its VCS
//     metadata, the request's vcs:source arg, the git context it built;
//   - GitHub artifact attestations (actions/attest-build-provenance): the
//     workflow's repository;
//   - Cloud Build SLSA v1: the source it built and the build config's
//     repository;
//   - any SLSA v1 under GitHub Actions: the event's repository;
//   - SLSA v0.2 (BuildKit before v1): its config source and VCS metadata.
var sourcePaths = [][]string{
	{"predicate", "runDetails", "metadata", "buildkit_metadata", "vcs", "source"},
	{"predicate", "buildDefinition", "externalParameters", "request", "args", "vcs:source"},
	{"predicate", "buildDefinition", "externalParameters", "request", "root", "request", "args", "vcs:source"},
	{"predicate", "buildDefinition", "externalParameters", "configSource", "uri"},
	{"predicate", "buildDefinition", "externalParameters", "workflow", "repository"},
	{"predicate", "buildDefinition", "externalParameters", "sourceToBuild", "repository"},
	{"predicate", "buildDefinition", "externalParameters", "buildConfigSource", "repository"},
	{"predicate", "buildDefinition", "internalParameters", "github_event_payload", "repository", "html_url"},
	{"predicate", "metadata", "https://mobyproject.org/buildkit@v1#metadata", "vcs", "source"},
	{"predicate", "invocation", "configSource", "uri"},
}

// SourceRepo is the repository an in-toto provenance statement says the
// image was built from ("" = none: a build from a local directory or an
// upload names none).
func SourceRepo(statement []byte) string {
	var doc any
	if err := json.Unmarshal(statement, &doc); err != nil {
		return ""
	}
	for _, path := range sourcePaths {
		if repo := repoURL(at(doc, path)); repo != "" {
			return repo
		}
	}
	return ""
}

// CloudBuildSourceRepo reads a Container Analysis BUILD occurrence's build
// (its SLSA v1 or v0.1 statement): the v1 predicate as SourceRepo does, else
// the v0.1 materials' git sources.
func CloudBuildSourceRepo(build json.RawMessage) string {
	var b struct {
		V1  json.RawMessage `json:"inTotoSlsaProvenanceV1"`
		V01 struct {
			Provenance struct {
				Materials []struct {
					URI string `json:"uri"`
				} `json:"materials"`
			} `json:"slsaProvenance"`
		} `json:"intotoStatement"`
	}
	if json.Unmarshal(build, &b) != nil {
		return ""
	}
	if len(b.V1) > 0 {
		if repo := SourceRepo(b.V1); repo != "" {
			return repo
		}
	}
	for _, m := range b.V01.Provenance.Materials {
		if strings.HasPrefix(m.URI, "git+") {
			if repo := repoURL(m.URI); repo != "" {
				return repo
			}
		}
	}
	return ""
}

// at walks a decoded JSON document.
func at(doc any, path []string) any {
	for _, k := range path {
		m, ok := doc.(map[string]any)
		if !ok {
			return nil
		}
		doc = m[k]
	}
	return doc
}

// repoURL is a repository URL out of a provenance value: a ref after "#"
// (git context) or after "@" (a git+ material) dropped, credentials dropped.
// Values that aren't a repository (a package URL, a bare name) are none.
func repoURL(v any) string {
	s, _ := v.(string)
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "pkg:") || !strings.Contains(s, "/") {
		return ""
	}
	s, _, _ = strings.Cut(s, "#")
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		u.User = nil
		if strings.HasPrefix(u.Scheme, "git+") {
			u.Path, _, _ = strings.Cut(u.Path, "@") // git+https://host/o/r@<ref>
		}
		u.RawQuery = ""
		return u.String()
	}
	return s
}
