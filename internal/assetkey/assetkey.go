// Package assetkey turns the names tools give a scanned thing into canonical
// identity keys, so a CI image scan, a Security Command Center finding and a
// host scanner that name the same image or machine differently land on one
// asset (and so deduplicate).
//
// An image is keyed by its repository (registry/path, no tag or digest:
// every build of it is one asset) and by each digest a report names. A
// Compute Engine instance is keyed by project/zone/name, whether it is named
// by its resource name or by its internal hostname.
package assetkey

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/xilasec/xila-api/internal/domain"
)

// Key prefixes. A key is one of these followed by the canonical value.
const (
	PrefixImage    = "image:"    // image:<registry>/<repository>
	PrefixDigest   = "digest:"   // digest:sha256:<hex>
	PrefixGCE      = "gce:"      // gce:<project>/<zone>/<instance>
	PrefixHost     = "host:"     // host:<lowercased name>
	PrefixResource = "resource:" // resource:<full cloud resource name>
)

// Identity is what one name says about an asset: the type and identifier a
// new asset gets, and every key it can be found by (most specific first).
type Identity struct {
	Type       domain.AssetType
	Identifier string
	Keys       []string
	// Digest is the image digest the name pinned ("" for none), e.g. the
	// build a Security Command Center finding is about.
	Digest string
}

// Resolved is the asset an identity resolved to.
type Resolved struct {
	ID string
	// CurrentDigests are the image builds that count: the one its latest
	// image scan saw and the ones running in a cluster (internal/deploy).
	CurrentDigests []string
}

// Valid reports whether the identity names anything.
func (i Identity) Valid() bool { return i.Identifier != "" && len(i.Keys) > 0 }

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// NormalizeDigest returns "sha256:<hex>" from a digest or a repo digest
// ("python@sha256:…"), or "" when it holds none.
func NormalizeDigest(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if digestRe.MatchString(s) {
		return s
	}
	return ""
}

// ImageRepository normalizes an image reference to registry/repository
// (Docker Hub's defaults made explicit: python:3.11 is
// docker.io/library/python) and returns the digest it pins, if any. ok is
// false for something that isn't an image reference.
func ImageRepository(ref string) (repo, digest string, ok bool) {
	ref = strings.TrimSpace(ref)
	for _, scheme := range []string{"docker://", "oci://", "registry:", "docker:"} {
		ref = strings.TrimPrefix(ref, scheme)
	}
	if ref == "" || strings.ContainsAny(ref, " \t") {
		return "", "", false
	}
	if at := strings.Index(ref, "@"); at >= 0 {
		digest = NormalizeDigest(ref[at+1:])
		ref = ref[:at]
	}
	// A tag is a colon after the last slash (a colon before it is a port).
	if c := strings.LastIndex(ref, ":"); c > strings.LastIndex(ref, "/") {
		ref = ref[:c]
	}
	parts := strings.Split(ref, "/")
	if slices.Contains(parts, "") {
		return "", "", false
	}
	registry := "docker.io"
	if first := parts[0]; len(parts) > 1 && (strings.ContainsAny(first, ".:") || first == "localhost") {
		registry, parts = strings.ToLower(first), parts[1:]
	}
	switch registry {
	case "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		registry = "docker.io"
	}
	if registry == "docker.io" && len(parts) == 1 {
		parts = []string{"library", parts[0]}
	}
	return registry + "/" + strings.ToLower(strings.Join(parts, "/")), digest, true
}

// Image is the identity of an image reference plus the digests a report
// names for it (repo digests, a manifest digest).
func Image(ref string, digests ...string) Identity {
	repo, pinned, ok := ImageRepository(ref)
	if !ok {
		return Identity{}
	}
	id := Identity{Type: domain.AssetContainerImage, Identifier: repo, Digest: pinned}
	for _, d := range append([]string{pinned}, digests...) {
		if d = NormalizeDigest(d); d != "" && !slices.Contains(id.Keys, PrefixDigest+d) {
			id.Keys = append(id.Keys, PrefixDigest+d)
		}
	}
	id.Keys = append(id.Keys, PrefixImage+repo)
	return id
}

var (
	// An Artifact Registry image build:
	// //artifactregistry.googleapis.com/projects/P/locations/L/repositories/R/dockerImages/IMG@sha256:H.
	artifactImageRe = regexp.MustCompile(`^//artifactregistry\.googleapis\.com/projects/([^/]+)/locations/([^/]+)/repositories/([^/]+)/dockerImages/([^@]+)(@sha256:[0-9a-fA-F]{64})?$`)
	// A Compute Engine instance: //compute.googleapis.com/projects/P/zones/Z/instances/N.
	instanceRe = regexp.MustCompile(`^//compute\.googleapis\.com/projects/([^/]+)/zones/([^/]+)/instances/([^/]+)$`)
	// A Compute Engine internal hostname: N.Z.c.P.internal.
	gceHostRe = regexp.MustCompile(`^([a-z0-9-]+)\.([a-z]+-[a-z]+[0-9]+-[a-z])\.c\.([a-z0-9.:-]+)\.internal$`)
)

// GCPResource is the identity of a full Google Cloud resource name. An
// Artifact Registry image is a container image (its repository, as it is
// pulled: L-docker.pkg.dev/P/R/IMG, plus the digest); a Compute Engine
// instance is keyed by project/zone/name as well as by its resource name; any
// other resource by its name.
func GCPResource(name string) Identity {
	name = strings.TrimSpace(name)
	if name == "" {
		return Identity{}
	}
	if m := artifactImageRe.FindStringSubmatch(name); m != nil {
		img, err := url.PathUnescape(m[4]) // nested paths are escaped (a%2Fb)
		if err != nil {
			img = m[4]
		}
		return Image(m[2] + "-docker.pkg.dev/" + m[1] + "/" + m[3] + "/" + img + m[5])
	}
	id := Identity{Type: domain.AssetCloudResource, Identifier: name, Keys: []string{PrefixResource + name}}
	if m := instanceRe.FindStringSubmatch(name); m != nil {
		id.Keys = append(id.Keys, PrefixGCE+strings.ToLower(m[1]+"/"+m[2]+"/"+m[3]))
	}
	return id
}

// Host is the identity of a machine named by hostname or address. A Compute
// Engine internal hostname is also keyed as that instance.
func Host(name string) Identity {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" {
		return Identity{}
	}
	id := Identity{Type: domain.AssetHost, Identifier: name, Keys: []string{PrefixHost + name}}
	if m := gceHostRe.FindStringSubmatch(name); m != nil {
		id.Keys = append(id.Keys, PrefixGCE+m[3]+"/"+m[2]+"/"+m[1])
	}
	return id
}

// For is the identity of an asset of type t named identifier, as an upload
// or a parser names it: an image reference, a cloud resource name, a host.
// Other types are keyed by type and identifier only.
func For(t domain.AssetType, identifier string) Identity {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return Identity{}
	}
	switch t {
	case domain.AssetContainerImage:
		if id := Image(identifier); id.Valid() {
			return id
		}
	case domain.AssetCloudResource:
		if id := GCPResource(identifier); id.Valid() && id.Type == t {
			return id
		}
		return Identity{Type: t, Identifier: identifier, Keys: []string{PrefixResource + identifier}}
	case domain.AssetHost:
		return Host(identifier)
	}
	return Identity{Type: t, Identifier: identifier, Keys: []string{string(t) + ":" + identifier}}
}

// Merge folds identities naming the same asset (same type and identifier,
// e.g. two digests of one image) into one, keeping every key; the order of
// first appearance is kept.
func Merge(ids []Identity) []Identity {
	type k struct {
		t     domain.AssetType
		ident string
	}
	at := map[k]int{}
	var out []Identity
	for _, id := range ids {
		if !id.Valid() {
			continue
		}
		key := k{id.Type, id.Identifier}
		i, ok := at[key]
		if !ok {
			at[key] = len(out)
			id.Keys = slices.Clone(id.Keys)
			out = append(out, id)
			continue
		}
		for _, kk := range id.Keys {
			if !slices.Contains(out[i].Keys, kk) {
				out[i].Keys = append(out[i].Keys, kk)
			}
		}
	}
	return out
}
