package provenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/xilasec/xila-api/internal/assetkey"
)

// maxDocument caps every manifest and attestation read from a registry.
const maxDocument = 4 << 20

// maxAttestations caps the attestation manifests read per image (one per
// platform).
const maxAttestations = 4

const manifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

// OCI reads the provenance BuildKit stores next to an image in its registry:
// the image index's attestation manifests, whose in-toto layers hold the
// SLSA statement. Anonymous pulls only (a public registry, or one that lets
// the server pull without credentials); a registry that wants credentials
// answers nothing.
type OCI struct {
	hc     *http.Client
	scheme string
}

// NewOCI reads registries through hc (a netguard client: image references
// come from reports).
func NewOCI(hc *http.Client) *OCI { return &OCI{hc: hc, scheme: "https"} }

// Name implements Fetcher.
func (*OCI) Name() string { return "oci" }

// Handles implements Fetcher: any registry.
func (*OCI) Handles(string) bool { return true }

// errNeedsCredentials is a registry that wants credentials the server
// doesn't have.
var errNeedsCredentials = errors.New("the registry needs credentials")

// SourceRepo implements Fetcher: the repository the build of ref at digest
// says it came from ("" = no provenance, or none naming a repository).
func (o *OCI) SourceRepo(ctx context.Context, ref, digest string) (string, error) {
	repo, _, ok := assetkey.ImageRepository(ref)
	if !ok {
		return "", nil
	}
	host, path, _ := strings.Cut(repo, "/")
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	s := &registrySession{o: o, host: host, path: path}

	var index struct {
		MediaType string `json:"mediaType"`
		Manifests []struct {
			Digest      string            `json:"digest"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	found, err := s.getJSON(ctx, "manifests/"+digest, manifestAccept, &index)
	if err != nil || !found || len(index.Manifests) == 0 {
		return "", err // an image without an index has no BuildKit attestations
	}
	n := 0
	for _, m := range index.Manifests {
		if m.Annotations["vnd.docker.reference.type"] != "attestation-manifest" || n >= maxAttestations {
			continue
		}
		n++
		var att struct {
			Layers []struct {
				Digest      string            `json:"digest"`
				MediaType   string            `json:"mediaType"`
				Annotations map[string]string `json:"annotations"`
			} `json:"layers"`
		}
		if found, err := s.getJSON(ctx, "manifests/"+m.Digest, manifestAccept, &att); err != nil || !found {
			return "", err
		}
		for _, l := range att.Layers {
			if !strings.Contains(l.Annotations["in-toto.io/predicate-type"], "slsa.dev/provenance") {
				continue
			}
			body, found, err := s.get(ctx, "blobs/"+l.Digest, "*/*")
			if err != nil || !found {
				return "", err
			}
			if repo := SourceRepo(body); repo != "" {
				return repo, nil
			}
		}
	}
	return "", nil
}

// registrySession pulls from one repository, with the bearer token the
// registry hands out for it.
type registrySession struct {
	o     *OCI
	host  string
	path  string
	token string
}

func (s *registrySession) getJSON(ctx context.Context, rel, accept string, dst any) (bool, error) {
	body, found, err := s.get(ctx, rel, accept)
	if err != nil || !found {
		return found, err
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return false, fmt.Errorf("registry %s: decode %s: %w", s.host, rel, err)
	}
	return true, nil
}

// get fetches /v2/<path>/<rel>; found is false for a 404. A 401 with a
// bearer challenge fetches an anonymous pull token and retries once.
func (s *registrySession) get(ctx context.Context, rel, accept string) ([]byte, bool, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.o.scheme+"://"+s.host+"/v2/"+s.path+"/"+rel, nil)
		if err != nil {
			return nil, false, err
		}
		req.Header.Set("Accept", accept)
		if s.token != "" {
			req.Header.Set("Authorization", "Bearer "+s.token)
		}
		resp, err := s.o.hc.Do(req)
		if err != nil {
			return nil, false, fmt.Errorf("registry %s: %w", s.host, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
		challenge := resp.Header.Get("Www-Authenticate")
		_ = resp.Body.Close()
		switch {
		case err != nil:
			return nil, false, fmt.Errorf("registry %s: %w", s.host, err)
		case resp.StatusCode == http.StatusNotFound:
			return nil, false, nil
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			if err := s.authenticate(ctx, challenge); err != nil {
				return nil, false, err
			}
			continue
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return nil, false, errNeedsCredentials
		case resp.StatusCode != http.StatusOK:
			return nil, false, fmt.Errorf("registry %s: %s: HTTP %d", s.host, rel, resp.StatusCode)
		case len(body) > maxDocument:
			return nil, false, fmt.Errorf("registry %s: %s is larger than %d bytes", s.host, rel, maxDocument)
		}
		return body, true, nil
	}
}

// authenticate answers a registry's bearer challenge with an anonymous pull
// token for this repository.
func (s *registrySession) authenticate(ctx context.Context, challenge string) error {
	scheme, params, _ := strings.Cut(challenge, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return errNeedsCredentials
	}
	attrs := map[string]string{}
	for _, p := range splitChallenge(params) {
		if k, v, ok := strings.Cut(p, "="); ok {
			attrs[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	realm, err := url.Parse(attrs["realm"])
	if err != nil || realm.Host == "" || (realm.Scheme != "https" && realm.Scheme != s.o.scheme) {
		return fmt.Errorf("registry %s: unusable token realm", s.host)
	}
	q := realm.Query()
	if svc := attrs["service"]; svc != "" {
		q.Set("service", svc)
	}
	q.Set("scope", "repository:"+s.path+":pull")
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	resp, err := s.o.hc.Do(req)
	if err != nil {
		return fmt.Errorf("registry %s: token: %w", s.host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errNeedsCredentials
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDocument)).Decode(&tok); err != nil {
		return fmt.Errorf("registry %s: token: %w", s.host, err)
	}
	s.token = tok.Token
	if s.token == "" {
		s.token = tok.AccessToken
	}
	if s.token == "" {
		return errNeedsCredentials
	}
	return nil
}

// splitChallenge splits a challenge's comma-separated parameters, leaving
// commas inside quotes (a scope list) alone.
func splitChallenge(s string) []string {
	var out []string
	quoted, start := false, 0
	for i, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
		case r == ',' && !quoted:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}
