package provenance

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/xilasec/xila-api/internal/assetkey"
	"github.com/xilasec/xila-api/internal/gcpauth"
)

// ContainerAnalysisBase is Container Analysis' API.
const ContainerAnalysisBase = "https://containeranalysis.googleapis.com"

// ContainerAnalysis reads the build provenance Cloud Build records for an
// image in Artifact Registry or Container Registry: the image's BUILD
// occurrences, through the image's own Google Cloud project, with the
// server's Google credentials (internal/gcpauth).
type ContainerAnalysis struct {
	base  string
	hc    *http.Client
	creds gcpauth.Credentials
}

// NewContainerAnalysis reads through hc with the server's own credentials.
func NewContainerAnalysis(base string, hc *http.Client) *ContainerAnalysis {
	return &ContainerAnalysis{base: strings.TrimSuffix(base, "/"), hc: hc, creds: gcpauth.Credentials{HC: hc}}
}

// Name implements Fetcher.
func (*ContainerAnalysis) Name() string { return "container-analysis" }

// Handles implements Fetcher: Artifact Registry (LOCATION-docker.pkg.dev) and
// Container Registry (gcr.io and its regions) images.
func (*ContainerAnalysis) Handles(ref string) bool {
	_, ok := gcpProject(ref)
	return ok
}

// gcpProject is the Google Cloud project hosting an image.
func gcpProject(ref string) (string, bool) {
	repo, _, ok := assetkey.ImageRepository(ref)
	if !ok {
		return "", false
	}
	parts := strings.Split(repo, "/")
	if len(parts) < 3 {
		return "", false
	}
	host := parts[0]
	if strings.HasSuffix(host, "-docker.pkg.dev") || host == "gcr.io" || strings.HasSuffix(host, ".gcr.io") {
		return parts[1], true
	}
	return "", false
}

// SourceRepo implements Fetcher.
func (g *ContainerAnalysis) SourceRepo(ctx context.Context, ref, digest string) (string, error) {
	project, ok := gcpProject(ref)
	if !ok {
		return "", nil
	}
	repo, _, _ := assetkey.ImageRepository(ref)
	headers, err := g.creds.Headers(ctx)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("filter", fmt.Sprintf(`kind="BUILD" AND resourceUrl="https://%s@%s"`, repo, digest))
	q.Set("pageSize", "10")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		g.base+"/v1/projects/"+url.PathEscape(project)+"/occurrences?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := g.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("container analysis: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusForbidden:
		return "", nil // no such project, or no access to it: nothing known
	default:
		return "", fmt.Errorf("container analysis: HTTP %d", resp.StatusCode)
	}
	var page struct {
		Occurrences []struct {
			Build json.RawMessage `json:"build"`
		} `json:"occurrences"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDocument)).Decode(&page); err != nil {
		return "", fmt.Errorf("container analysis: decode: %w", err)
	}
	for _, o := range page.Occurrences {
		if repo := CloudBuildSourceRepo(o.Build); repo != "" {
			return repo, nil
		}
	}
	return "", nil
}
