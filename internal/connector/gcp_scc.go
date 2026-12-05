package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// Google Cloud Security Command Center: the findings of an organization,
// folder or project, pulled from the v2 ListFindings API and recorded through
// the gcp-scc parser, exactly as an uploaded export (split per resource,
// resolved by identity, routed when the project is a cloud router).
//
// Credentials are a service account key (JSON), sealed like every connector
// token, or nothing: the server's own Application Default Credentials (GKE
// workload identity, GOOGLE_APPLICATION_CREDENTIALS, the metadata server),
// which the operator controls. Other credential files are refused: an
// external_account file names a local file or URL as its credential source,
// which a project owner must not choose on the server.

const (
	sccDefaultBase = "https://securitycenter.googleapis.com"
	sccScope       = "https://www.googleapis.com/auth/cloud-platform"
	sccPageSize    = 1000
	// sccFormat is the parser a pull's report goes through.
	sccFormat = "gcp-scc"
)

// sccParent is an organization, folder or project, as SCC names them.
var sccParent = regexp.MustCompile(`^(organizations|folders)/[0-9]+$|^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

// googleAuth signs Google Cloud API calls: with a service account key, or
// the server's own Application Default Credentials.
type googleAuth struct {
	keyJSON string // a service account key; "" = Application Default Credentials
	hc      *http.Client
}

type gcpSCC struct {
	googleAuth
	base     string
	parent   string
	pageSize int
}

// parseGCPCredentials checks a stored credential: a service account key, or
// nothing (Application Default Credentials).
func parseGCPCredentials(token string) error {
	if token == "" {
		return nil
	}
	var head struct {
		Type        string `json:"type"`
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
	}
	if err := json.Unmarshal([]byte(token), &head); err != nil {
		return invalid("token must be a Google Cloud service account key (JSON), or empty for the server's own credentials")
	}
	if head.Type != "service_account" {
		return invalid(`token must be a service account key ("type": "service_account"); leave it empty to use the server's own credentials (workload identity)`)
	}
	if head.ClientEmail == "" || head.PrivateKey == "" {
		return invalid("the service account key lacks client_email or private_key")
	}
	return nil
}

// credentials returns the token source: the key's, else the server's own.
// The key's token exchange goes through the connector's (netguard) client.
func (g googleAuth) credentials(ctx context.Context) (oauth2.TokenSource, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, g.hc)
	if g.keyJSON == "" {
		creds, err := google.FindDefaultCredentials(ctx, sccScope)
		if err != nil {
			return nil, remoteErr("no Google Cloud credentials on the server (configure workload identity, or store a service account key)")
		}
		return creds.TokenSource, nil
	}
	cfg, err := google.JWTConfigFromJSON([]byte(g.keyJSON), sccScope)
	if err != nil {
		return nil, invalid("the service account key can't be read")
	}
	return cfg.TokenSource(ctx), nil
}

func (g googleAuth) bearer(ctx context.Context) (string, error) {
	ts, err := g.credentials(ctx)
	if err != nil {
		return "", err
	}
	tok, err := ts.Token()
	if err != nil {
		if rerr, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
			return "", RemoteError{msg: "Google rejected the credentials", detail: rerr.Error()}
		}
		return "", RemoteError{msg: "Google Cloud token request failed", detail: err.Error()}
	}
	return "Bearer " + tok.AccessToken, nil
}

type sccPage struct {
	Results []json.RawMessage `json:"listFindingsResults"`
	Next    string            `json:"nextPageToken"`
}

func (g *gcpSCC) page(ctx context.Context, auth string, size int, token string) (sccPage, error) {
	q := url.Values{}
	q.Set("filter", `state="ACTIVE"`)
	q.Set("pageSize", strconv.Itoa(size))
	if token != "" {
		q.Set("pageToken", token)
	}
	u := g.base + "/v2/" + g.parent + "/sources/-/locations/global/findings?" + q.Encode()
	var p sccPage
	if _, err := getJSON(ctx, g.hc, u, "Authorization", auth, &p); err != nil {
		return sccPage{}, err
	}
	return p, nil
}

// Check lists one finding and returns the parent it reads.
func (g *gcpSCC) Check(ctx context.Context) (string, error) {
	auth, err := g.bearer(ctx)
	if err != nil {
		return "", err
	}
	if _, err := g.page(ctx, auth, 1, ""); err != nil {
		return "", err
	}
	return g.parent, nil
}

// FetchReport returns every active finding under the parent as one gcp-scc
// export (the gcloud array of {finding, resource}). It fails rather than
// return a partial export: applied, a partial export would close what it
// didn't reach.
func (g *gcpSCC) FetchReport(ctx context.Context) (string, []byte, error) {
	auth, err := g.bearer(ctx)
	if err != nil {
		return "", nil, err
	}
	all := []json.RawMessage{}
	seen := map[string]bool{}
	token := ""
	for {
		p, err := g.page(ctx, auth, g.pageSize, token)
		if err != nil {
			return "", nil, err
		}
		all = append(all, p.Results...)
		if p.Next == "" {
			break
		}
		if seen[p.Next] {
			return "", nil, remoteErr("Security Command Center repeated a page token")
		}
		seen[p.Next], token = true, p.Next
	}
	report, err := json.Marshal(all)
	if err != nil {
		return "", nil, fmt.Errorf("encode security command center export: %w", err)
	}
	return sccFormat, report, nil
}
