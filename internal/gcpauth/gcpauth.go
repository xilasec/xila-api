// Package gcpauth signs Google Cloud API calls: with a service account key,
// or the server's own Application Default Credentials (workload identity, or
// a person's gcloud login on a workstation).
package gcpauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// Scope is the scope every Google Cloud API accepts.
const Scope = "https://www.googleapis.com/auth/cloud-platform"

var (
	// ErrNoCredentials: no key was given and the server has none of its own.
	ErrNoCredentials = errors.New("no Google Cloud credentials on the server (configure workload identity, or store a service account key)")
	// ErrBadKey: the service account key can't be read.
	ErrBadKey = errors.New("the service account key can't be read")
)

// TokenError is a failed token exchange; Rejected when Google refused the
// credentials. Detail is Google's own words (admin-only).
type TokenError struct {
	Rejected bool
	Detail   string
}

func (e *TokenError) Error() string {
	if e.Rejected {
		return "Google rejected the credentials"
	}
	return "Google Cloud token request failed"
}

// Credentials signs calls. HC carries the token exchange (a netguard client
// for a key a user stored).
type Credentials struct {
	KeyJSON string // a service account key; "" = Application Default Credentials
	HC      *http.Client
}

// Headers authenticates a call: the bearer token, and the quota project
// (X-Goog-User-Project) when the credentials name one.
func (c Credentials) Headers(ctx context.Context) (map[string]string, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, c.HC)
	var ts oauth2.TokenSource
	quota := ""
	if c.KeyJSON == "" {
		creds, err := google.FindDefaultCredentials(ctx, Scope)
		if err != nil {
			return nil, ErrNoCredentials
		}
		ts, quota = creds.TokenSource, QuotaProject(creds.JSON)
	} else {
		cfg, err := google.JWTConfigFromJSON([]byte(c.KeyJSON), Scope)
		if err != nil {
			return nil, ErrBadKey
		}
		ts = cfg.TokenSource(ctx)
	}
	tok, err := ts.Token()
	if err != nil {
		_, rejected := errors.AsType[*oauth2.RetrieveError](err)
		return nil, &TokenError{Rejected: rejected, Detail: err.Error()}
	}
	h := map[string]string{"Authorization": "Bearer " + tok.AccessToken}
	if quota != "" {
		h["X-Goog-User-Project"] = quota
	}
	return h, nil
}

// QuotaProject is the project the server's own credentials bill API calls
// to: GOOGLE_CLOUD_QUOTA_PROJECT, else the credentials file's
// quota_project_id. A person's credentials (gcloud auth application-default
// login) have no project of their own, and Security Command Center, Cloud
// Asset Inventory and Container Analysis refuse their calls without one;
// workload identity and service accounts need none.
func QuotaProject(credsJSON []byte) string {
	if p := strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_QUOTA_PROJECT")); p != "" {
		return p
	}
	var f struct {
		QuotaProject string `json:"quota_project_id"`
	}
	if len(credsJSON) > 0 && json.Unmarshal(credsJSON, &f) == nil {
		return f.QuotaProject
	}
	return ""
}
