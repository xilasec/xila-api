package connector_test

import (
	"bytes"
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
	"sync/atomic"
	"testing"

	"github.com/xilasec/xila-api/internal/asset"
	"github.com/xilasec/xila-api/internal/connector"
	"github.com/xilasec/xila-api/internal/finding"
	"github.com/xilasec/xila-api/internal/pgtest"
	"github.com/xilasec/xila-api/internal/project"
	"github.com/xilasec/xila-api/internal/scan"
	"github.com/xilasec/xila-api/internal/scanner"
	"github.com/xilasec/xila-api/internal/secretbox"
)

// fakeSCC is Google's token endpoint and the Security Command Center v2
// ListFindings API, over a set of VM findings served two per page.
type fakeSCC struct {
	*httptest.Server
	findings []string
	fail     atomic.Bool
}

func sccEntry(n, cve string) string {
	res := "//compute.googleapis.com/projects/acme-prod/zones/us-central1-a/instances/vm-" + n
	return `{"finding":{"canonicalName":"projects/1/sources/9/findings/c` + n + `","category":"SOFTWARE_VULNERABILITY",
	  "findingClass":"VULNERABILITY","severity":"HIGH","state":"ACTIVE","resourceName":"` + res + `",
	  "vulnerability":{"cve":{"id":"` + cve + `"},"offendingPackage":{"cpeUri":"cpe:/a:golang:go","packageName":"go","packageType":"GO_STDLIB","packageVersion":"1.23.1"}}},
	 "resource":{"name":"` + res + `","type":"google.compute.Instance","projectDisplayName":"acme-prod"}}`
}

func newFakeSCC(t *testing.T, findings ...string) *fakeSCC {
	t.Helper()
	f := &fakeSCC{findings: findings}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if err := r.ParseForm(); err != nil || r.PostForm.Get("assertion") == "" {
				http.Error(w, "bad grant", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"scc-test-token","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer scc-test-token" {
			http.Error(w, `{"error":{"code":401,"message":"unauthenticated"}}`, http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/v2/organizations/123/sources/-/locations/global/findings" || r.URL.Query().Get("filter") != `state="ACTIVE"` {
			http.Error(w, "unexpected request "+r.URL.String(), http.StatusNotFound)
			return
		}
		if f.fail.Load() {
			http.Error(w, `{"error":{"code":503,"message":"backend unavailable"}}`, http.StatusServiceUnavailable)
			return
		}
		start := 0
		if tok := r.URL.Query().Get("pageToken"); tok != "" {
			start = int(tok[0] - '0')
		}
		end := min(start+2, len(f.findings))
		if r.URL.Query().Get("pageSize") == "1" {
			end = min(start+1, len(f.findings))
		}
		page := map[string]any{"listFindingsResults": json.RawMessage("[" + strings.Join(f.findings[start:end], ",") + "]")}
		if end < len(f.findings) {
			page["nextPageToken"] = string(rune('0' + end))
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	t.Cleanup(f.Close)
	return f
}

// serviceAccountKey is a throwaway service account key whose token endpoint
// is the fake's; the private key is generated per run.
func serviceAccountKey(t *testing.T, tokenURI string) string {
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
		"type":           "service_account",
		"project_id":     "acme-prod",
		"private_key_id": "test",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   "xila@acme-prod.iam.gserviceaccount.com",
		"token_uri":      tokenURI,
	})
	return string(b)
}

func sccEnv(t *testing.T) (env, *connector.Service) {
	t.Helper()
	pool := pgtest.Pool(t)
	cipher, err := secretbox.NewKeyring(bytes.Repeat([]byte{9}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	repo := connector.NewRepository(pool)
	findings := finding.NewRepository(pool)
	scans := scan.NewRepository(pool)
	ingest := scan.NewService(scans, findings, project.NewRepository(pool), scanner.NewRegistry(scanner.NewGCPSCC()), nil,
		[]scan.Applier{connector.NewRemoteTriage(repo, findings)}, scans).WithAssets(asset.NewRepository(pool))
	svc := connector.NewService(repo, ingest, cipher)
	return env{pool: pool, repo: repo, findings: findings, svc: svc}, svc
}

// A pull reads every page of active findings with a service account's token
// and records them as an export of the gcp-scc parser would be: one finding
// per VM, on that VM's asset. A finding gone from SCC is closed by the next
// pull; a failed pull changes nothing.
func TestSCCConnectorPull(t *testing.T) {
	e, svc := sccEnv(t)
	ctx := context.Background()
	pid := e.project(t)
	scc := newFakeSCC(t, sccEntry("1", "CVE-2025-30001"), sccEntry("2", "CVE-2025-30001"), sccEntry("3", "CVE-2025-30002"))

	c, err := svc.Create(ctx, pid, connector.Input{Kind: connector.KindGCPSCC, BaseURL: scc.URL,
		RemoteProject: "organizations/123", Token: serviceAccountKey(t, scc.URL+"/token")})
	if err != nil {
		t.Fatal(err)
	}
	if name, err := svc.Test(ctx, pid, c.ID); err != nil || name != "organizations/123" {
		t.Fatalf("test = %q, %v", name, err)
	}
	res, err := svc.Pull(ctx, pid, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 3 || res.New != 3 || res.Connector.LastError != "" {
		t.Fatalf("pull = %+v", res)
	}
	var n, assets int
	var sc string
	if err := e.pool.QueryRow(ctx, `SELECT count(*), count(DISTINCT asset_id), min(scanner) FROM findings WHERE project_id = $1`, pid).
		Scan(&n, &assets, &sc); err != nil {
		t.Fatal(err)
	}
	if n != 3 || assets != 3 || sc != "gcp-scc-api" {
		t.Errorf("findings = %d on %d assets by %q; want 3 on 3 by gcp-scc-api", n, assets, sc)
	}

	scc.findings = scc.findings[:2]
	if res, err = svc.Pull(ctx, pid, c.ID); err != nil || res.Closed != 1 {
		t.Errorf("second pull = %+v, %v; want CVE-2025-30002 closed", res, err)
	}

	scc.fail.Store(true)
	_, err = svc.Pull(ctx, pid, c.ID)
	if !errors.As(err, new(connector.RemoteError)) {
		t.Fatalf("failing pull = %v, want a RemoteError", err)
	}
	var open int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE project_id = $1 AND status = 'open'`, pid).Scan(&open); err != nil || open != 2 {
		t.Errorf("open findings after a failed pull = %d (%v), want 2", open, err)
	}
}

// The stored credential is a service account key or nothing (the server's
// own credentials); a credential file that names a local file or URL as its
// source is refused, and so is a parent SCC doesn't have.
func TestSCCConnectorConfig(t *testing.T) {
	e, svc := sccEnv(t)
	ctx := context.Background()
	pid := e.project(t)
	external := `{"type":"external_account","audience":"//iam.googleapis.com/x","subject_token_type":"urn:ietf:params:oauth:token-type:jwt",` +
		`"token_url":"https://sts.googleapis.com/v1/token","credential_source":{"file":"/etc/hostname"}}`
	for name, in := range map[string]connector.Input{
		"external account": {Kind: connector.KindGCPSCC, RemoteProject: "organizations/123", Token: external},
		"not JSON":         {Kind: connector.KindGCPSCC, RemoteProject: "organizations/123", Token: "not-json"},
		"bad parent":       {Kind: connector.KindGCPSCC, RemoteProject: "orgs/123"},
		"no parent":        {Kind: connector.KindGCPSCC},
	} {
		if _, err := svc.Create(ctx, pid, in); !errors.As(err, new(connector.ValidationError)) {
			t.Errorf("%s: create = %v, want a validation error", name, err)
		}
	}
	// Server credentials and the default endpoint.
	c, err := svc.Create(ctx, pid, connector.Input{Kind: connector.KindGCPSCC, RemoteProject: "folders/456"})
	if err != nil || c.BaseURL != "https://securitycenter.googleapis.com" || c.Kind != connector.KindGCPSCC {
		t.Errorf("server-credential connector = %+v, %v", c, err)
	}
}
