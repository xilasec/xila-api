package ownership_test

import (
	"context"
	"testing"

	"github.com/xilasec/xila-api/internal/pgtest"
)

// repo_key reduces every way of writing a repository to one key.
func TestRepoKey(t *testing.T) {
	pool := pgtest.Pool(t)
	for in, want := range map[string]string{
		"https://github.com/Acme/API.git":               "github.com/acme/api",
		"https://github.com/acme/api/":                  "github.com/acme/api",
		"git@github.com:acme/api.git":                   "github.com/acme/api",
		"ssh://git@github.com/acme/api":                 "github.com/acme/api",
		"git+https://github.com/acme/api.git":           "github.com/acme/api",
		"https://gitlab.example.com:8443/group/sub/api": "gitlab.example.com:8443/group/sub/api",
		"gitlab.example.com:8443/group/api":             "gitlab.example.com:8443/group/api",
		"  https://GitHub.com/acme/api  ":               "github.com/acme/api",
		"":                                              "",
	} {
		var got string
		if err := pool.QueryRow(context.Background(), `SELECT repo_key($1)`, in).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("repo_key(%q) = %q, want %q", in, got, want)
		}
	}
}
