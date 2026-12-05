package main

import "testing"

// The CI's own variable names the repository; GitHub's is server plus
// owner/repo. Nothing in a non-CI shell.
func TestDetectRepoURL(t *testing.T) {
	for _, env := range []string{"GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "CI_PROJECT_URL", "BUILD_REPOSITORY_URI",
		"BITBUCKET_GIT_HTTP_ORIGIN", "CIRCLE_REPOSITORY_URL", "BUILDKITE_REPO", "GIT_URL"} {
		t.Setenv(env, "")
	}
	if got := detectRepoURL(); got != "" {
		t.Errorf("outside CI = %q, want none", got)
	}
	t.Setenv("CI_PROJECT_URL", "https://gitlab.example.com/acme/api")
	if got := detectRepoURL(); got != "https://gitlab.example.com/acme/api" {
		t.Errorf("GitLab = %q", got)
	}
	t.Setenv("GITHUB_SERVER_URL", "https://github.com/")
	t.Setenv("GITHUB_REPOSITORY", "acme/api")
	if got := detectRepoURL(); got != "https://github.com/acme/api" {
		t.Errorf("GitHub = %q, want it over the others", got)
	}
}

// A token a CI embeds in the repository URL never leaves the job.
func TestStripCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"https://ci:tok3n@git.example.com/acme/api.git": "https://git.example.com/acme/api.git", // gitleaks:allow -- fake credential: the test strips it
		"https://git.example.com/acme/api":              "https://git.example.com/acme/api",
		"git@github.com:acme/api.git":                   "git@github.com:acme/api.git",
		"ci:tok3n@git.example.com/acme/api":             "git.example.com/acme/api", // gitleaks:allow -- fake credential: the test strips it
		"":                                              "",
	} {
		if got := stripCredentials(in); got != want {
			t.Errorf("stripCredentials(%q) = %q, want %q", in, got, want)
		}
	}
}
