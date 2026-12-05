package scan

import (
	"maps"
	"slices"
	"testing"
)

// Per image, the builds that count are its current ones the report covers,
// else the report's newest; findings about every other build are stale.
func TestStaleBuilds(t *testing.T) {
	builds := []build{
		{finding: 0, asset: "api", digest: "sha256:a", seen: "2026-01-01T00:00:00Z"},
		{finding: 1, asset: "api", digest: "sha256:b", seen: "2026-02-01T00:00:00Z"},
		{finding: 2, asset: "api", digest: "sha256:a", seen: "2026-01-01T00:00:00Z"},
		{finding: 3, asset: "web", digest: "sha256:c", seen: "2026-01-01T00:00:00Z"},
		{finding: 4, asset: "web", digest: "sha256:d", seen: "2026-03-01T00:00:00Z"},
		{finding: 5, asset: "db", digest: "sha256:e", seen: "2026-01-01T00:00:00Z"},
		{finding: 6, asset: "db", digest: "sha256:f", seen: "2026-01-01T00:00:00Z"},
		{finding: 7, asset: "old", digest: "sha256:g", seen: "2026-01-01T00:00:00Z"},
		{finding: 8, asset: "old", digest: "sha256:h", seen: "2026-02-01T00:00:00Z"},
	}
	current := map[string][]string{
		"api": {"sha256:a"}, // CI scanned a: b is an older build still in the registry
		"old": {"sha256:x"}, // CI's build isn't in the report: the newest one counts
		"web": nil,          // no CI scan: the newest counts
	}
	got := slices.Sorted(maps.Keys(staleBuilds(builds, current)))
	// db: same time, the larger digest wins, so e is stale.
	want := []int{1, 3, 5, 7}
	if !slices.Equal(got, want) {
		t.Errorf("stale = %v, want %v", got, want)
	}
	if len(staleBuilds(nil, nil)) != 0 {
		t.Error("no builds, nothing stale")
	}
}
