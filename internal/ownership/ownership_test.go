package ownership

import "testing"

// What a CI job says beats build provenance, which beats a label (labels
// come with base images); a signal without a repository is no signal.
func TestStrongest(t *testing.T) {
	label := Signal{Source: SourceLabel, RepoURL: "https://github.com/acme/base"}
	prov := Signal{Source: SourceProvenance, RepoURL: "https://github.com/acme/api"}
	ci := Signal{Source: SourceCI, RepoURL: "https://github.com/acme/api"}
	for name, c := range map[string]struct {
		in   []Signal
		want Signal
		ok   bool
	}{
		"none":             {nil, Signal{}, false},
		"label only":       {[]Signal{label}, label, true},
		"provenance wins":  {[]Signal{label, prov}, prov, true},
		"ci wins":          {[]Signal{prov, ci, label}, ci, true},
		"empty repository": {[]Signal{{Source: SourceCI}}, Signal{}, false},
	} {
		got, ok := Strongest(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: Strongest = %+v, %v; want %+v, %v", name, got, ok, c.want, c.ok)
		}
	}
}
