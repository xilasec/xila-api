package scanner

import (
	"strings"
	"testing"
)

// Semgrep/Opengrep's extra.fingerprint becomes the match key (Semgrep OSS
// without a login prints "requires login", which is no identity at all).
func TestSemgrepMatchKey(t *testing.T) {
	const report = `{"results":[
	  {"check_id":"r.xss","path":"a.go","start":{"line":311},"extra":{"message":"m","severity":"ERROR","fingerprint":"910a55_5","metadata":{}}},
	  {"check_id":"r.xss","path":"a.go","start":{"line":12},"extra":{"message":"m","severity":"ERROR","fingerprint":"requires login","metadata":{}}}
	]}`
	got, err := NewSemgrep().Parse(strings.NewReader(report))
	if err != nil {
		t.Fatal(err)
	}
	if got[0].MatchKey != "910a55_5" || got[0].Line == nil || *got[0].Line != 311 {
		t.Errorf("first = key %q line %v, want 910a55_5 at 311", got[0].MatchKey, got[0].Line)
	}
	if got[1].MatchKey != "" {
		t.Errorf(`"requires login" became match key %q`, got[1].MatchKey)
	}
}

// SARIF partialFingerprints become one deterministic match key.
func TestSarifMatchKey(t *testing.T) {
	const doc = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"go/xss"}]}},"results":[
	  {"ruleId":"go/xss","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":40}}}],
	   "partialFingerprints":{"primaryLocationStartColumnFingerprint":"7","primaryLocationLineHash":"abc:1"}},
	  {"ruleId":"go/xss","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.go"},"region":{"startLine":50}}}]}
	]}]}`
	got, err := NewSarif().Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if want := "primaryLocationLineHash=abc:1;primaryLocationStartColumnFingerprint=7"; got[0].MatchKey != want {
		t.Errorf("match key = %q, want %q", got[0].MatchKey, want)
	}
	if got[1].MatchKey != "" {
		t.Errorf("a result without partialFingerprints got key %q", got[1].MatchKey)
	}
}
