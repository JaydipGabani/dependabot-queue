package main

import (
	"io"
	"slices"
	"strings"
	"testing"
)

func TestScopeIsExplicitForWrites(t *testing.T) {
	const r = "open-policy-agent/gatekeeper"
	for _, bad := range []string{"", r + "#0", r + "#1," + r + "#-1", "other/gatekeeper#1", r + "#+1"} {
		if _, err := selection("merge", bad, false); err == nil {
			t.Fatal("accepted invalid write scope")
		}

	}
	p, err := selection("approve", r+"#7", false)
	if err != nil || !p[r][7] || p[r][8] || p[r][0] {
		t.Fatal("pilot was not bounded to the specified candidate")
	}
	if _, err := selection("merge", r+"#7", true); err == nil {
		t.Fatal("explicit scope must not be silently widened")
	}
	if _, err := checks([]byte(`{"open-policy-agent/gatekeeper":[]}`)); err == nil {
		t.Fatal("accepted incomplete check configuration")
	}
	if _, err := checks(defaultChecks); err != nil {
		t.Fatal(err)
	}
}

func TestExtraChecksCannotReplaceEmbeddedPolicy(t *testing.T) {
	const repo = "open-policy-agent/gatekeeper"
	got, err := checks([]byte(`{"open-policy-agent/gatekeeper":["DCO","pilot CI","pilot CI"]}`))
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(got[repo], []string{"DCO", "dependency-review", "Unit test with coverage", "pilot CI"}) {
		t.Fatalf("unexpected merged checks: %v", got[repo])
	}
	if !slices.Contains(got["open-policy-agent/frameworks"], "Unit test") {
		t.Fatal("omitting another repository weakened its baseline")
	}
	for _, invalid := range []string{`{"unlisted/repo":["test"]}`, `{"open-policy-agent/gatekeeper":["a\nb"]}`, `null`} {
		if _, err := checks([]byte(invalid)); err == nil {
			t.Fatal("invalid additions must prevent startup")
		}
	}
}

func TestNativePolicyCannotSilentlyOverrideExplicitChecks(t *testing.T) {
	err := run(t.Context(), []string{"--repository-ci", "--required-checks=/not-read"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("expected conflicting policies to be rejected before I/O, got %v", err)
	}
}
