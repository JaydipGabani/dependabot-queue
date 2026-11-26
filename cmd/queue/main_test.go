package main

import "testing"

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
