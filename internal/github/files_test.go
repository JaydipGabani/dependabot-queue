package github

import (
	"strings"
	"testing"
)

func TestDockerRequiresCompletePinnedRegularBlobs(t *testing.T) {
	before := "FROM golang:1.25@sha256:" + strings.Repeat("1", 64) + " AS build\nRUN make\n"
	after := strings.Replace(before, strings.Repeat("1", 64), strings.Repeat("2", 64), 1)
	for _, tc := range []struct {
		name     string
		change   func(*fixture)
		eligible bool
	}{
		{"digest only", func(*fixture) {}, true},
		{"hidden RUN edit", func(f *fixture) {
			f.setFile("Dockerfile", before, after+"RUN echo extra\n")
			f.comparison["files"].([]obj)[0]["patch"] = "misleading partial diff"
		}, false},
		{"renamed", func(f *fixture) { f.comparison["files"].([]obj)[0]["status"] = "renamed" }, false},
		{"created", func(f *fixture) { f.comparison["files"].([]obj)[0]["status"] = "added" }, false},
		{"symlink", func(f *fixture) { f.routes["/git/trees/"+head].(obj)["tree"].([]obj)[0]["mode"] = "120000" }, false},
		{"base not blob", func(f *fixture) { f.routes["/git/trees/"+base].(obj)["tree"].([]obj)[0]["type"] = "commit" }, false},
		{"truncated tree", func(f *fixture) { f.routes["/git/trees/"+head].(obj)["truncated"] = true }, false},
		{"wrong file SHA", func(f *fixture) { f.comparison["files"].([]obj)[0]["sha"] = base }, false},
		{"oversized", func(f *fixture) { f.routes["/git/trees/"+base].(obj)["tree"].([]obj)[0]["size"] = maxDockerBytes + 1 }, false},
		{"incomplete blob", func(f *fixture) {
			sha := f.comparison["files"].([]obj)[0]["sha"].(string)
			f.routes["/git/blobs/"+sha].(obj)["content"] = "Zg=="
		}, false},
		{"corrupt base blob", func(f *fixture) {
			e := f.routes["/git/trees/"+base].(obj)["tree"].([]obj)[0]
			b := f.routes["/git/blobs/"+e["sha"].(string)].(obj)
			b["content"] = "QQAA" + b["content"].(string)[4:]
		}, false},
		{"truncated blob", func(f *fixture) {
			sha := f.comparison["files"].([]obj)[0]["sha"].(string)
			f.routes["/git/blobs/"+sha].(obj)["truncated"] = true
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			f.setFile("Dockerfile", before, after)
			tc.change(f)
			s, err := f.client(t, true, "build").Inspect(t.Context(), testRepo, 7)
			if s.Eligible != tc.eligible || (tc.eligible && (err != nil || !s.MergeReady)) {
				t.Fatalf("Docker file gate: %+v, %v", s, err)
			}
		})
	}
}

func TestAllDependabotPathsIsOptInAndStillRequiresCompleteBotHistory(t *testing.T) {
	f := newFixture()
	// GitHub caps the compare file list, but the verified commit chain covers the whole head.
	f.pr["changed_files"] = 401
	f.comparison["files"] = []obj{{"filename": ".github/workflows/test.yml"}, {"filename": "vendor/module/code.go"}}
	c := f.client(t, true, "build")
	s, err := c.Inspect(t.Context(), testRepo, 7)
	if err != nil || s.Eligible {
		t.Fatalf("default policy allowed a workflow/vendor update: %+v, %v", s, err)
	}
	c.policy.AllDependabotPaths = true
	s, err = c.Inspect(t.Context(), testRepo, 7)
	if err != nil || !s.Eligible || !s.MergeReady {
		t.Fatalf("all-paths policy rejected a proven bot-only head: %+v, %v", s, err)
	}
	f.commit["committer"].(obj)["id"] = 999
	if err := c.Merge(t.Context(), testRepo, s, unexpectedReservation(t)); err == nil || f.writes.Load() != 0 {
		t.Fatal("file scope bypassed the fresh commit provenance check")
	}
}

func TestKnownGoModules(t *testing.T) {
	tests := []struct {
		repo, path string
		allow      bool
	}{
		{"gatekeeper", "go.mod", true}, {"cert-controller", "go.sum", true},
		{"gatekeeper-library", "scripts/artifacthub/go.mod", true}, {"gatekeeper-library", "scripts/require-sync/go.sum", true},
		{"gatekeeper-library", "scripts/validate/go.mod", true}, {"gatekeeper-library", "scripts/website/go.sum", true},
		{"frameworks", "constraint/go.mod", true}, {"frameworks", "constraint/vendor/go.mod", false},
		{"gatekeeper", "/go.sum", false}, {"gatekeeper", "./go.mod", false}, {"gatekeeper", "vendor/go.mod", false},
		{"gatekeeper-library", "scripts/unknown/go.mod", false}, {"gatekeeper-library", "scripts/validate/../website/go.sum", false},
	}
	for _, tc := range tests {
		if got := manifest("open-policy-agent/"+tc.repo, tc.path); got != tc.allow {
			t.Errorf("manifest %s %s = %v, want %v", tc.repo, tc.path, got, tc.allow)
		}
	}
}
